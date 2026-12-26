import { Router } from "express";
import { prisma } from "../db.js";
import { requireAuth } from "../auth/middleware.js";
import { requirePerm } from "../auth/permissions.js";
import { runSource, runAllSources } from "../feeds/pipeline.js";
import { collectRss, previewRss } from "../feeds/connectors.js";
import { CATALOG, catalogByCategory } from "../feeds/catalog.js";
import { audit } from "../audit.js";

const router = Router();
router.use(requireAuth);

router.get("/", requirePerm("veille", "viewer"), async (_req, res) => {
  res.json({ items: await prisma.source.findMany({ orderBy: { createdAt: "asc" } }) });
});

// Catalogue de sources recommandées, avec indication de celles déjà présentes.
router.get("/catalog", requirePerm("veille", "viewer"), async (_req, res) => {
  const existing = await prisma.source.findMany({ select: { name: true, url: true, kind: true } });
  const key = (s) => `${s.kind}|${s.url || s.name}`;
  const have = new Set(existing.map(key));
  const cats = catalogByCategory();
  const out = {};
  for (const [cat, list] of Object.entries(cats))
    out[cat] = list.map((s) => ({ ...s, alreadyAdded: have.has(key(s)) }));
  res.json({ categories: out, total: CATALOG.length });
});

// Active en masse des entrées du catalogue (par nom ou "toutes").
router.post("/catalog/enable", requirePerm("veille", "modificateur"), async (req, res) => {
  const { names, all } = req.body || {};
  const wanted = all ? CATALOG : CATALOG.filter((s) => (names || []).includes(s.name));
  const existing = await prisma.source.findMany({ select: { name: true, url: true, kind: true } });
  const key = (s) => `${s.kind}|${s.url || s.name}`;
  const have = new Set(existing.map(key));
  let created = 0;
  for (const s of wanted) {
    if (have.has(key(s))) continue;
    await prisma.source.create({ data: { name: s.name, kind: s.kind, url: s.url || null, category: s.category, enabled: true } });
    created++;
  }
  audit(req, "source.catalog_enable", { details: { created, requested: wanted.length } });
  res.json({ created });
});

// Teste un flux RSS AVANT de l'enregistrer : renvoie un échantillon d'articles.
router.post("/test", requirePerm("veille", "modificateur"), async (req, res) => {
  const { url } = req.body || {};
  if (!url) return res.status(400).json({ error: "url requise" });
  try {
    const sample = await previewRss(url);
    res.json({ ok: true, count: sample.length, sample: sample.slice(0, 5).map((i) => ({ title: i.title, publishedAt: i.publishedAt, url: i.url })) });
  } catch (e) {
    res.json({ ok: false, error: String(e.message).slice(0, 200) });
  }
});

router.post("/", requirePerm("veille", "modificateur"), async (req, res) => {
  const { name, kind = "rss", url, category, config, enabled = true } = req.body || {};
  if (!name) return res.status(400).json({ error: "name requis" });
  const s = await prisma.source.create({ data: { name, kind, url: url || null, category: category || null, config: config || undefined, enabled: !!enabled } });
  audit(req, "source.create", { entity: "source", entityId: s.id });
  res.status(201).json(s);
});

// Import OPML (format d'export standard des lecteurs RSS).
router.post("/import-opml", requirePerm("veille", "modificateur"), async (req, res) => {
  const { opml } = req.body || {};
  if (!opml) return res.status(400).json({ error: "opml requis" });
  const attr = (tag, name) => { const m = tag.match(new RegExp(`\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)')`, "i")); return decode(m?.[1] ?? m?.[2] ?? ""); };
  const decode = (s) => s.replace(/&(amp|lt|gt|quot|apos);/g, (_, e) => ({ amp: "&", lt: "<", gt: ">", quot: '"', apos: "'" })[e]);
  const found = [];
  for (const [tag] of String(opml).matchAll(/<outline\b[^>]*>/gi)) {
    const url = attr(tag, "xmlUrl");
    if (url) found.push({ name: attr(tag, "title") || attr(tag, "text") || url, url });
  }
  const existing = await prisma.source.findMany({ select: { url: true } });
  const have = new Set(existing.map((s) => s.url));
  let created = 0;
  for (const f of found) {
    if (!f.url || have.has(f.url)) continue;
    await prisma.source.create({ data: { name: f.name.slice(0, 200), kind: "rss", url: f.url, category: "Importé (OPML)", enabled: true } });
    created++;
  }
  audit(req, "source.import_opml", { details: { found: found.length, created } });
  res.json({ found: found.length, created });
});

// Export OPML de tous les flux RSS enregistrés.
router.get("/export-opml", requirePerm("veille", "viewer"), async (_req, res) => {
  const sources = await prisma.source.findMany({ where: { url: { not: null } }, orderBy: { name: "asc" } });
  const esc = (s) => String(s || "").replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;");
  const outlines = sources.map((s) => `    <outline type="rss" text="${esc(s.name)}" title="${esc(s.name)}" xmlUrl="${esc(s.url)}"/>`).join("\n");
  const opml = `<?xml version="1.0" encoding="UTF-8"?>\n<opml version="1.0">\n  <head><title>Louloute — flux de veille</title></head>\n  <body>\n${outlines}\n  </body>\n</opml>\n`;
  res.setHeader("Content-Type", "text/x-opml; charset=utf-8");
  res.setHeader("Content-Disposition", `attachment; filename="louloute-flux-${Date.now()}.opml"`);
  res.send(opml);
});

router.put("/:id", requirePerm("veille", "modificateur"), async (req, res) => {
  const { name, kind, url, category, config, enabled } = req.body || {};
  const s = await prisma.source.update({ where: { id: req.params.id }, data: { name, kind, url, category, config, enabled } }).catch(() => null);
  s ? res.json(s) : res.status(404).json({ error: "Introuvable" });
});

router.delete("/:id", requirePerm("veille", "modificateur"), async (req, res) => {
  await prisma.source.delete({ where: { id: req.params.id } }).catch(() => {});
  audit(req, "source.delete", { entity: "source", entityId: req.params.id });
  res.status(204).end();
});

router.post("/:id/run", requirePerm("veille", "modificateur"), async (req, res) => {
  const s = await prisma.source.findUnique({ where: { id: req.params.id } });
  if (!s) return res.status(404).json({ error: "Introuvable" });
  try { const out = await runSource(s); audit(req, "source.run", { entity: "source", entityId: s.id, details: out }); res.json(out); }
  catch (e) { res.status(400).json({ error: String(e.message).slice(0, 300) }); }
});

router.post("/run-all", requirePerm("veille", "modificateur"), async (req, res) => {
  const out = await runAllSources(req.user);
  res.json({ results: out });
});

export default router;
