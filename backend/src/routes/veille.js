import { Router } from "express";
import { prisma } from "../db.js";
import { requireAuth } from "../auth/middleware.js";
import { requirePerm } from "../auth/permissions.js";
import { enrichFeedItem } from "../ai/pipeline.js";
import { audit } from "../audit.js";

const router = Router();
router.use(requireAuth);

router.get("/", requirePerm("veille", "viewer"), async (req, res) => {
  const { q, status, priority, theme, sourceId, skip = 0, take = 50 } = req.query;
  const where = {};
  if (q) where.OR = [{ title: { contains: String(q), mode: "insensitive" } }, { summary: { contains: String(q), mode: "insensitive" } }];
  if (status) where.status = status;
  if (priority) where.priority = priority;
  if (theme) where.theme = theme;
  if (sourceId) where.sourceId = sourceId;
  const [total, items] = await Promise.all([
    prisma.feedItem.count({ where }),
    prisma.feedItem.findMany({ where, orderBy: [{ priorityScore: "desc" }, { publishedAt: "desc" }], include: { source: { select: { name: true, kind: true } }, tags: true }, skip: Number(skip), take: Math.min(Number(take), 200) }),
  ]);
  res.json({ total, items });
});

router.get("/:id", requirePerm("veille", "viewer"), async (req, res) => {
  const it = await prisma.feedItem.findUnique({ where: { id: req.params.id }, include: { source: true, tags: true } });
  it ? res.json(it) : res.status(404).json({ error: "Introuvable" });
});

router.patch("/:id", requirePerm("veille", "modificateur"), async (req, res) => {
  const { status, priority } = req.body || {};
  const data = {};
  if (status) data.status = status;
  if (priority) data.priority = priority;
  const it = await prisma.feedItem.update({ where: { id: req.params.id }, data }).catch(() => null);
  it ? res.json(it) : res.status(404).json({ error: "Introuvable" });
});

router.post("/:id/enrich", requirePerm("veille", "modificateur"), async (req, res) => {
  const it = await prisma.feedItem.findUnique({ where: { id: req.params.id } });
  if (!it) return res.status(404).json({ error: "Introuvable" });
  try {
    const ai = await enrichFeedItem({ title: it.title, content: it.rawContent, url: it.url });
    const updated = await prisma.feedItem.update({ where: { id: it.id }, data: { summary: ai.summary || it.summary, theme: ai.theme || it.theme, priority: ai.priority || it.priority, priorityScore: Number.isFinite(ai.priorityScore) ? ai.priorityScore : it.priorityScore } });
    audit(req, "feeditem.enrich", { entity: "feeditem", entityId: it.id });
    res.json(updated);
  } catch (e) { res.status(400).json({ error: String(e.message).slice(0, 300) }); }
});

// Résumé IA en lot : traite les articles récents encore sans résumé.
router.post("/summarize-batch", requirePerm("veille", "modificateur"), async (req, res) => {
  const limit = Math.min(parseInt(req.body?.limit || "20", 10) || 20, 50);
  const items = await prisma.feedItem.findMany({ where: { summary: null }, orderBy: { createdAt: "desc" }, take: limit });
  let done = 0, failed = 0;
  for (const it of items) {
    try {
      const ai = await enrichFeedItem({ title: it.title, content: it.rawContent, url: it.url });
      if (ai.summary) {
        await prisma.feedItem.update({ where: { id: it.id }, data: { summary: ai.summary, theme: ai.theme || it.theme, priority: it.priority === "à trier" ? (ai.priority || it.priority) : it.priority, priorityScore: Number.isFinite(ai.priorityScore) ? ai.priorityScore : it.priorityScore } });
        done++;
      }
    } catch { failed++; if (failed >= 3) break; } // IA indisponible : on s'arrête vite
  }
  audit(req, "veille.summarize_batch", { details: { done, failed, candidates: items.length } });
  res.json({ candidates: items.length, summarized: done, failed });
});

router.get("/meta/facets", requirePerm("veille", "viewer"), async (_req, res) => {
  const [themes, prios] = await Promise.all([
    prisma.feedItem.groupBy({ by: ["theme"], _count: { _all: true } }),
    prisma.feedItem.groupBy({ by: ["priority"], _count: { _all: true } }),
  ]);
  res.json({ themes: themes.filter((t) => t.theme).map((t) => ({ key: t.theme, count: t._count._all })), priorities: prios.map((p) => ({ key: p.priority, count: p._count._all })) });
});

// Digest : synthèse chiffrée de la veille sur une période (jours).
router.get("/meta/digest", requirePerm("veille", "viewer"), async (req, res) => {
  const days = Math.min(parseInt(req.query.days || "7", 10) || 7, 90);
  const since = new Date(Date.now() - days * 864e5);
  const [total, byPriority, byTheme, topCves, newIocs] = await Promise.all([
    prisma.feedItem.count({ where: { createdAt: { gte: since } } }),
    prisma.feedItem.groupBy({ by: ["priority"], where: { createdAt: { gte: since } }, _count: { _all: true } }),
    prisma.feedItem.groupBy({ by: ["theme"], where: { createdAt: { gte: since } }, _count: { _all: true } }),
    prisma.cve.findMany({ where: { publishedAt: { gte: since } }, orderBy: [{ publishedAt: "desc" }, { priorityScore: "desc" }], take: 10, select: { id: true, severity: true, cvssScore: true, epss: true, kev: true, priorityScore: true, publishedAt: true } }),
    prisma.ioc.count({ where: { createdAt: { gte: since } } }),
  ]);
  res.json({
    period: { days, since },
    total,
    byPriority: byPriority.map((p) => ({ key: p.priority, count: p._count._all })),
    byTheme: byTheme.filter((t) => t.theme).map((t) => ({ key: t.theme, count: t._count._all })),
    topCves, newIocs,
  });
});

export default router;
