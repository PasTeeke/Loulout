import { Router } from "express";
import { prisma } from "../db.js";
import { requireAuth } from "../auth/middleware.js";
import { requirePerm } from "../auth/permissions.js";
import { crudRouter } from "./_crud.js";
import { audit } from "../audit.js";
import { cveInPark, getPark, getOwnPark, getSeenPark, savePark } from "../cti/park.js";
import { coverage } from "../cti/attack.js";

const router = Router();

router.use("/cve", crudRouter({
  // Filtre « Mon parc ». Sans logiciel déclaré, il ne rend rien.
  narrow: async (filters) => { const { mine } = filters; delete filters.mine; return mine ? [cveInPark(await getPark())] : []; },
  model: "cve", module: "veille", searchable: ["id", "description", "affectedProducts"], orderBy: [{ publishedAt: "desc" }, { priorityScore: "desc" }], sorts: { "Plus graves": [{ priorityScore: "desc" }, { publishedAt: "desc" }], "Score CVSS": [{ cvssScore: "desc" }, { publishedAt: "desc" }] } }));
router.use("/cwe", crudRouter({ model: "cwe", module: "veille", searchable: ["id", "name", "description"], orderBy: [{ id: "asc" }] }));
router.use("/cpe", crudRouter({ model: "cpe", module: "veille", searchable: ["cpe23", "vendor", "product"], orderBy: [{ vendor: "asc" }] }));
router.use("/ttp", crudRouter({ model: "ttp", module: "cti", searchable: ["id", "name", "tactic", "description"], orderBy: [{ id: "asc" }] }));
router.use("/actors", crudRouter({ model: "actor", module: "cti", searchable: ["name", "aliases", "origin"], orderBy: [{ name: "asc" }], include: { campaigns: true } }));
router.use("/tags", crudRouter({ model: "tag", module: "cti", searchable: ["label"], orderBy: [{ label: "asc" }] }));

router.get("/park", requirePerm("veille", "viewer"), async (_req, res) => res.json({ products: await getOwnPark(), seen: await getSeenPark() }));
router.put("/park", requirePerm("veille", "modificateur"), async (req, res) => {
  await savePark(req.body?.products);
  audit(req, "park.update", {});
  res.json({ products: await getPark() });
});
router.get("/coverage", requirePerm("cti", "viewer"), async (_req, res) => res.json(await coverage()));

const ioc = Router(); ioc.use(requireAuth);
ioc.get("/", requirePerm("cti", "viewer"), async (req, res) => {
  const { q, type, status, skip = 0, take = 100 } = req.query;
  const where = {};
  if (q) where.OR = [{ value: { contains: String(q), mode: "insensitive" } }, { description: { contains: String(q), mode: "insensitive" } }];
  if (type) where.type = type;
  if (status) where.status = status;
  const [total, items] = await Promise.all([
    prisma.ioc.count({ where }),
    prisma.ioc.findMany({ where, orderBy: { lastSeen: "desc" }, include: { campaign: { select: { id: true, name: true } }, tags: true }, skip: Number(skip), take: Math.min(Number(take), 500) }),
  ]);
  res.json({ total, items });
});
ioc.get("/:id", requirePerm("cti", "viewer"), async (req, res) => {
  const it = await prisma.ioc.findUnique({ where: { id: req.params.id }, include: { campaign: true, tags: true } });
  it ? res.json(it) : res.status(404).json({ error: "Introuvable" });
});
ioc.post("/", requirePerm("cti", "modificateur"), async (req, res) => {
  const { type, value, description, confidence, tlp, severity, status, campaignId, sourceRef } = req.body || {};
  if (!type || !value) return res.status(400).json({ error: "type et value requis" });
  try {
    const it = await prisma.ioc.create({ data: { type, value, description, confidence, tlp, severity, status, campaignId: campaignId || null, sourceRef: sourceRef || "manuel" } });
    audit(req, "ioc.create", { entity: "ioc", entityId: it.id });
    res.status(201).json(it);
  } catch (e) { res.status(e.code === "P2002" ? 409 : 500).json({ error: e.code === "P2002" ? "IOC déjà présent" : "Erreur" }); }
});
ioc.put("/:id", requirePerm("cti", "modificateur"), async (req, res) => {
  const { description, confidence, tlp, severity, status, campaignId } = req.body || {};
  const it = await prisma.ioc.update({ where: { id: req.params.id }, data: { description, confidence, tlp, severity, status, campaignId: campaignId === undefined ? undefined : campaignId || null, lastSeen: new Date() } }).catch(() => null);
  it ? res.json(it) : res.status(404).json({ error: "Introuvable" });
});
ioc.delete("/:id", requirePerm("cti", "modificateur"), async (req, res) => {
  await prisma.ioc.delete({ where: { id: req.params.id } }).catch(() => {});
  res.status(204).end();
});
router.use("/iocs", ioc);

const camp = Router(); camp.use(requireAuth);
camp.get("/", requirePerm("cti", "viewer"), async (req, res) => {
  const { q, status } = req.query; const where = {};
  if (q) where.name = { contains: String(q), mode: "insensitive" };
  if (status) where.status = status;
  const items = await prisma.campaign.findMany({ where, orderBy: { updatedAt: "desc" }, include: { actor: { select: { id: true, name: true } }, _count: { select: { iocs: true, ttps: true } } } });
  res.json({ total: items.length, items });
});
camp.get("/:id", requirePerm("cti", "viewer"), async (req, res) => {
  const c = await prisma.campaign.findUnique({ where: { id: req.params.id }, include: { actor: true, iocs: true, ttps: { include: { ttp: true } }, tags: true } });
  c ? res.json(c) : res.status(404).json({ error: "Introuvable" });
});
camp.post("/", requirePerm("cti", "modificateur"), async (req, res) => {
  const { name, description, status, severity, actorId, firstSeen, lastSeen } = req.body || {};
  if (!name) return res.status(400).json({ error: "name requis" });
  const c = await prisma.campaign.create({ data: { name, description, status, severity, actorId: actorId || null, firstSeen: firstSeen ? new Date(firstSeen) : null, lastSeen: lastSeen ? new Date(lastSeen) : null } });
  audit(req, "campaign.create", { entity: "campaign", entityId: c.id });
  res.status(201).json(c);
});
camp.put("/:id", requirePerm("cti", "modificateur"), async (req, res) => {
  const { name, description, status, severity, actorId } = req.body || {};
  const c = await prisma.campaign.update({ where: { id: req.params.id }, data: { name, description, status, severity, actorId: actorId === undefined ? undefined : actorId || null } }).catch(() => null);
  c ? res.json(c) : res.status(404).json({ error: "Introuvable" });
});
camp.delete("/:id", requirePerm("cti", "modificateur"), async (req, res) => {
  await prisma.campaign.delete({ where: { id: req.params.id } }).catch(() => {});
  res.status(204).end();
});
camp.post("/:id/ttps/:ttpId", requirePerm("cti", "modificateur"), async (req, res) => {
  if (!(await prisma.ttp.findUnique({ where: { id: req.params.ttpId } }))) return res.status(404).json({ error: "Technique inconnue du catalogue ATT&CK" });
  await prisma.campaignTtp.upsert({ where: { campaignId_ttpId: { campaignId: req.params.id, ttpId: req.params.ttpId } }, update: {}, create: { campaignId: req.params.id, ttpId: req.params.ttpId } });
  res.json({ ok: true });
});
camp.delete("/:id/ttps/:ttpId", requirePerm("cti", "modificateur"), async (req, res) => {
  await prisma.campaignTtp.delete({ where: { campaignId_ttpId: { campaignId: req.params.id, ttpId: req.params.ttpId } } }).catch(() => {});
  res.status(204).end();
});
router.use("/campaigns", camp);

// --- Automatisation CTI : statut + lancement manuel -------------------------
router.get("/auto/status", requirePerm("cti", "viewer"), async (_req, res, next) => {
  try {
    const { lastCtiRun } = await import("../cti/auto.js");
    const last = await lastCtiRun();
    const [iocTotal, iocActive, alerts24] = await Promise.all([
      prisma.ioc.count(),
      prisma.ioc.count({ where: { status: "actif" } }),
      prisma.alert.count({ where: { source: "corrélation CTI", createdAt: { gte: new Date(Date.now() - 86400000) } } }),
    ]);
    res.json({ last, stats: { iocTotal, iocActive, alerts24 } });
  } catch (e) { next(e); }
});

router.post("/auto/run", requirePerm("cti", "modificateur"), async (req, res, next) => {
  try {
    const { runDailyCti } = await import("../cti/auto.js");
    audit(req, "cti.auto_run", {});
    const out = await runDailyCti("manuel");
    res.json(out);
  } catch (e) { next(e); }
});

export default router;
