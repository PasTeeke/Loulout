import { Router } from "express";
import { prisma } from "../db.js";
import { requireAuth } from "../auth/middleware.js";
import { requirePerm } from "../auth/permissions.js";
import { getSiem } from "../siem/adapter.js";
import { audit } from "../audit.js";

const router = Router();
router.use(requireAuth);

router.get("/", requirePerm("hunting", "viewer"), async (req, res) => {
  const { status } = req.query; const where = status ? { status } : {};
  const items = await prisma.hunt.findMany({ where, orderBy: { updatedAt: "desc" }, include: { owner: { select: { displayName: true } }, _count: { select: { queries: true, notes: true } } } });
  res.json({ total: items.length, items });
});
router.get("/:id", requirePerm("hunting", "viewer"), async (req, res) => {
  const h = await prisma.hunt.findUnique({ where: { id: req.params.id }, include: { owner: { select: { displayName: true } }, queries: true, notes: { include: { author: { select: { displayName: true } } }, orderBy: { createdAt: "asc" } } } });
  h ? res.json(h) : res.status(404).json({ error: "Introuvable" });
});
router.post("/", requirePerm("hunting", "modificateur"), async (req, res) => {
  const { title, hypothesis, status, priority, mitreTtps } = req.body || {};
  if (!title) return res.status(400).json({ error: "title requis" });
  const h = await prisma.hunt.create({ data: { title, hypothesis, status, priority, mitreTtps, ownerId: req.user.sub } });
  audit(req, "hunt.create", { entity: "hunt", entityId: h.id });
  res.status(201).json(h);
});
router.put("/:id", requirePerm("hunting", "modificateur"), async (req, res) => {
  const { title, hypothesis, status, priority, mitreTtps, findings } = req.body || {};
  const h = await prisma.hunt.update({ where: { id: req.params.id }, data: { title, hypothesis, status, priority, mitreTtps, findings } }).catch(() => null);
  h ? res.json(h) : res.status(404).json({ error: "Introuvable" });
});
router.delete("/:id", requirePerm("hunting", "modificateur"), async (req, res) => {
  await prisma.hunt.delete({ where: { id: req.params.id } }).catch(() => {});
  res.status(204).end();
});

router.post("/:id/notes", requirePerm("hunting", "modificateur"), async (req, res) => {
  const { body } = req.body || {};
  if (!body) return res.status(400).json({ error: "body requis" });
  const n = await prisma.huntNote.create({ data: { huntId: req.params.id, authorId: req.user.sub, body } });
  res.status(201).json(n);
});

router.post("/:id/queries", requirePerm("hunting", "modificateur"), async (req, res) => {
  const { name, engine, query, description } = req.body || {};
  if (!name || !query) return res.status(400).json({ error: "name et query requis" });
  const q = await prisma.savedQuery.create({ data: { name, engine: engine || "siem", query, description, huntId: req.params.id, ownerId: req.user.sub } });
  res.status(201).json(q);
});
router.post("/queries/:qid/run", requirePerm("hunting", "viewer"), async (req, res, next) => {
  try {
    const q = await prisma.savedQuery.findUnique({ where: { id: req.params.qid } });
    if (!q) return res.status(404).json({ error: "Requête introuvable" });
    const result = await getSiem().search({ query: q.query, size: 100 });
    await prisma.savedQuery.update({ where: { id: q.id }, data: { lastResult: { total: result.total, at: new Date().toISOString() } } });
    res.json(result);
  } catch (e) { next(e); }
});

export default router;
