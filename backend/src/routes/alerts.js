import { Router } from "express";
import { prisma } from "../db.js";
import { requireAuth } from "../auth/middleware.js";
import { requirePerm } from "../auth/permissions.js";
import { audit } from "../audit.js";

const router = Router();
router.use(requireAuth);

router.get("/", requirePerm("siem", "viewer"), async (req, res) => {
  const { status, severity, skip = 0, take = 100 } = req.query; const where = {};
  if (status) where.status = status;
  if (severity) where.severity = severity;
  const [total, items] = await Promise.all([
    prisma.alert.count({ where }),
    prisma.alert.findMany({ where, orderBy: { createdAt: "desc" }, skip: Number(skip), take: Math.min(Number(take), 300) }),
  ]);
  res.json({ total, items });
});
router.get("/:id", requirePerm("siem", "viewer"), async (req, res) => {
  const a = await prisma.alert.findUnique({ where: { id: req.params.id } });
  a ? res.json(a) : res.status(404).json({ error: "Introuvable" });
});
router.post("/", requirePerm("siem", "modificateur"), async (req, res) => {
  const { title, severity, source, host, detail } = req.body || {};
  if (!title) return res.status(400).json({ error: "title requis" });
  const a = await prisma.alert.create({ data: { title, severity, source: source || "manuel", host, detail } });
  audit(req, "alert.create", { entity: "alert", entityId: a.id });
  res.status(201).json(a);
});
router.patch("/:id", requirePerm("siem", "modificateur"), async (req, res) => {
  const { status, assignee, huntId } = req.body || {};
  const a = await prisma.alert.update({ where: { id: req.params.id }, data: { status, assignee, huntId } }).catch(() => null);
  a ? res.json(a) : res.status(404).json({ error: "Introuvable" });
});

export default router;
