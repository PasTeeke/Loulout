import { Router } from "express";
import { prisma } from "../db.js";
import { requireAuth } from "../auth/middleware.js";
import { requireAdmin } from "../auth/permissions.js";
import { audit } from "../audit.js";

const router = Router();

router.get("/", requireAuth, async (_req, res) => {
  res.json(await prisma.module.findMany({ orderBy: { sortOrder: "asc" } }));
});

router.patch("/:key", requireAuth, requireAdmin, async (req, res) => {
  const { enabled, label, description, category, sortOrder } = req.body || {};
  const data = {};
  if (enabled != null) data.enabled = !!enabled;
  if (label != null) data.label = label;
  if (description != null) data.description = description;
  if (category != null) data.category = category;
  if (sortOrder != null) data.sortOrder = Number(sortOrder);
  const m = await prisma.module.update({ where: { key: req.params.key }, data }).catch(() => null);
  if (!m) return res.status(404).json({ error: "Module introuvable" });
  audit(req, "module.update", { entity: "module", entityId: m.key, details: data });
  res.json(m);
});

export default router;
