import { Router } from "express";
import { prisma } from "../db.js";
import { requireAuth } from "../auth/middleware.js";

const router = Router();
router.use(requireAuth);

router.get("/", async (req, res) => {
  res.json(await prisma.favorite.findMany({ where: { userId: req.user.sub }, orderBy: { createdAt: "desc" } }));
});
router.post("/", async (req, res) => {
  const { entityType, entityId, label } = req.body || {};
  if (!entityType || !entityId) return res.status(400).json({ error: "entityType et entityId requis" });
  const f = await prisma.favorite.upsert({
    where: { userId_entityType_entityId: { userId: req.user.sub, entityType, entityId } },
    update: { label: label || null }, create: { userId: req.user.sub, entityType, entityId, label: label || null },
  });
  res.status(201).json(f);
});
router.delete("/:id", async (req, res) => {
  await prisma.favorite.deleteMany({ where: { id: req.params.id, userId: req.user.sub } });
  res.status(204).end();
});

export default router;
