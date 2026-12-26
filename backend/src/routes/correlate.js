import { Router } from "express";
import { requireAuth } from "../auth/middleware.js";
import { requirePerm } from "../auth/permissions.js";
import { neighborhood, link, unlink, ENTITY_TYPES } from "../correlate/engine.js";
import { audit } from "../audit.js";

const router = Router();
router.use(requireAuth, requirePerm("correlation", "viewer"));

router.get("/types", (_req, res) => res.json(ENTITY_TYPES));

router.get("/:type/:id", async (req, res, next) => {
  try {
    if (!ENTITY_TYPES.includes(req.params.type)) return res.status(400).json({ error: "Type inconnu" });
    res.json(await neighborhood(req.params.type, req.params.id));
  } catch (e) { next(e); }
});

router.post("/link", requirePerm("correlation", "modificateur"), async (req, res, next) => {
  try {
    const { fromType, fromId, toType, toId, relation, note } = req.body || {};
    if (!fromType || !fromId || !toType || !toId) return res.status(400).json({ error: "fromType/fromId/toType/toId requis" });
    const l = await link({ fromType, fromId, toType, toId, relation, note, createdBy: req.user.email });
    audit(req, "correlation.link", { details: { fromType, fromId, toType, toId } });
    res.status(201).json(l);
  } catch (e) { next(e); }
});
router.delete("/link/:id", requirePerm("correlation", "modificateur"), async (req, res) => {
  await unlink(req.params.id);
  res.status(204).end();
});

export default router;
