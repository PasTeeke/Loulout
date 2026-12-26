import { Router } from "express";
import { requireAuth } from "../auth/middleware.js";
import { requireAdmin } from "../auth/permissions.js";
import { listAudit } from "../audit.js";

const router = Router();
router.use(requireAuth, requireAdmin);

router.get("/", async (req, res) => {
  const limit = Math.min(parseInt(req.query.limit || "200", 10) || 200, 1000);
  res.json(await listAudit(limit));
});

export default router;
