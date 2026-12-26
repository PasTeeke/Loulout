import { Router } from "express";
import { requireAuth } from "../auth/middleware.js";
import { requirePerm } from "../auth/permissions.js";
import { getSiem } from "../siem/adapter.js";

const router = Router();
router.use(requireAuth, requirePerm("siem", "viewer"));

router.get("/health", async (_req, res, next) => { try { res.json(await getSiem().health()); } catch (e) { next(e); } });
router.get("/search", async (req, res, next) => {
  try { res.json(await getSiem().search({ query: req.query.q || "", from: Number(req.query.from) || 0, size: Number(req.query.size) || 50 })); }
  catch (e) { next(e); }
});
router.get("/stats", async (_req, res, next) => { try { res.json(await getSiem().stats()); } catch (e) { next(e); } });

export default router;
