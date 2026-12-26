// Ce que l'interface demande à Quintus, au nom de l'utilisateur connecté.
import { Router } from "express";
import { requireAuth } from "../auth/middleware.js";
import { requirePerm } from "../auth/permissions.js";
import { askQuintus } from "../services/quintus.js";
import { audit } from "../audit.js";

const router = Router();
router.use(requireAuth);
const relay = (fn) => async (req, res) => { try { res.json(await fn(req)); } catch (e) { res.status([404, 403, 409].includes(e.status) ? e.status : 502).json({ error: e.message }); } };

router.get("/asset", requirePerm("siem", "viewer"), relay((req) => askQuintus(`/asset?target=${encodeURIComponent(String(req.query.target || ""))}`)));
router.post("/scan", requirePerm("siem", "modificateur"), relay(async (req) => {
  const target = String(req.body?.target || "");
  const r = await askQuintus("/scan", { target, user: req.user.email });
  audit(req, "quintus.scan", { entity: "asset", entityId: target });
  return r;
}));

export default router;
