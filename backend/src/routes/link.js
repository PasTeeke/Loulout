// Envois de Quintus, avec la clé de liaison.
import { Router } from "express";
import { linkAuth } from "../link.js";
import { quintusConfig, applyAsset } from "../services/quintus.js";

const router = Router();
router.use(linkAuth(async () => (await quintusConfig()).key));
router.get("/", (_req, res) => res.json({ app: "louloute" }));
router.post("/asset", async (req, res) => res.json(await applyAsset(req.body)));

export default router;
