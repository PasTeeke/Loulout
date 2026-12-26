import { Router } from "express";
import { env } from "../env.js";
import { ingestBatch } from "../siem/ingest.js";
import { sameSecret } from "../link.js";

const router = Router();

// POST /api/ingest — collecteurs (Filebeat/Winlogbeat/scripts). Auth Bearer INGEST_TOKEN.
router.post("/", async (req, res, next) => {
  try {
    if (!env.INGEST_TOKEN) return res.status(503).json({ error: "Ingestion native désactivée (INGEST_TOKEN non défini)." });
    const token = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
    if (!sameSecret(token, env.INGEST_TOKEN)) return res.status(401).json({ error: "Jeton d'ingestion invalide" });

    let events = req.body;
    if (typeof events === "string") events = events.split("\n").filter(Boolean).map((l) => { try { return JSON.parse(l); } catch { return { message: l }; } });
    if (!Array.isArray(events)) events = [events];
    if (events.length > 1000) return res.status(413).json({ error: "Lot trop volumineux (max 1000 événements)" });

    const out = await ingestBatch(events);
    res.json(out);
  } catch (e) { next(e); }
});

export default router;
