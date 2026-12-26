import { Router } from "express";
import { prisma } from "../db.js";
import { requireAuth } from "../auth/middleware.js";
import { requirePerm } from "../auth/permissions.js";
import { audit } from "../audit.js";
import {
  normalize, detectType, refang, defang, extractIocs,
  toStixBundle, toCsv, normalizeTlp,
} from "../cti/ioc-utils.js";

const router = Router();
router.use(requireAuth);

// --- Import en masse d'IOC (texte collé ou CSV) ----------------------------
// Body : { text, defanged?, severity?, confidence?, tlp?, campaignId?, sourceRef? }
router.post("/iocs/bulk", requirePerm("cti", "modificateur"), async (req, res, next) => {
  try {
    const { text = "", severity = "moyen", confidence = "moyenne", tlp = "AMBER", campaignId, sourceRef = "import" } = req.body || {};
    if (!text.trim()) return res.status(400).json({ error: "Aucun contenu à importer" });

    // Deux modes : lignes "type,value" (CSV) ou extraction libre depuis le texte.
    const lines = text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    const candidates = [];
    let csvMode = lines.length > 0 && lines.every((l) => l.includes(",") || l.includes(";") || l.includes("\t"));

    if (csvMode) {
      for (const line of lines) {
        const [a, b] = line.split(/[,;\t]/).map((x) => x.trim());
        if (b) { const n = normalize(b, a.toLowerCase()); if (n.ok) candidates.push(n); }
        else { const t = detectType(a); if (t) { const n = normalize(a, t); if (n.ok) candidates.push(n); } }
      }
    }
    if (!csvMode || candidates.length === 0) {
      for (const i of extractIocs(refang(text))) candidates.push(i);
    }

    // Déduplication interne
    const seen = new Set();
    const uniq = candidates.filter((c) => { const k = `${c.type}:${c.value}`; if (seen.has(k)) return false; seen.add(k); return true; });

    let created = 0, skipped = 0;
    const createdItems = [];
    for (const c of uniq) {
      try {
        const ioc = await prisma.ioc.create({
          data: { type: c.type, value: c.value, severity, confidence, tlp: normalizeTlp(tlp), campaignId: campaignId || null, sourceRef },
        });
        created++; createdItems.push({ id: ioc.id, type: ioc.type, value: ioc.value });
      } catch (e) { if (e.code === "P2002") skipped++; }
    }
    audit(req, "ioc.bulk_import", { details: { created, skipped, total: uniq.length } });
    res.json({ detected: candidates.length, unique: uniq.length, created, skipped, items: createdItems });
  } catch (e) { next(e); }
});

// --- Aperçu de defang/refang (outil analyste) ------------------------------
router.post("/iocs/defang", requirePerm("cti", "viewer"), (req, res) => {
  const { value = "", type } = req.body || {};
  res.json({ refanged: refang(value), defanged: defang(value, type || detectType(value) || ""), detectedType: detectType(value) });
});

// --- Extraction d'IOC depuis un texte libre --------------------------------
router.post("/iocs/extract", requirePerm("cti", "viewer"), (req, res) => {
  const { text = "" } = req.body || {};
  res.json({ iocs: extractIocs(refang(text)) });
});

// --- Relations IOC <-> IOC -------------------------------------------------
router.post("/iocs/:id/relations", requirePerm("cti", "modificateur"), async (req, res, next) => {
  try {
    const { toId, relation = "lié" } = req.body || {};
    if (!toId) return res.status(400).json({ error: "toId requis" });
    const rel = await prisma.iocRelation.upsert({
      where: { fromId_toId_relation: { fromId: req.params.id, toId, relation } },
      update: {}, create: { fromId: req.params.id, toId, relation },
    });
    res.status(201).json(rel);
  } catch (e) { next(e); }
});
router.get("/iocs/:id/relations", requirePerm("cti", "viewer"), async (req, res, next) => {
  try {
    const rels = await prisma.iocRelation.findMany({
      where: { OR: [{ fromId: req.params.id }, { toId: req.params.id }] },
      include: { from: { select: { id: true, type: true, value: true } }, to: { select: { id: true, type: true, value: true } } },
    });
    res.json(rels);
  } catch (e) { next(e); }
});

// --- Pivot : tout ce qui gravite autour d'un IOC ---------------------------
router.get("/iocs/:id/pivot", requirePerm("cti", "viewer"), async (req, res, next) => {
  try {
    const ioc = await prisma.ioc.findUnique({ where: { id: req.params.id }, include: { campaign: { include: { actor: true } }, tags: true } });
    if (!ioc) return res.status(404).json({ error: "Introuvable" });
    const sameCampaign = ioc.campaignId
      ? await prisma.ioc.findMany({ where: { campaignId: ioc.campaignId, id: { not: ioc.id } }, take: 50, select: { id: true, type: true, value: true, severity: true } })
      : [];
    const alerts = await prisma.alert.findMany({ where: { raw: { path: ["iocId"], equals: ioc.id } }, take: 20 }).catch(() => []);
    const relations = await prisma.iocRelation.findMany({ where: { OR: [{ fromId: ioc.id }, { toId: ioc.id }] }, include: { from: { select: { id: true, type: true, value: true } }, to: { select: { id: true, type: true, value: true } } } });
    res.json({ ioc, campaign: ioc.campaign, actor: ioc.campaign?.actor || null, sameCampaign, alerts, relations, sightings: ioc.sightingsCount });
  } catch (e) { next(e); }
});

// --- Exports ---------------------------------------------------------------
router.get("/export/stix", requirePerm("cti", "viewer"), async (req, res, next) => {
  try {
    const where = {};
    if (req.query.campaignId) where.campaignId = req.query.campaignId;
    if (req.query.status) where.status = req.query.status;
    const [iocs, campaigns, actors] = await Promise.all([
      prisma.ioc.findMany({ where, take: 5000 }),
      req.query.campaignId ? prisma.campaign.findMany({ where: { id: req.query.campaignId } }) : prisma.campaign.findMany({ take: 500 }),
      prisma.actor.findMany({ take: 500 }),
    ]);
    const bundle = toStixBundle(iocs, campaigns, actors);
    res.setHeader("Content-Type", "application/json");
    res.setHeader("Content-Disposition", `attachment; filename="louloute-cti-stix-${Date.now()}.json"`);
    res.send(JSON.stringify(bundle, null, 2));
  } catch (e) { next(e); }
});

router.get("/export/csv", requirePerm("cti", "viewer"), async (req, res, next) => {
  try {
    const what = req.query.type || "iocs";
    let csv;
    if (what === "iocs") {
      const iocs = await prisma.ioc.findMany({ take: 10000, include: { campaign: { select: { name: true } } } });
      csv = toCsv(iocs, [
        { label: "type", key: "type" }, { label: "value", key: "value" },
        { label: "severity", key: "severity" }, { label: "confidence", key: "confidence" },
        { label: "tlp", key: "tlp" }, { label: "status", key: "status" },
        { label: "score", key: "score" }, { label: "sightings", key: "sightingsCount" },
        { label: "campaign", get: (r) => r.campaign?.name || "" },
        { label: "firstSeen", get: (r) => r.firstSeen?.toISOString() || "" },
        { label: "lastSeen", get: (r) => r.lastSeen?.toISOString() || "" },
        { label: "description", key: "description" },
      ]);
    } else {
      const cves = await prisma.cve.findMany({ take: 10000, orderBy: { priorityScore: "desc" } });
      csv = toCsv(cves, [
        { label: "id", key: "id" }, { label: "severity", key: "severity" },
        { label: "cvss", key: "cvssScore" }, { label: "epss", key: "epss" },
        { label: "kev", get: (r) => (r.kev ? "oui" : "non") },
        { label: "exploit", get: (r) => (r.exploitAvailable ? "oui" : "non") },
        { label: "priority", key: "priorityScore" },
        { label: "published", get: (r) => r.publishedAt?.toISOString() || "" },
        { label: "description", key: "description" },
      ]);
    }
    res.setHeader("Content-Type", "text/csv; charset=utf-8");
    res.setHeader("Content-Disposition", `attachment; filename="louloute-${what}-${Date.now()}.csv"`);
    res.send(csv);
  } catch (e) { next(e); }
});

export default router;
