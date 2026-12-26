// Automatisation CTI : promeut les IOC extraits de la veille, enrichit les IOC
// (réputation), et corrèle les IOC actifs avec les logs/SIEM (alertes).
// Les connecteurs d'IOC prêts à l'emploi (ThreatFox/URLhaus/Feodo) alimentent
// déjà la table Ioc via le pipeline de veille ; ce module ajoute les briques
// manquantes et les enchaîne quotidiennement.
import { prisma } from "../db.js";
import { env } from "../env.js";
import { getSiem, siemEnabled } from "../siem/adapter.js";
import { getSetting, setSetting, getApiKeys } from "../settings.js";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function fetchJson(url, opts = {}) {
  if (!env.FEED_ALLOW_EGRESS) throw new Error("egress-disabled");
  const res = await fetch(url, { headers: { "User-Agent": "Louloute-CTI/1.0", Accept: "application/json", ...(opts.headers || {}) }, method: opts.method || "GET", body: opts.body });
  if (!res.ok) throw new Error(`http ${res.status}`);
  return res.json();
}

const sevFromScore = (s) => (s >= 85 ? "critique" : s >= 65 ? "élevé" : s >= 40 ? "moyen" : "faible");

// --- 1) Promotion : IOC extraits des articles de veille -> table Ioc ---------
export async function promoteFeedIocs({ sinceHours = 26 } = {}) {
  const since = new Date(Date.now() - sinceHours * 3600 * 1000);
  const items = await prisma.feedItem.findMany({
    where: { createdAt: { gte: since }, NOT: { iocRefs: { equals: null } } },
    select: { id: true, title: true, iocRefs: true },
    take: 2000,
  });
  let promoted = 0;
  for (const it of items) {
    const refs = Array.isArray(it.iocRefs) ? it.iocRefs : [];
    for (const r of refs) {
      if (!r?.type || !r?.value) continue;
      try {
        await prisma.ioc.upsert({
          where: { type_value: { type: r.type, value: r.value } },
          update: { lastSeen: new Date() },
          create: {
            type: r.type, value: r.value,
            sourceRef: `Veille : ${it.title.slice(0, 80)}`,
            confidence: "moyenne", severity: "moyen", score: 45,
            description: "Extrait automatiquement d'un article de veille",
          },
        });
        promoted++;
      } catch { /* doublon/format : ignoré */ }
    }
  }
  return { promoted, scannedItems: items.length };
}

// --- 2) Enrichissement : réputation (OTX / abuse.ch) -------------------------
// Enrichit les IOC réseau/hachage encore « bruts » (score par défaut) vus récemment.
async function enrichOne(ioc) {
  let score = null, tags = [], desc = null;
  const v = ioc.value;
  const keys = await getApiKeys();
  try {
    // OTX (si clé) : nombre de pulses = signal de réputation, tous types.
    if (keys.otx) {
      const section = ioc.type === "ip" ? "IPv4" : ioc.type === "domain" ? "domain" : ioc.type === "url" ? "url" : ["md5", "sha1", "sha256"].includes(ioc.type) ? "file" : null;
      if (section) {
        const enc = section === "url" ? encodeURIComponent(v) : v;
        const j = await fetchJson(`https://otx.alienvault.com/api/v1/indicators/${section}/${enc}/general`, { headers: { "X-OTX-API-KEY": keys.otx } });
        const pulses = j?.pulse_info?.count || 0;
        if (pulses > 0) { score = Math.min(95, 55 + pulses * 5); tags.push("otx"); desc = `${pulses} pulse(s) OTX`; }
      }
    }
    // abuse.ch URLhaus : lookup host (domaine/URL) — sans clé requise.
    if (score === null && (ioc.type === "domain" || ioc.type === "url")) {
      const host = ioc.type === "url" ? (() => { try { return new URL(v).hostname; } catch { return v; } })() : v;
      const j = await fetchJson("https://urlhaus-api.abuse.ch/v1/host/", { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: `host=${encodeURIComponent(host)}` }).catch(() => null);
      if (j && j.query_status === "ok" && Number(j.url_count) > 0) { score = 85; tags.push("urlhaus"); desc = `${j.url_count} URL malveillante(s) connue(s) sur cet hôte`; }
    }
  } catch { /* enrichissement best-effort */ }
  const data = { updatedAt: new Date() };
  if (score !== null) { data.score = score; data.severity = sevFromScore(score); data.confidence = score >= 80 ? "haute" : "moyenne"; if (desc) data.description = desc; }
  else { data.description = ioc.description || null; } // marque comme traité sans surécrire
  await prisma.ioc.update({ where: { id: ioc.id }, data }).catch(() => {});
  return score !== null;
}

export async function enrichNewIocs({ limit = 150, sinceHours = 26 } = {}) {
  if (!env.FEED_ALLOW_EGRESS) return { enriched: 0, skipped: "egress-disabled" };
  const since = new Date(Date.now() - sinceHours * 3600 * 1000);
  const iocs = await prisma.ioc.findMany({
    where: { status: "actif", score: 45, updatedAt: { gte: since }, type: { in: ["ip", "domain", "url", "md5", "sha1", "sha256"] } },
    take: limit, orderBy: { lastSeen: "desc" },
  });
  let enriched = 0;
  for (const ioc of iocs) { if (await enrichOne(ioc)) enriched++; await sleep(120); }
  return { enriched, examined: iocs.length };
}

// --- 3) Corrélation : IOC actifs vs logs/SIEM -> alertes --------------------
export async function correlateIocs({ limit = 400, lookbackHours = 24 } = {}) {
  const siem = getSiem();
  const iocs = await prisma.ioc.findMany({
    where: { status: "actif", type: { in: ["ip", "domain", "url", "md5", "sha1", "sha256"] } },
    orderBy: { lastSeen: "desc" }, take: limit,
  });
  let matches = 0, alerts = 0;
  const since = new Date(Date.now() - lookbackHours * 3600 * 1000);
  for (const ioc of iocs) {
    let hits;
    try { hits = await siem.search({ query: ioc.value, size: 3 }); } catch { continue; }
    const total = hits?.total || 0;
    if (!total) continue;
    matches++;
    await prisma.ioc.update({ where: { id: ioc.id }, data: { sightingsCount: { increment: total }, lastSightingAt: new Date() } }).catch(() => {});
    // Éviter les doublons : une alerte ouverte par IOC sur la fenêtre.
    const existing = await prisma.alert.findFirst({ where: { ruleId: `ioc:${ioc.id}`, createdAt: { gte: since }, status: { not: "close" } } });
    if (existing) continue;
    const h = hits.hits?.[0] || {};
    await prisma.alert.create({ data: {
      title: `IOC détecté dans les logs : ${ioc.type} ${ioc.value.slice(0, 80)}`,
      severity: ioc.severity || "moyen", source: "corrélation CTI", ruleId: `ioc:${ioc.id}`,
      host: h.host || null,
      detail: `${total} occurrence(s) dans ${siemEnabled() ? "le SIEM" : "les logs locaux"}. IOC : ${ioc.description || ioc.sourceRef || ""}`.slice(0, 500),
      raw: { iocId: ioc.id, value: ioc.value, sample: h },
    } }).catch(() => {});
    alerts++;
  }
  return { examined: iocs.length, matches, alerts };
}

// --- Orchestration quotidienne ---------------------------------------------
export async function runDailyCti(trigger = "scheduled") {
  const started = Date.now();
  const out = { trigger, at: new Date().toISOString() };
  try { out.promote = await promoteFeedIocs(); } catch (e) { out.promote = { error: String(e.message) }; }
  try { out.enrich = await enrichNewIocs(); } catch (e) { out.enrich = { error: String(e.message) }; }
  try { out.correlate = await correlateIocs(); } catch (e) { out.correlate = { error: String(e.message) }; }
  out.durationMs = Date.now() - started;
  await setSetting("cti_auto_last", JSON.stringify(out)).catch(() => {});
  console.log(`[cti] auto terminé en ${Math.round(out.durationMs / 1000)}s — promus:${out.promote?.promoted ?? "?"} enrichis:${out.enrich?.enriched ?? "?"} alertes:${out.correlate?.alerts ?? "?"}`);
  return out;
}

export async function lastCtiRun() {
  const raw = await getSetting("cti_auto_last", null);
  try { return raw ? JSON.parse(raw) : null; } catch { return null; }
}
