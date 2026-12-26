// Ingestion native de logs (SIEM_PROVIDER=none) : normalisation ECS-like,
// stockage (LogEvent) et corrélation IOC -> alerte.
import { prisma } from "../db.js";
import { IOC_LOG_TYPES, containsIoc, raiseByHost } from "../cti/ioc-alerts.js";

const SEV = new Set(["critical", "high", "medium", "low", "info", "critique", "élevé", "moyen", "faible"]);

export function normalize(ev = {}) {
  const host = ev.host?.name || ev.host || ev.hostname || ev.computer || ev.source_host || null;
  const source = ev.event?.module || ev.source || ev.facility || ev.log?.file?.path || ev.channel || "app";
  let severity = String(ev.log?.level || ev.level || ev.severity || "info").toLowerCase();
  if (!SEV.has(severity)) severity = "info";
  const message =
    ev.message || ev.full_log || ev.msg || ev.EventData || (typeof ev === "string" ? ev : JSON.stringify(ev).slice(0, 2000));
  const ts = ev["@timestamp"] || ev.timestamp || ev.ts || new Date().toISOString();
  return { ts: new Date(ts), host, source: String(source).slice(0, 120), severity, message: String(message).slice(0, 4000), fields: ev };
}

export async function ingestBatch(events = []) {
  const norm = events.map(normalize);
  if (norm.length) {
    await prisma.logEvent.createMany({
      data: norm.map((n) => ({ ts: n.ts, host: n.host, source: n.source, severity: n.severity, message: n.message, fields: n.fields })),
    });
  }
  // shortcut: les 5000 IOC vus le plus récemment, à indexer si la base en suit davantage.
  const iocs = norm.length ? await prisma.ioc.findMany({
    where: { status: "actif", type: { in: IOC_LOG_TYPES } }, orderBy: { lastSeen: "desc" }, take: 5000,
    select: { id: true, type: true, value: true, severity: true },
  }) : [];
  let alerts = 0, sightings = 0;
  for (const ioc of iocs) {
    const hits = norm.filter((n) => containsIoc(n.message, ioc));
    if (!hits.length) continue;
    alerts += await raiseByHost(ioc, hits);
    sightings++;
  }
  return { ingested: norm.length, alerts, sightings };
}
