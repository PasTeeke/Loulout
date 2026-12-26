// Ingestion native de logs (SIEM_PROVIDER=none) : normalisation ECS-like,
// stockage (LogEvent) et corrélation IOC -> alerte.
import { prisma } from "../db.js";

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

async function matchIocs(text) {
  if (!text) return [];
  const t = text.toLowerCase();
  const iocs = await prisma.ioc.findMany({
    where: { status: "actif", type: { in: ["ip", "domain", "url", "md5", "sha1", "sha256"] } },
    select: { id: true, type: true, value: true, severity: true },
    take: 5000,
  });
  return iocs.filter((i) => i.value && t.includes(String(i.value).toLowerCase()));
}

export async function ingestBatch(events = []) {
  const norm = events.map(normalize);
  if (norm.length) {
    await prisma.logEvent.createMany({
      data: norm.map((n) => ({ ts: n.ts, host: n.host, source: n.source, severity: n.severity, message: n.message, fields: n.fields })),
    });
  }
  let alerts = 0;
  const sighted = new Set();
  for (const n of norm) {
    const hits = await matchIocs(n.message);
    for (const ioc of hits) {
      await prisma.alert.create({
        data: {
          title: `IOC détecté dans les logs : ${ioc.type} ${ioc.value}`,
          severity: ioc.severity || "moyen",
          source: "corrélation-ioc",
          host: n.host,
          detail: n.message.slice(0, 500),
          raw: { iocId: ioc.id, event: n.fields },
        },
      });
      alerts++;
      sighted.add(ioc.id);
    }
  }
  // Comptabilise les observations (sightings) des IOC repérés.
  for (const iocId of sighted) {
    await prisma.ioc.update({
      where: { id: iocId },
      data: { sightingsCount: { increment: 1 }, lastSightingAt: new Date(), lastSeen: new Date() },
    }).catch(() => {});
  }
  return { ingested: norm.length, alerts, sightings: sighted.size };
}
