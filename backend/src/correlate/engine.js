// Moteur de corrélation : liens explicites (CorrelationLink) + corrélations
// automatiques (CVE<->CWE, CVE<->FeedItem, IOC<->Campagne, IOC<->Alerte).
import { prisma } from "../db.js";

export const ENTITY_TYPES = ["cve", "cwe", "cpe", "ioc", "ttp", "campaign", "actor", "source", "feeditem", "hunt", "alert"];

export async function loadEntity(type, id) {
  switch (type) {
    case "cve": return prisma.cve.findUnique({ where: { id } });
    case "cwe": return prisma.cwe.findUnique({ where: { id } });
    case "ioc": return prisma.ioc.findUnique({ where: { id } });
    case "ttp": return prisma.ttp.findUnique({ where: { id } });
    case "campaign": return prisma.campaign.findUnique({ where: { id } });
    case "actor": return prisma.actor.findUnique({ where: { id } });
    case "source": return prisma.source.findUnique({ where: { id } });
    case "feeditem": return prisma.feedItem.findUnique({ where: { id } });
    case "hunt": return prisma.hunt.findUnique({ where: { id } });
    case "alert": return prisma.alert.findUnique({ where: { id } });
    default: return null;
  }
}

const label = (type, e) => {
  if (!e) return `${type}:?`;
  return e.name || e.title || e.value || e.id || e.email || `${type}`;
};

export async function neighborhood(type, id) {
  const nodes = new Map();
  const edges = [];
  const root = await loadEntity(type, id);
  const addNode = (t, i, e, extra = {}) => { const key = `${t}:${i}`; if (!nodes.has(key)) nodes.set(key, { id: key, type: t, entityId: i, label: label(t, e), ...extra }); };
  addNode(type, id, root, { root: true });

  const links = await prisma.correlationLink.findMany({
    where: { OR: [{ fromType: type, fromId: id }, { toType: type, toId: id }] },
  });
  for (const l of links) {
    const other = l.fromType === type && l.fromId === id ? [l.toType, l.toId] : [l.fromType, l.fromId];
    const e = await loadEntity(other[0], other[1]);
    addNode(other[0], other[1], e);
    edges.push({ source: `${l.fromType}:${l.fromId}`, target: `${l.toType}:${l.toId}`, relation: l.relation, explicit: true });
  }

  if (type === "campaign") {
    const c = await prisma.campaign.findUnique({ where: { id }, include: { iocs: true, ttps: { include: { ttp: true } }, actor: true } });
    if (c?.actor) { addNode("actor", c.actor.id, c.actor); edges.push({ source: `campaign:${id}`, target: `actor:${c.actor.id}`, relation: "attribué-à" }); }
    for (const ioc of c?.iocs || []) { addNode("ioc", ioc.id, ioc); edges.push({ source: `campaign:${id}`, target: `ioc:${ioc.id}`, relation: "utilise" }); }
    for (const ct of c?.ttps || []) { addNode("ttp", ct.ttp.id, ct.ttp); edges.push({ source: `campaign:${id}`, target: `ttp:${ct.ttp.id}`, relation: "emploie" }); }
  }
  if (type === "ioc") {
    const i = await prisma.ioc.findUnique({ where: { id }, include: { campaign: true } });
    if (i?.campaign) { addNode("campaign", i.campaign.id, i.campaign); edges.push({ source: `ioc:${id}`, target: `campaign:${i.campaign.id}`, relation: "utilisé-par" }); }
    const alerts = await prisma.alert.findMany({ where: { raw: { path: ["iocId"], equals: id } }, take: 20 }).catch(() => []);
    for (const a of alerts) { addNode("alert", a.id, a); edges.push({ source: `ioc:${id}`, target: `alert:${a.id}`, relation: "détecté-dans" }); }
  }
  if (type === "cve") {
    const c = await prisma.cve.findUnique({ where: { id } });
    for (const cweId of (c?.cwes || "").split(",").map((x) => x.trim()).filter(Boolean)) {
      const cwe = await prisma.cwe.findUnique({ where: { id: cweId } });
      addNode("cwe", cweId, cwe || { id: cweId, name: cweId }); edges.push({ source: `cve:${id}`, target: `cwe:${cweId}`, relation: "classée" });
    }
    const items = await prisma.feedItem.findMany({ where: { title: { contains: id } }, take: 10 });
    for (const it of items) { addNode("feeditem", it.id, it); edges.push({ source: `feeditem:${it.id}`, target: `cve:${id}`, relation: "mentionne" }); }
  }

  return { nodes: [...nodes.values()], edges };
}

export async function link({ fromType, fromId, toType, toId, relation = "lié", note, createdBy }) {
  return prisma.correlationLink.upsert({
    where: { fromType_fromId_toType_toId_relation: { fromType, fromId, toType, toId, relation } },
    update: { note: note || undefined },
    create: { fromType, fromId, toType, toId, relation, note: note || null, createdBy: createdBy || null },
  });
}

export const unlink = (id) => prisma.correlationLink.delete({ where: { id } }).catch(() => null);
