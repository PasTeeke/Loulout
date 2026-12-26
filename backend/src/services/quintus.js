// Liaison avec Quintus : reçoit l'état des actifs exposés, et demande un nouveau scan quand une faille exploitée les concerne.
import { prisma } from "../db.js";
import { env } from "../env.js";
import { getSettings, getSetting, setSetting } from "../settings.js";
import { linkFetch } from "../link.js";
import { normalize } from "../cti/ioc-utils.js";
import { cveInPark } from "../cti/park.js";

export const QUINTUS_FIELDS = ["quintus_url", "quintus_key", "quintus_auto"];
export async function quintusConfig() {
  const s = await getSettings(QUINTUS_FIELDS);
  return { url: s.quintus_url ?? env.QUINTUS_URL, key: s.quintus_key ?? env.QUINTUS_KEY, auto: s.quintus_auto === "true" };
}
export const askQuintus = async (path, body) => linkFetch(await quintusConfig(), path, body);

const SEVERITY = { critical: "critique", high: "élevé", medium: "moyen", low: "faible", info: "faible" };
const text = (v, max) => String(v ?? "").slice(0, max);
const rows = (v) => (Array.isArray(v) ? v.slice(0, 1000).filter((x) => x && typeof x === "object") : null);

// Nouvelle, à rouvrir ou à laisser. Un faux positif le reste ; une alerte résolue revient si un scan plus récent voit encore le problème.
export function alertAction(existing, seenAt) {
  if (!existing) return "create";
  return existing.status === "résolue" && new Date(seenAt) > existing.updatedAt ? "reopen" : null;
}

export async function applyAsset(body) {
  const target = text(body?.target, 300).trim().toLowerCase();
  if (!target) throw Object.assign(new Error("target requis"), { status: 400, publicMessage: "target requis" });
  const out = { alerts: 0, resolved: 0, iocs: 0 };
  const rule = (key) => `quintus:${target}|${text(key, 1000)}`;

  const alerts = rows(body.alerts);
  if (alerts) {
    const known = new Map((await prisma.alert.findMany({ where: { source: "Quintus", host: target } })).map((a) => [a.ruleId, a]));
    for (const f of alerts) {
      const ruleId = rule(f.key), action = alertAction(known.get(ruleId), f.at);
      const detail = [f.detail, f.advice].filter(Boolean).map((v) => text(v, 1000)).join("\n");
      if (action === "create") { known.set(ruleId, await prisma.alert.create({ data: { title: text(f.title, 300), severity: SEVERITY[f.severity] || "moyen", source: "Quintus", host: target, ruleId, detail } })); out.alerts++; }
      if (action === "reopen") { await prisma.alert.update({ where: { id: known.get(ruleId).id }, data: { status: "nouvelle" } }); out.alerts++; }
    }
    // Ce que Quintus ne voit plus, ou que quelqu'un y a ignoré, est clos ici.
    const seen = new Set(alerts.map((f) => rule(f.key)));
    const gone = [...known.values()].filter((a) => !seen.has(a.ruleId) && ["nouvelle", "en cours"].includes(a.status)).map((a) => a.id);
    if (gone.length) out.resolved = (await prisma.alert.updateMany({ where: { id: { in: gone } }, data: { status: "résolue" } })).count;
  }

  for (const l of rows(body.lookalikes) || []) {
    const n = normalize(text(l.domain, 253), "domain");
    if (!n.ok) continue;
    const where = { type_value: { type: "domain", value: n.value } };
    // Un IOC déjà connu garde le statut et la note donnés par l'équipe.
    if (await prisma.ioc.findUnique({ where })) { await prisma.ioc.update({ where, data: { lastSeen: new Date() } }); continue; }
    await prisma.ioc.create({ data: { type: "domain", value: n.value, sourceRef: "Quintus", severity: l.fresh ? "élevé" : "faible", score: l.fresh ? 65 : 45,
      description: `Domaine sosie de ${target}${l.detail ? `, ${text(l.detail, 200)}` : ""}` } });
    out.iocs++;
  }

  if (Array.isArray(body.products)) {
    const products = body.products.map((p) => text(p, 100)).filter((p) => /^[^:\s]+:[^:\s]+$/.test(p)).slice(0, 100);
    if (products.length) await setSetting(`quintus_products:${target}`, products.join("\n"));
    else await prisma.setting.deleteMany({ where: { key: { in: [`quintus_products:${target}`, `quintus_kev:${target}`] } } });
  }
  return out;
}

// Après la collecte : une CVE exploitée (KEV) qui touche un logiciel vu par Quintus fait repasser l'actif.
export async function rescanExposed() {
  const cfg = await quintusConfig();
  if (!cfg.auto || !cfg.url) return 0;
  let asked = 0;
  for (const { key, value } of await prisma.setting.findMany({ where: { key: { startsWith: "quintus_products:" } } })) {
    const target = key.slice("quintus_products:".length), done = `quintus_kev:${target}`;
    const ids = (await prisma.cve.findMany({ where: { AND: [{ kev: true }, cveInPark(value.split("\n"))] }, select: { id: true } })).map((c) => c.id);
    const known = new Set((await getSetting(done, "")).split(","));
    if (!ids.some((id) => !known.has(id))) continue;
    // La liste n'est retenue qu'après un accord de Quintus : sinon, nouvel essai à la prochaine collecte.
    try { await linkFetch(cfg, "/scan", { target, auto: true }); await setSetting(done, ids.join(",")); asked++; }
    catch (e) { console.error(`[quintus] ${target} : ${e.message}`); }
  }
  return asked;
}
