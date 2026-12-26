// Un IOC vu dans les journaux : une seule alerte par IOC et par hôte, qui compte les passages.
import { prisma } from "../db.js";
import { alertAction } from "../services/quintus.js";

export const IOC_LOG_TYPES = ["ip", "domain", "url", "md5", "sha1", "sha256"];

const WORD = "[\\p{L}\\p{N}_-]";
const EDGES = {
  // Une adresse n'en contient pas une autre : 10.0.0.1 n'est ni dans 10.0.0.12 ni dans 110.0.0.1.
  ip: ["(?<![\\da-f]|\\d\\.|(?<![\\p{L}\\p{N}])[\\da-f]{1,4}:)", "(?![\\da-f]|\\.\\d|:[\\da-f]{0,4}:)"],
  // Un sous-domaine compte (mail.exemple.fr pour exemple.fr), un nom plus long non.
  domain: [`(?<!${WORD})`, `(?!${WORD}|\\.[\\p{L}\\p{N}])`],
  url: ["(?<![\\p{L}\\p{N}])", `(?!${WORD}|\\.[\\p{L}\\p{N}])`],
};
const HASH = ["(?<![\\da-f])", "(?![\\da-f])"];

export function containsIoc(text, { type, value }) {
  const t = String(text || "").toLowerCase(), v = String(value || "").toLowerCase();
  if (!v || !t.includes(v)) return false; // le cas courant, sans expression régulière
  const [before, after] = EDGES[type] || HASH;
  // Une URL finie par « / » vaut pour toutes les pages en dessous.
  const end = /[\p{L}\p{N}]$/u.test(v) ? after : "";
  // Dans du JSON brut, « \n » est écrit en deux caractères et collerait un n à la valeur.
  return new RegExp(before + v.replace(/[\\^$.*+?()[\]{}|/]/g, "\\$&") + end, "u").test(t.replace(/\\[nrt]/g, " "));
}

// Deux lots reçus en même temps créeraient sinon deux alertes pour le même IOC.
let queue = Promise.resolve();
export const raiseIocAlert = (...args) => (queue = queue.catch(() => {}).then(() => raise(...args)));

// hits : [{ ts, message, fields }]. replay : journaux relus, seuls ceux d'après le dernier passage comptent.
async function raise(ioc, host, hits, { replay = false } = {}) {
  const ruleId = `ioc:${ioc.id}`;
  const existing = await prisma.alert.findFirst({ where: { ruleId, host }, orderBy: { createdAt: "desc" } });
  if (replay && existing) hits = hits.filter((h) => new Date(h.ts) > (existing.lastHitAt || existing.createdAt));
  if (!hits.length) return false;

  const last = hits.reduce((a, b) => (new Date(b.ts) > new Date(a.ts) ? b : a));
  // Les lots n'arrivent pas toujours dans l'ordre : la date ne recule jamais.
  const seen = { lastHitAt: new Date(Math.max(new Date(last.ts), existing?.lastHitAt || 0)), detail: String(last.message || "").slice(0, 500) };
  const action = alertAction(existing, replay ? last.ts : new Date());
  if (existing) await prisma.alert.update({ where: { id: existing.id }, data: { ...seen, hits: { increment: hits.length }, ...(action ? { status: "nouvelle" } : {}) } });
  else await prisma.alert.create({ data: {
    title: `IOC détecté dans les logs : ${ioc.type} ${ioc.value.slice(0, 80)}`, severity: ioc.severity || "moyen",
    source: "corrélation CTI", ruleId, host, hits: hits.length, ...seen,
    raw: { iocId: ioc.id, value: ioc.value, event: last.fields ?? null },
  } });
  await prisma.ioc.updateMany({ where: { id: ioc.id }, data: { sightingsCount: { increment: hits.length }, lastSightingAt: new Date(), lastSeen: new Date() } });
  return !!action;
}

// Regroupe par hôte et renvoie le nombre d'alertes créées ou rouvertes.
export async function raiseByHost(ioc, hits, options) {
  let raised = 0;
  for (const [host, rows] of Map.groupBy(hits, (h) => (h.host ? String(h.host) : null))) if (await raiseIocAlert(ioc, host, rows, options)) raised++;
  return raised;
}
