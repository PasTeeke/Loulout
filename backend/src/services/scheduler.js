// Planification de la veille (node-cron) : collecte quotidienne + poll léger.
import cron from "node-cron";
import { env } from "../env.js";
import { prisma } from "../db.js";
import { runAllSources, runSource } from "../feeds/pipeline.js";
import { runDailyCti } from "../cti/auto.js";
import { maybeSendDigest } from "./digest.js";
import { rescanExposed } from "./quintus.js";
import { getSetting, LOG_DAYS } from "../settings.js";

let running = false;

export async function runDailyFeed(trigger = "scheduled") {
  if (running) { console.log("[veille] collecte déjà en cours, exécution ignorée."); return { skipped: true }; }
  running = true;
  const started = Date.now();
  try {
    console.log(`[veille] démarrage (${trigger})…`);
    const results = await runAllSources();
    const created = results.reduce((n, r) => n + (r.created || 0), 0);
    console.log(`[veille] terminé en ${Math.round((Date.now() - started) / 1000)}s — ${results.length} source(s), ${created} nouvel(le)s élément(s).`);
    // Enchaîne l'automatisation CTI : promotion des IOC de veille, enrichissement, corrélation.
    try { await runDailyCti(trigger); } catch (e) { console.error("[cti] auto", e); }
    try { const n = await rescanExposed(); if (n) console.log(`[quintus] ${n} actif(s) à revérifier.`); } catch (e) { console.error("[quintus]", e); }
    return { sources: results.length, created };
  } finally {
    running = false;
  }
}

async function pollRealtime() {
  if (running) return;
  const sources = await prisma.source.findMany({ where: { enabled: true, kind: { in: ["rss", "cert", "vendor"] } } });
  for (const s of sources) { try { await runSource(s); } catch { /* journalisé sur la source */ } }
}

// Maintenance CTI quotidienne : déclasse les IOC arrivés à expiration.
export async function expireIocs() {
  const r = await prisma.ioc.updateMany({
    where: { status: "actif", expiresAt: { not: null, lte: new Date() } },
    data: { status: "expiré" },
  });
  if (r.count) console.log(`[cti] ${r.count} IOC arrivé(s) à expiration déclassé(s).`);
  return r.count;
}

// Journaux reçus en direct : effacés après la durée choisie. 0 ou aucun réglage : tout est gardé.
export async function purgeLogs() {
  const days = Number(await getSetting(LOG_DAYS, "0"));
  if (!(days > 0)) return 0;
  const { count } = await prisma.logEvent.deleteMany({ where: { createdAt: { lt: new Date(Date.now() - days * 86400000) } } });
  if (count) console.log(`[siem] ${count} journal(aux) de plus de ${days} jours effacé(s).`);
  return count;
}

export const isRunning = () => running;

export function startScheduler() {
  // Avant le test qui suit : couper la veille ne doit pas laisser grossir la base.
  cron.schedule("15 3 * * *", () => { purgeLogs().catch((e) => console.error("[siem]", e)); });

  if (!env.FEED_ENABLED) { console.log("[veille] planification désactivée (LOULOUTE_FEED_ENABLED=false)."); return; }

  const expr = `${env.FEED_MINUTE} ${env.FEED_HOUR} * * *`;
  cron.schedule(expr, () => { runDailyFeed("scheduled").catch((e) => console.error("[veille]", e)); }, { timezone: process.env.TZ || undefined });
  console.log(`[veille] collecte quotidienne planifiée à ${String(env.FEED_HOUR).padStart(2, "0")}:${String(env.FEED_MINUTE).padStart(2, "0")}.`);

  if (env.FEED_POLL_MINUTES > 0) {
    cron.schedule(`*/${Math.max(5, env.FEED_POLL_MINUTES)} * * * *`, () => { pollRealtime().catch(() => {}); });
    console.log(`[veille] poll des flux temps réel toutes les ${env.FEED_POLL_MINUTES} min.`);
  }

  // Maintenance CTI : expiration des IOC, chaque nuit à 3h15.
  cron.schedule("15 3 * * *", () => { expireIocs().catch((e) => console.error("[cti]", e)); });

  // Digest : vérifié en début de chaque heure (l'envoi dépend des réglages en base).
  cron.schedule("0 * * * *", () => { maybeSendDigest().catch((e) => console.error("[digest]", e)); }, { timezone: process.env.TZ || undefined });
}
