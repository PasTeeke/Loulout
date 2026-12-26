// Digest de veille : résumé périodique (CVE critiques + alertes de corrélation IOC)
// envoyé par webhook et/ou e-mail (SMTP). Fréquence et canal réglables en interface.
import nodemailer from "nodemailer";
import { prisma } from "../db.js";
import { getSettings, setSetting } from "../settings.js";
import { cveInPark, getPark } from "../cti/park.js";

export const DIGEST_FIELDS = [
  "digest_enabled", "digest_frequency", "digest_hour", "digest_weekday", "digest_channel",
  "digest_webhook_url",
  "smtp_host", "smtp_port", "smtp_user", "smtp_pass", "smtp_from", "smtp_to",
];

export async function getDigestConfig() {
  const k = await getSettings(DIGEST_FIELDS);
  return {
    enabled: k.digest_enabled === "true",
    frequency: k.digest_frequency || "daily", // daily | weekly
    hour: parseInt(k.digest_hour || "8", 10),
    weekday: parseInt(k.digest_weekday || "1", 10), // 1=lundi
    channel: k.digest_channel || "webhook", // webhook | email | both
    webhookUrl: k.digest_webhook_url || "",
    smtp: { host: k.smtp_host || "", port: parseInt(k.smtp_port || "465", 10), user: k.smtp_user || "", pass: k.smtp_pass || "", from: k.smtp_from || k.smtp_user || "", to: k.smtp_to || "" },
    smtpConfigured: !!(k.smtp_host && k.smtp_user && k.smtp_to),
    webhookConfigured: !!k.digest_webhook_url,
  };
}

export async function saveDigestConfig(body) {
  const map = {
    digest_enabled: body.enabled != null ? String(!!body.enabled) : undefined,
    digest_frequency: body.frequency, digest_hour: body.hour != null ? String(body.hour) : undefined,
    digest_weekday: body.weekday != null ? String(body.weekday) : undefined, digest_channel: body.channel,
    digest_webhook_url: body.webhookUrl,
    smtp_host: body.smtp?.host, smtp_port: body.smtp?.port != null ? String(body.smtp.port) : undefined,
    smtp_user: body.smtp?.user, smtp_from: body.smtp?.from, smtp_to: body.smtp?.to,
  };
  if (body.smtp?.pass) map.smtp_pass = body.smtp.pass; // ne pas écraser si vide
  for (const [key, val] of Object.entries(map)) if (val !== undefined) await setSetting(key, String(val));
}

// Construit le contenu du digest sur la fenêtre donnée (en heures).
export async function buildDigest(hours = 24) {
  const since = new Date(Date.now() - hours * 3600 * 1000);
  const park = await getPark();
  const [cves, articles, alerts, mine] = await Promise.all([
    // CVE du jour : celles ingérées (ou publiées) sur la période, toutes gravités,
    // triées par score décroissant. (publishedAt du NVD est souvent antérieur à
    // l'ingestion, d'où le filtre principal sur createdAt.)
    prisma.cve.findMany({
      where: { OR: [{ createdAt: { gte: since } }, { publishedAt: { gte: since } }] },
      orderBy: [{ cvssScore: "desc" }, { createdAt: "desc" }], take: 25,
      select: { id: true, severity: true, cvssScore: true, epss: true, kev: true, description: true },
    }),
    // Articles récents de la veille (RSS/sources), les plus prioritaires d'abord.
    prisma.feedItem.findMany({
      where: { OR: [{ publishedAt: { gte: since } }, { createdAt: { gte: since } }] },
      orderBy: [{ priorityScore: "desc" }, { publishedAt: "desc" }, { createdAt: "desc" }], take: 10,
      select: { title: true, url: true, priority: true, source: { select: { name: true } } },
    }),
    prisma.alert.findMany({ where: { source: "corrélation CTI", OR: [{ createdAt: { gte: since } }, { status: "nouvelle", updatedAt: { gte: since } }] }, orderBy: { updatedAt: "desc" }, take: 10, select: { title: true, severity: true, host: true, hits: true } }),
    !park.length ? [] : prisma.cve.findMany({ where: { AND: [cveInPark(park), { OR: [{ createdAt: { gte: since } }, { publishedAt: { gte: since } }] }] }, orderBy: [{ priorityScore: "desc" }, { cvssScore: "desc" }], take: 15, select: { id: true, severity: true, cvssScore: true, kev: true } }),
  ]);
  return { since, cves, articles, alerts, mine, empty: cves.length === 0 && articles.length === 0 && alerts.length === 0 };
}

function toText(d, period) {
  const L = [`🛡️ Digest Louloute — ${period}`, ""];
  if (d.mine.length) {
    L.push(`Concerne votre parc (${d.mine.length}) :`);
    for (const c of d.mine) L.push(`• ${c.id} (${c.severity}${c.cvssScore ? ` CVSS ${c.cvssScore}` : ""}${c.kev ? ", exploitée" : ""})  https://nvd.nist.gov/vuln/detail/${c.id}`);
    L.push("");
  }
  if (d.cves.length) {
    L.push(`📌 CVE du jour (${d.cves.length}) :`);
    for (const c of d.cves) {
      const recap = c.description ? ` — ${String(c.description).replace(/\s+/g, " ").trim().slice(0, 120)}${c.description.length > 120 ? "…" : ""}` : "";
      L.push(`• ${c.id} (${c.severity}${c.cvssScore ? ` CVSS ${c.cvssScore}` : ""}${c.kev ? " ⚠KEV" : ""}${c.epss ? ` EPSS ${(c.epss * 100).toFixed(0)}%` : ""})${recap}`);
      L.push(`  https://nvd.nist.gov/vuln/detail/${c.id}`);
    }
    L.push("");
  }
  if (d.articles.length) {
    L.push(`📰 Articles récents (${d.articles.length}) :`);
    for (const a of d.articles) L.push(`• ${a.title}${a.source?.name ? ` [${a.source.name}]` : ""}${a.url ? `\n  ${a.url}` : ""}`);
    L.push("");
  }
  if (d.alerts.length) {
    L.push(`🚨 Corrélations IOC (${d.alerts.length}) :`);
    for (const a of d.alerts) L.push(`• ${a.title}${a.host ? ` [${a.host}]` : ""} — ${a.severity}${a.hits > 1 ? `, ${a.hits} fois` : ""}`);
    L.push("");
  }
  if (d.empty) L.push("Rien de notable sur la période. ✅");
  return L.join("\n");
}

async function sendWebhook(url, text) {
  // Compatible Discord ({content}) et générique.
  const res = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ content: text.slice(0, 1900), text }) });
  if (!res.ok) throw new Error(`webhook HTTP ${res.status}`);
}

async function sendEmail(smtp, text, period) {
  const t = nodemailer.createTransport({ host: smtp.host, port: smtp.port, secure: smtp.port === 465, auth: { user: smtp.user, pass: smtp.pass } });
  await t.sendMail({ from: smtp.from, to: smtp.to, subject: `Digest Louloute — ${period}`, text });
}

export async function sendDigest({ test = false } = {}) {
  const cfg = await getDigestConfig();
  const hours = cfg.frequency === "weekly" ? 24 * 7 : 24;
  const period = cfg.frequency === "weekly" ? "7 jours" : "24 h";
  const d = await buildDigest(hours);
  const text = toText(d, period) + (test ? "\n\n(test manuel)" : "");
  const results = {};
  if (cfg.channel === "webhook" || cfg.channel === "both") {
    if (!cfg.webhookUrl) results.webhook = "non configuré";
    else try { await sendWebhook(cfg.webhookUrl, text); results.webhook = "envoyé"; } catch (e) { results.webhook = String(e.message); }
  }
  if (cfg.channel === "email" || cfg.channel === "both") {
    if (!cfg.smtpConfigured) results.email = "SMTP non configuré";
    else try { await sendEmail(cfg.smtp, text, period); results.email = "envoyé"; } catch (e) { results.email = String(e.message); }
  }
  return { period, counts: { cves: d.cves.length, articles: d.articles.length, alerts: d.alerts.length }, results };
}

// Appelé chaque heure par le scheduler : envoie si l'heure (et le jour) correspondent.
export async function maybeSendDigest(now = new Date()) {
  const cfg = await getDigestConfig();
  if (!cfg.enabled) return;
  if (now.getHours() !== cfg.hour) return;
  if (cfg.frequency === "weekly") { const wd = now.getDay() === 0 ? 7 : now.getDay(); if (wd !== cfg.weekday) return; }
  const out = await sendDigest();
  console.log(`[digest] envoyé (${out.period}) — ${JSON.stringify(out.results)}`);
}
