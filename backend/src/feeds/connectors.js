// Connecteurs de veille. Respectent FEED_ALLOW_EGRESS (air-gapped => aucun appel sortant).
import { XMLParser } from "fast-xml-parser";
import { env } from "../env.js";
import { assertPublicUrl, publicFetch } from "../public-fetch.js";
import { prisma } from "../db.js";
import { getApiKeys, getMispConfig } from "../settings.js";

const xml = new XMLParser({ ignoreAttributes: false, attributeNamePrefix: "@_" });
const asArray = (v) => (v == null ? [] : Array.isArray(v) ? v : [v]);

async function fetchText(url, headers = {}) {
  if (!env.FEED_ALLOW_EGRESS) throw new Error("Collecte réseau désactivée (air-gapped)");
  const res = await publicFetch(url, { headers: { "User-Agent": "Louloute-Feed/1.0", ...headers } });
  if (!res.ok) throw new Error(`${res.status} sur ${url}`);
  return res.text();
}
async function fetchJson(url, headers = {}) {
  const t = await fetchText(url, { Accept: "application/json", ...headers });
  return JSON.parse(t);
}

export async function collectRss(source) {
  const doc = xml.parse(await fetchText(source.url));
  const channel = doc?.rss?.channel;
  const feed = doc?.feed;
  let entries = [];
  if (channel) {
    entries = asArray(channel.item).map((it) => ({
      guid: String(it.guid?.["#text"] || it.guid || it.link || it.title),
      title: String(it.title || "").trim(),
      url: String(it.link || ""),
      publishedAt: it.pubDate ? new Date(it.pubDate) : null,
      rawContent: String(it.description || it["content:encoded"] || "").slice(0, 8000),
    }));
  } else if (feed) {
    entries = asArray(feed.entry).map((it) => {
      const link = asArray(it.link).find((l) => l["@_rel"] !== "self") || asArray(it.link)[0];
      return {
        guid: String(it.id || link?.["@_href"] || it.title),
        title: String(it.title?.["#text"] || it.title || "").trim(),
        url: String(link?.["@_href"] || ""),
        publishedAt: it.updated || it.published ? new Date(it.updated || it.published) : null,
        rawContent: String(it.summary?.["#text"] || it.summary || it.content?.["#text"] || "").slice(0, 8000),
      };
    });
  }
  return entries.filter((e) => e.title);
}

// Aperçu d'un flux RSS/Atom à partir de son URL seule (pour le tester avant ajout).
export async function previewRss(url) {
  return collectRss({ url });
}

export async function collectNvd(source) {
  const days = source.config?.days || 2;
  const start = new Date(Date.now() - days * 864e5).toISOString().slice(0, 23);
  const end = new Date().toISOString().slice(0, 23);
  const url = `https://services.nvd.nist.gov/rest/json/cves/2.0?lastModStartDate=${start}&lastModEndDate=${end}&resultsPerPage=200`;
  const _k = await getApiKeys();
  const headers = _k.nvd ? { apiKey: _k.nvd } : {};
  const data = await fetchJson(url, headers);
  const items = [];
  for (const v of data.vulnerabilities || []) {
    const c = v.cve;
    const id = c.id;
    const desc = (c.descriptions || []).find((d) => d.lang === "en")?.value || "";
    const metric =
      c.metrics?.cvssMetricV31?.[0]?.cvssData ||
      c.metrics?.cvssMetricV30?.[0]?.cvssData ||
      c.metrics?.cvssMetricV2?.[0]?.cvssData;
    const score = metric?.baseScore ?? null;
    const sev = severityFromScore(metric?.baseSeverity, score);
    const cwes = (c.weaknesses || [])
      .flatMap((w) => w.description || []).map((d) => d.value).filter((x) => /^CWE-/.test(x));
    const refs = (c.references || []).map((r) => r.url).slice(0, 20);
    await prisma.cve.upsert({
      where: { id },
      update: { description: desc, cvssScore: score, cvssVector: metric?.vectorString || null, severity: sev, cwes: cwes.join(","), publishedAt: c.published ? new Date(c.published) : null, modifiedAt: c.lastModified ? new Date(c.lastModified) : null, refs },
      create: { id, description: desc, cvssScore: score, cvssVector: metric?.vectorString || null, severity: sev, cwes: cwes.join(","), publishedAt: c.published ? new Date(c.published) : null, modifiedAt: c.lastModified ? new Date(c.lastModified) : null, refs },
    });
    items.push({ guid: `nvd:${id}`, title: `${id} — ${desc.slice(0, 120)}`, url: `https://nvd.nist.gov/vuln/detail/${id}`, publishedAt: c.published ? new Date(c.published) : null, rawContent: desc });
  }
  return items;
}

function severityFromScore(label, score) {
  if (label) return { CRITICAL: "critique", HIGH: "élevé", MEDIUM: "moyen", LOW: "faible" }[label] || "inconnu";
  if (score == null) return "inconnu";
  if (score >= 9) return "critique"; if (score >= 7) return "élevé"; if (score >= 4) return "moyen"; return "faible";
}

export async function collectKev() {
  const data = await fetchJson("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json");
  let n = 0;
  for (const v of data.vulnerabilities || []) {
    const r = await prisma.cve.updateMany({ where: { id: v.cveID }, data: { kev: true } });
    n += r.count;
  }
  return [{ guid: `kev:${data.catalogVersion}`, title: `CISA KEV mis à jour — ${data.count} vulnérabilités exploitées`, url: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", publishedAt: new Date(), rawContent: `${n} CVE présentes dans Louloute marquées comme exploitées.` }];
}

export async function collectMitre() {
  const url = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json";
  const data = await fetchJson(url);
  const objs = data.objects || [];
  let n = 0;
  for (const o of objs) {
    if (o.type !== "attack-pattern" || o.revoked || o.x_mitre_deprecated) continue;
    const ext = (o.external_references || []).find((r) => r.source_name === "mitre-attack");
    if (!ext?.external_id) continue;
    const tactic = (o.kill_chain_phases || []).map((p) => p.phase_name)[0] || null;
    await prisma.ttp.upsert({
      where: { id: ext.external_id },
      update: { name: o.name, tactic, description: String(o.description || "").slice(0, 4000), url: ext.url || null },
      create: { id: ext.external_id, name: o.name, tactic, description: String(o.description || "").slice(0, 4000), url: ext.url || null },
    });
    n++;
  }
  return [{ guid: `mitre:${data.id || Date.now()}`, title: `Référentiel MITRE ATT&CK synchronisé (${n} techniques)`, url: "https://attack.mitre.org", publishedAt: new Date(), rawContent: `${n} techniques importées/mises à jour.` }];
}

export async function collectThreatfox() {
  const data = JSON.parse(await postJson("https://threatfox-api.abuse.ch/api/v1/", { query: "get_iocs", days: 1 }, await abusechHeaders()));
  const rows = data?.data || [];
  const items = [];
  for (const r of rows.slice(0, 500)) {
    const type = mapIocType(r.ioc_type);
    if (!type) continue;
    await prisma.ioc.upsert({
      where: { type_value: { type, value: r.ioc } },
      update: { lastSeen: new Date(), sourceRef: "ThreatFox", description: r.malware_printable || r.threat_type_desc || null },
      create: { type, value: r.ioc, sourceRef: "ThreatFox", confidence: r.confidence_level >= 75 ? "haute" : "moyenne", severity: "élevé", description: r.malware_printable || null },
    }).catch(() => {});
    items.push({ guid: `threatfox:${r.id}`, title: `IOC ${type} ${r.ioc} (${r.malware_printable || r.threat_type})`, url: r.reference || null, publishedAt: r.first_seen_utc ? new Date(r.first_seen_utc) : new Date(), rawContent: r.threat_type_desc || "" });
  }
  return items;
}

async function postJson(url, body, headers = {}) {
  if (!env.FEED_ALLOW_EGRESS) throw new Error("Collecte réseau désactivée (air-gapped)");
  const res = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json", "User-Agent": "Louloute-Feed/1.0", ...headers }, body: JSON.stringify(body) });
  return res.text();
}

// En-tête d'authentification abuse.ch (ThreatFox/URLhaus/MalwareBazaar exigent
// désormais une Auth-Key gratuite ; réglable dans l'interface ou via ABUSECH_API_KEY).
async function abusechHeaders() {
  const k = (await getApiKeys()).abusech;
  return k ? { "Auth-Key": k } : {};
}

function mapIocType(t) {
  if (!t) return null;
  if (t.includes("ip")) return "ip";
  if (t.includes("domain")) return "domain";
  if (t.includes("url")) return "url";
  if (t.includes("sha256")) return "sha256";
  if (t.includes("md5")) return "md5";
  if (t.includes("sha1")) return "sha1";
  return null;
}

// abuse.ch URLhaus — URLs malveillantes récentes
export async function collectUrlhaus() {
  const data = JSON.parse(await postJson("https://urlhaus-api.abuse.ch/v1/urls/recent/", {}, await abusechHeaders()));
  const rows = data?.urls || [];
  const items = [];
  for (const r of rows.slice(0, 400)) {
    await prisma.ioc.upsert({
      where: { type_value: { type: "url", value: r.url } },
      update: { lastSeen: new Date(), sourceRef: "URLhaus", description: r.threat || null },
      create: { type: "url", value: r.url, sourceRef: "URLhaus", severity: "élevé", confidence: "haute", description: r.threat || "URL malveillante", tlp: "WHITE" },
    }).catch(() => {});
    items.push({ guid: `urlhaus:${r.id}`, title: `URL malveillante : ${String(r.url).slice(0, 80)} (${r.threat || "malware"})`, url: r.urlhaus_reference || null, publishedAt: r.date_added ? new Date(r.date_added) : new Date(), rawContent: `Statut : ${r.url_status}. Tags : ${(r.tags || []).join(", ")}` });
  }
  return items;
}

// abuse.ch Feodo Tracker — C2 de botnets bancaires
export async function collectFeodo() {
  const data = JSON.parse(await fetchText("https://feodotracker.abuse.ch/downloads/ipblocklist.json"));
  const items = [];
  for (const r of (data || []).slice(0, 400)) {
    await prisma.ioc.upsert({
      where: { type_value: { type: "ip", value: r.ip_address } },
      update: { lastSeen: new Date(), sourceRef: "Feodo Tracker", description: `C2 ${r.malware}` },
      create: { type: "ip", value: r.ip_address, sourceRef: "Feodo Tracker", severity: "critique", confidence: "haute", description: `Serveur C2 ${r.malware} (port ${r.port})`, tlp: "WHITE" },
    }).catch(() => {});
    items.push({ guid: `feodo:${r.ip_address}:${r.first_seen}`, title: `C2 ${r.malware} : ${r.ip_address}:${r.port}`, url: "https://feodotracker.abuse.ch", publishedAt: r.first_seen ? new Date(r.first_seen) : new Date(), rawContent: `Statut : ${r.status}. Vu pour la première fois : ${r.first_seen}` });
  }
  return items;
}

// GitHub Security Advisories (GHSA) — avis sur l'écosystème open source
export async function collectGhsa(source) {
  const eco = source.config?.ecosystem ? `&ecosystem=${source.config.ecosystem}` : "";
  const url = `https://api.github.com/advisories?per_page=100&sort=published&direction=desc${eco}`;
  const headers = { Accept: "application/vnd.github+json" };
  const _gk = (await getApiKeys()).github;
  if (_gk) headers.Authorization = `Bearer ${_gk}`;
  const data = await fetchJson(url, headers);
  const items = [];
  for (const a of data || []) {
    const cve = a.cve_id || null;
    if (cve) {
      await prisma.cve.upsert({
        where: { id: cve },
        update: { description: a.summary || undefined, severity: mapGhsaSeverity(a.severity), exploitAvailable: false },
        create: { id: cve, description: a.summary || a.description, severity: mapGhsaSeverity(a.severity), publishedAt: a.published_at ? new Date(a.published_at) : null, refs: [a.html_url] },
      }).catch(() => {});
    }
    items.push({ guid: `ghsa:${a.ghsa_id}`, title: `${a.ghsa_id}${cve ? ` (${cve})` : ""} — ${String(a.summary || "").slice(0, 100)}`, url: a.html_url, publishedAt: a.published_at ? new Date(a.published_at) : new Date(), rawContent: a.description || a.summary || "" });
  }
  return items;
}
function mapGhsaSeverity(s) { return { critical: "critique", high: "élevé", moderate: "moyen", low: "faible" }[String(s).toLowerCase()] || "inconnu"; }

// FIRST EPSS — enrichit les CVE existantes avec la probabilité d'exploitation
export async function collectEpss() {
  const cves = await prisma.cve.findMany({ where: { epss: null }, orderBy: { publishedAt: "desc" }, take: 200, select: { id: true } });
  if (!cves.length) return [];
  const ids = cves.map((c) => c.id).join(",");
  const data = await fetchJson(`https://api.first.org/data/v1/epss?cve=${ids}`);
  let n = 0;
  for (const row of data?.data || []) {
    await prisma.cve.update({ where: { id: row.cve }, data: { epss: parseFloat(row.epss), epssPercentile: parseFloat(row.percentile) } }).catch(() => {});
    n++;
  }
  return [{ guid: `epss:${Date.now()}`, title: `Scores EPSS mis à jour (${n} CVE)`, url: "https://www.first.org/epss/", publishedAt: new Date(), rawContent: `${n} CVE enrichies d'une probabilité d'exploitation.` }];
}

// abuse.ch MalwareBazaar — hachages de malwares récents (SHA256/MD5/SHA1)
export async function collectMalwarebazaar() {
  if (!env.FEED_ALLOW_EGRESS) throw new Error("Collecte réseau désactivée (air-gapped)");
  const headers = { "Content-Type": "application/x-www-form-urlencoded", "User-Agent": "Louloute-Feed/1.0", ...(await abusechHeaders()) };
  const res = await fetch("https://mb-api.abuse.ch/api/v1/", { method: "POST", headers, body: "query=get_recent&selector=time" });
  const data = JSON.parse(await res.text());
  const rows = data?.data || [];
  const items = [];
  for (const r of rows.slice(0, 500)) {
    const value = r.sha256_hash || r.md5_hash || r.sha1_hash;
    if (!value) continue;
    const type = r.sha256_hash ? "sha256" : r.md5_hash ? "md5" : "sha1";
    const fam = r.signature || r.file_type || "malware";
    await prisma.ioc.upsert({
      where: { type_value: { type, value } },
      update: { lastSeen: new Date(), sourceRef: "MalwareBazaar" },
      create: { type, value, sourceRef: "MalwareBazaar", severity: "élevé", confidence: "haute", score: 80, description: `Échantillon ${fam}${r.file_name ? ` (${String(r.file_name).slice(0, 60)})` : ""}`, tlp: "WHITE" },
    }).catch(() => {});
    items.push({ guid: `mb:${value}`, title: `Malware ${fam} — ${type} ${String(value).slice(0, 24)}…`, url: `https://bazaar.abuse.ch/sample/${r.sha256_hash || value}/`, publishedAt: r.first_seen ? new Date(r.first_seen) : new Date(), rawContent: `Type : ${r.file_type || "?"}. Tags : ${(r.tags || []).join(", ")}` });
  }
  return items;
}

// abuse.ch SSLBL — IP de C2 associées à des certificats SSL malveillants
export async function collectSslbl() {
  const data = JSON.parse(await fetchText("https://sslbl.abuse.ch/blacklist/sslipblacklist.json"));
  const items = [];
  for (const r of (Array.isArray(data) ? data : []).slice(0, 500)) {
    const ip = r.ip_address || r.ip || r.dst_ip;
    if (!ip) continue;
    await prisma.ioc.upsert({
      where: { type_value: { type: "ip", value: ip } },
      update: { lastSeen: new Date(), sourceRef: "SSLBL" },
      create: { type: "ip", value: ip, sourceRef: "SSLBL", severity: "élevé", confidence: "haute", score: 78, description: `C2 SSL — ${r.listing_reason || r.reason || "botnet"}${r.port ? ` (port ${r.port})` : ""}`, tlp: "WHITE" },
    }).catch(() => {});
    items.push({ guid: `sslbl:${ip}:${r.listing_date || r.port || ""}`, title: `C2 SSL : ${ip}${r.port ? `:${r.port}` : ""} (${r.listing_reason || "botnet"})`, url: "https://sslbl.abuse.ch/", publishedAt: r.listing_date ? new Date(r.listing_date) : new Date(), rawContent: JSON.stringify(r).slice(0, 300) });
  }
  return items;
}

// AlienVault OTX — indicateurs des pulses auxquels le compte est abonné
export async function collectOtxPulses() {
  const key = (await getApiKeys()).otx;
  if (!key) return []; // pas de clé : connecteur dormant
  const data = await fetchJson("https://otx.alienvault.com/api/v1/pulses/subscribed?limit=50&page=1", { "X-OTX-API-KEY": key });
  const map = { IPv4: "ip", IPv6: "ip", domain: "domain", hostname: "domain", URL: "url", URI: "url", "FileHash-MD5": "md5", "FileHash-SHA1": "sha1", "FileHash-SHA256": "sha256", email: "email" };
  const items = [];
  for (const p of data?.results || []) {
    for (const ind of (p.indicators || []).slice(0, 200)) {
      const type = map[ind.type];
      if (!type) continue;
      await prisma.ioc.upsert({
        where: { type_value: { type, value: ind.indicator } },
        update: { lastSeen: new Date(), sourceRef: `OTX : ${String(p.name).slice(0, 60)}` },
        create: { type, value: ind.indicator, sourceRef: `OTX : ${String(p.name).slice(0, 60)}`, severity: "moyen", confidence: "moyenne", score: 60, description: String(p.name).slice(0, 200) },
      }).catch(() => {});
    }
    items.push({ guid: `otx:${p.id}`, title: `Pulse OTX : ${String(p.name).slice(0, 90)}`, url: `https://otx.alienvault.com/pulse/${p.id}`, publishedAt: p.modified ? new Date(p.modified) : new Date(), rawContent: String(p.description || "").slice(0, 400) });
  }
  return items;
}

// MISP — partage d'IOC entre équipes/CERT. Dormant tant que l'URL + la clé ne sont
// pas fournies (dans la config de la source, ou via MISP_URL / MISP_KEY).
export async function collectMisp(source) {
  const cfg = await getMispConfig();
  // Une source qui fournit sa propre adresse n'utilise jamais la clé globale : elle partirait chez un tiers.
  const own = source?.config?.url ? source.config : null;
  const url = (own ? own.url : cfg.url || "").replace(/\/$/, "");
  const key = (own ? own.key : cfg.key) || "";
  if (own) await assertPublicUrl(url);
  if (!url || !key) return []; // non configuré : rien à faire
  if (!env.FEED_ALLOW_EGRESS) throw new Error("Collecte réseau désactivée (air-gapped)");
  const body = { returnFormat: "json", limit: 1000, type: ["ip-dst", "ip-src", "domain", "hostname", "url", "md5", "sha1", "sha256"], last: source?.config?.last || "7d", to_ids: true };
  const res = await fetch(`${url}/attributes/restSearch`, { method: "POST", headers: { Authorization: key, Accept: "application/json", "Content-Type": "application/json", "User-Agent": "Louloute-Feed/1.0" }, body: JSON.stringify(body) });
  if (!res.ok) throw new Error(`MISP ${res.status}`);
  const data = await res.json();
  const attrs = data?.response?.Attribute || [];
  const map = { "ip-dst": "ip", "ip-src": "ip", domain: "domain", hostname: "domain", url: "url", md5: "md5", sha1: "sha1", sha256: "sha256" };
  const items = [];
  for (const a of attrs.slice(0, 2000)) {
    const type = map[a.type];
    if (!type || !a.value) continue;
    await prisma.ioc.upsert({
      where: { type_value: { type, value: a.value } },
      update: { lastSeen: new Date(), sourceRef: "MISP" },
      create: { type, value: a.value, sourceRef: `MISP${a.Event?.info ? ` : ${String(a.Event.info).slice(0, 60)}` : ""}`, severity: "moyen", confidence: "moyenne", score: 65, description: a.comment || a.category || "IOC MISP" },
    }).catch(() => {});
  }
  items.push({ guid: `misp:${Date.now()}`, title: `Import MISP — ${attrs.length} attribut(s)`, url: url, publishedAt: new Date(), rawContent: `${items.length} IOC importés depuis MISP.` });
  return items;
}

export async function collect(source) {
  switch (source.kind) {
    case "rss": return collectRss(source);
    case "nvd": return collectNvd(source);
    case "mitre": return collectMitre();
    case "abusech": return collectThreatfox();
    case "urlhaus": return collectUrlhaus();
    case "feodo": return collectFeodo();
    case "malwarebazaar": return collectMalwarebazaar();
    case "sslbl": return collectSslbl();
    case "otx": return collectOtxPulses();
    case "misp": return collectMisp(source);
    case "ghsa": return collectGhsa(source);
    case "epss": return collectEpss();
    case "kev": return collectKev();
    case "cert":
    case "vendor": return collectRss(source);
    default: return [];
  }
}
