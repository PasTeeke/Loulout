// Adaptateur SIEM découplé. Interface unique : search / stats / health.
// Le fournisseur réel est choisi par SIEM_PROVIDER (env).
import https from "node:https";
import { env } from "../env.js";
import { prisma } from "../db.js";

// Certificat auto-signé accepté pour le SIEM seul : NODE_TLS_REJECT_UNAUTHORIZED vaudrait pour toutes les connexions.
const unverified = (url, { method = "GET", headers, body }) => new Promise((resolve, reject) => {
  const req = https.request(url, { method, headers, rejectUnauthorized: false, timeout: 30000 }, async (res) => {
    try {
      let text = "";
      for await (const part of res.setEncoding("utf8")) text += part;
      resolve({ ok: res.statusCode < 300, status: res.statusCode, text: async () => text });
    } catch (e) { reject(e); }
  });
  req.on("timeout", () => req.destroy(new Error("SIEM : délai dépassé")));
  req.on("error", reject);
  req.end(body);
});

function authHeaders() {
  const h = { "Content-Type": "application/json" };
  if (env.SIEM_API_KEY) h["Authorization"] = `ApiKey ${env.SIEM_API_KEY}`;
  else if (env.SIEM_USER) h["Authorization"] = "Basic " + Buffer.from(`${env.SIEM_USER}:${env.SIEM_PASSWORD}`).toString("base64");
  return h;
}

async function httpJson(url, opts = {}) {
  const send = !env.SIEM_TLS_REJECT_UNAUTHORIZED && url.startsWith("https:") ? unverified : fetch;
  const res = await send(url, { ...opts, headers: { ...authHeaders(), ...(opts.headers || {}) } });
  const txt = await res.text();
  let data; try { data = txt ? JSON.parse(txt) : {}; } catch { data = { raw: txt }; }
  if (!res.ok) throw new Error(`SIEM ${res.status}: ${(data.error?.reason || txt || "").slice(0, 300)}`);
  return data;
}

const base = () => env.SIEM_URL.replace(/\/$/, "");

// ---- Fournisseur "none" : table LogEvent (Prisma) --------------------------
const local = {
  async health() {
    const n = await prisma.logEvent.count();
    return { provider: "none", ok: true, events: n };
  },
  async search({ query = "", from = 0, size = 50 } = {}) {
    const where = query
      ? { OR: [
          { message: { contains: query, mode: "insensitive" } },
          { host: { contains: query, mode: "insensitive" } },
          { source: { contains: query, mode: "insensitive" } },
        ] }
      : {};
    const [total, rows] = await Promise.all([
      prisma.logEvent.count({ where }),
      prisma.logEvent.findMany({ where, orderBy: { ts: "desc" }, skip: from, take: Math.min(size, 500) }),
    ]);
    return { total, hits: rows.map((r) => ({ id: r.id, ts: r.ts, host: r.host, source: r.source, severity: r.severity, message: r.message, fields: r.fields })) };
  },
  async stats() {
    const rows = await prisma.logEvent.groupBy({ by: ["source"], _count: { _all: true } });
    const sev = await prisma.logEvent.groupBy({ by: ["severity"], _count: { _all: true } });
    return {
      bySource: rows.map((r) => ({ key: r.source || "—", count: r._count._all })),
      bySeverity: sev.map((r) => ({ key: r.severity, count: r._count._all })),
    };
  },
};

// ---- Elastic / OpenSearch / Wazuh (API _search commune) --------------------
// Traduit le niveau numérique d'une règle Wazuh (0-15) en sévérité Louloute.
function wazuhSeverity(level) {
  const n = Number(level);
  if (!Number.isFinite(n)) return "info";
  if (n >= 12) return "critique";
  if (n >= 8) return "élevé";
  if (n >= 5) return "moyen";
  if (n >= 3) return "faible";
  return "info";
}

function esLike(indexDefault) {
  const index = () => env.SIEM_INDEX || indexDefault;
  const isWazuh = () => env.SIEM_PROVIDER === "wazuh";
  return {
    async health() {
      const h = await httpJson(`${base()}/_cluster/health`);
      return { provider: env.SIEM_PROVIDER, ok: h.status !== "red", status: h.status, nodes: h.number_of_nodes };
    },
    async search({ query = "", from = 0, size = 50 } = {}) {
      const body = {
        from, size: Math.min(size, 500),
        sort: [{ "@timestamp": { order: "desc", unmapped_type: "date" } }],
        query: query ? { query_string: { query, default_field: "*" } } : { match_all: {} },
      };
      const r = await httpJson(`${base()}/${index()}/_search`, { method: "POST", body: JSON.stringify(body) });
      const hits = (r.hits?.hits || []).map((h) => {
        const s = h._source || {};
        if (isWazuh()) {
          // Format des alertes Wazuh : rule.level, rule.description, agent.name, data, full_log
          return {
            id: h._id,
            ts: s["@timestamp"] || s.timestamp,
            host: s.agent?.name || s.manager?.name || s.host || "—",
            source: (s.rule?.groups || []).slice(0, 2).join(",") || s.decoder?.name || s.location || "wazuh",
            severity: wazuhSeverity(s.rule?.level),
            message: `[${s.rule?.id ?? "?"}] ${s.rule?.description || s.full_log || ""}`.trim().slice(0, 500),
            ruleLevel: s.rule?.level,
            mitre: s.rule?.mitre?.id || null,
            fields: s,
          };
        }
        return {
          id: h._id,
          ts: s["@timestamp"] || s.timestamp,
          host: s.host?.name || s.agent?.name || s.host,
          source: s.event?.module || s["event.module"] || h._index,
          severity: s.log?.level || s.rule?.level || s.severity || "info",
          message: s.message || s.full_log || JSON.stringify(s).slice(0, 500),
          fields: s,
        };
      });
      return { total: r.hits?.total?.value ?? hits.length, hits };
    },
    async stats() {
      const sourceField = isWazuh() ? "rule.groups" : "event.module";
      const sevField = isWazuh() ? "rule.level" : "log.level";
      const body = {
        size: 0,
        aggs: {
          bySource: { terms: { field: sourceField, size: 15, missing: "—" } },
          bySeverity: { terms: { field: sevField, size: 16, missing: "info" } },
          topRules: { terms: { field: "rule.description", size: 10 } },
          byAgent: { terms: { field: "agent.name", size: 10 } },
        },
      };
      const r = await httpJson(`${base()}/${index()}/_search`, { method: "POST", body: JSON.stringify(body) });
      const b = (agg) => (r.aggregations?.[agg]?.buckets || []).map((x) => ({ key: x.key, count: x.doc_count }));
      let bySeverity = b("bySeverity");
      if (isWazuh()) {
        // Regroupe les niveaux numériques en catégories lisibles
        const merged = {};
        for (const { key, count } of bySeverity) {
          const cat = wazuhSeverity(key);
          merged[cat] = (merged[cat] || 0) + count;
        }
        bySeverity = Object.entries(merged).map(([key, count]) => ({ key, count }));
      }
      return { bySource: b("bySource"), bySeverity, topRules: b("topRules"), byAgent: b("byAgent") };
    },
  };
}

// ---- Graylog (API REST universelle) ----------------------------------------
const graylog = {
  async health() {
    const r = await httpJson(`${base()}/api/system`, { headers: { Accept: "application/json" } });
    return { provider: "graylog", ok: true, version: r.version };
  },
  async search({ query = "*", from = 0, size = 50 } = {}) {
    const params = new URLSearchParams({ query: query || "*", range: "0", limit: String(Math.min(size, 500)), offset: String(from) });
    const r = await httpJson(`${base()}/api/search/universal/relative?${params}`, { headers: { Accept: "application/json" } });
    const hits = (r.messages || []).map((m) => ({
      id: m.message?._id, ts: m.message?.timestamp, host: m.message?.source,
      source: m.message?.facility || "graylog", severity: m.message?.level ?? "info",
      message: m.message?.message, fields: m.message,
    }));
    return { total: r.total_results ?? hits.length, hits };
  },
  async stats() { return { bySource: [], bySeverity: [] }; },
};

export function getSiem() {
  switch (env.SIEM_PROVIDER) {
    case "opensearch": return esLike("louloute-logs-*");
    case "elasticsearch": return esLike("louloute-logs-*");
    case "wazuh": return esLike("wazuh-alerts-*");
    case "graylog": return graylog;
    default: return local;
  }
}

export const siemEnabled = () => env.SIEM_PROVIDER !== "none";
