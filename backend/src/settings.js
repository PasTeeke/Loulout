import { prisma } from "./db.js";

export async function getSetting(key, def = null) {
  const s = await prisma.setting.findUnique({ where: { key } });
  return s ? s.value : def;
}

export async function setSetting(key, value) {
  return prisma.setting.upsert({
    where: { key },
    update: { value: String(value) },
    create: { key, value: String(value) },
  });
}

export async function getSettings(keys) {
  const rows = await prisma.setting.findMany({ where: { key: { in: keys } } });
  const out = {};
  for (const r of rows) out[r.key] = r.value;
  return out;
}

export const LOG_DAYS = "logs_retention_days";

// --- Clés API threat-intel réglables via l'interface (priorité interface > .env) ---
import { env } from "./env.js";

export const API_KEY_FIELDS = ["nvd_api_key", "otx_api_key", "abusech_api_key", "github_token", "misp_url", "misp_key"];

// Config MISP effective (interface > variables d'environnement).
export async function getMispConfig() {
  const k = await getSettings(["misp_url", "misp_key"]);
  return { url: (k.misp_url || process.env.MISP_URL || "").replace(/\/$/, ""), key: k.misp_key || process.env.MISP_KEY || "" };
}

// Valeurs effectives : interface si saisie, sinon variable d'environnement.
export async function getApiKeys() {
  const k = await getSettings(API_KEY_FIELDS);
  return {
    nvd: k.nvd_api_key || env.NVD_API_KEY || "",
    otx: k.otx_api_key || env.OTX_API_KEY || "",
    abusech: k.abusech_api_key || env.ABUSECH_API_KEY || "",
    github: k.github_token || process.env.GITHUB_TOKEN || "",
  };
}

// Statut (configurée ? d'où vient la clé ?) sans jamais exposer la valeur.
export async function integrationsStatus() {
  const k = await getSettings(API_KEY_FIELDS);
  const src = (ui, ev) => (ui ? "interface" : ev ? "env" : null);
  return {
    nvd: { configured: !!(k.nvd_api_key || env.NVD_API_KEY), source: src(k.nvd_api_key, env.NVD_API_KEY) },
    otx: { configured: !!(k.otx_api_key || env.OTX_API_KEY), source: src(k.otx_api_key, env.OTX_API_KEY) },
    abusech: { configured: !!(k.abusech_api_key || env.ABUSECH_API_KEY), source: src(k.abusech_api_key, env.ABUSECH_API_KEY) },
    github: { configured: !!(k.github_token || process.env.GITHUB_TOKEN), source: src(k.github_token, process.env.GITHUB_TOKEN) },
    misp: { configured: !!((k.misp_url || process.env.MISP_URL) && (k.misp_key || process.env.MISP_KEY)), source: src(k.misp_url && k.misp_key, process.env.MISP_URL && process.env.MISP_KEY) },
  };
}
