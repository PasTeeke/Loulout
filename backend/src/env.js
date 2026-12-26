import "dotenv/config";
import { assertJwtSecret, isExample } from "./check-secrets.js";

const bool = (v, d = false) =>
  v == null ? d : ["1", "true", "yes", "on"].includes(String(v).toLowerCase());

// Mapping "groupe AD (cn) -> droits par module" au format JSON.
let groupPermMap = {};
try {
  groupPermMap = JSON.parse(process.env.LDAP_GROUP_PERM_MAP || "{}");
} catch {
  groupPermMap = {};
}

export const env = {
  NODE_ENV: process.env.NODE_ENV || "development",
  PORT: parseInt(process.env.PORT || "9000", 10),
  CORS_ORIGIN: process.env.CORS_ORIGIN || false,
  TRUST_PROXY: bool(process.env.TRUST_PROXY, false),
  ORG_NAME: process.env.ORG_NAME || "Louloute",
  BCRYPT_ROUNDS: parseInt(process.env.BCRYPT_ROUNDS || "12", 10),
  LOGIN_RATE_WINDOW_MS: parseInt(process.env.LOGIN_RATE_WINDOW_MS || "900000", 10),
  LOGIN_RATE_MAX: parseInt(process.env.LOGIN_RATE_MAX || "10", 10),

  JWT_SECRET: process.env.JWT_SECRET || (process.env.NODE_ENV === "development" ? "dev-secret" : ""),
  JWT_EXPIRES: process.env.JWT_EXPIRES || "12h",

  SEED_ADMIN_EMAIL: process.env.SEED_ADMIN_EMAIL || "admin@louloute.local",
  SEED_ADMIN_PASSWORD: process.env.SEED_ADMIN_PASSWORD || (process.env.NODE_ENV === "development" ? "admin123" : ""),

  DATA_DIR: process.env.DATA_DIR || "/data",

  // --- Veille : planification de la collecte (node-cron) ---
  FEED_ENABLED: bool(process.env.LOULOUTE_FEED_ENABLED, true),
  FEED_HOUR: Math.max(0, Math.min(23, parseInt(process.env.LOULOUTE_FEED_HOUR || "7", 10))),
  FEED_MINUTE: Math.max(0, Math.min(59, parseInt(process.env.LOULOUTE_FEED_MINUTE || "0", 10))),
  FEED_POLL_MINUTES: parseInt(process.env.LOULOUTE_FEED_POLL_MINUTES || "60", 10),

  // --- Connecteurs de veille (clés OPTIONNELLES) ---
  NVD_API_KEY: process.env.NVD_API_KEY || "",
  OTX_API_KEY: process.env.OTX_API_KEY || "",
  ABUSECH_API_KEY: process.env.ABUSECH_API_KEY || "",
  FEED_ALLOW_EGRESS: bool(process.env.LOULOUTE_FEED_ALLOW_EGRESS, true),

  // --- Brique SIEM (pluggable) ---
  SIEM_PROVIDER: (process.env.SIEM_PROVIDER || "none").toLowerCase(),
  SIEM_URL: process.env.SIEM_URL || "",
  SIEM_USER: process.env.SIEM_USER || "",
  SIEM_PASSWORD: process.env.SIEM_PASSWORD || "",
  SIEM_API_KEY: process.env.SIEM_API_KEY || "",
  SIEM_INDEX: process.env.SIEM_INDEX || "louloute-logs-*",
  SIEM_TLS_REJECT_UNAUTHORIZED: bool(process.env.SIEM_TLS_REJECT_UNAUTHORIZED, true),
  // Une valeur d'exemple est publique : l'ingestion reste alors fermée.
  INGEST_TOKEN: isExample(process.env.INGEST_TOKEN) ? "" : process.env.INGEST_TOKEN || "",

  // --- Liaison avec Quintus (réglable aussi à l'écran) ---
  QUINTUS_URL: process.env.QUINTUS_URL || "",
  QUINTUS_KEY: process.env.QUINTUS_KEY || "",

  // --- Active Directory / LDAPS (optionnel) ---
  LDAP_ENABLED: bool(process.env.LDAP_ENABLED, false),
  LDAP_URL: process.env.LDAP_URL || "ldaps://ldap:636",
  LDAP_BASE_DN: process.env.LDAP_BASE_DN || "dc=entreprise,dc=local",
  LDAP_BIND_DN: process.env.LDAP_BIND_DN || "cn=admin,dc=entreprise,dc=local",
  LDAP_BIND_PASSWORD: process.env.LDAP_BIND_PASSWORD || "adminpw",
  LDAP_USER_FILTER:
    process.env.LDAP_USER_FILTER ||
    "(|(sAMAccountName={username})(userPrincipalName={username})(uid={username})(mail={username}))",
  LDAP_DEFAULT_DOMAIN: process.env.LDAP_DEFAULT_DOMAIN || "entreprise.local",
  LDAP_TLS_REJECT_UNAUTHORIZED: bool(process.env.LDAP_TLS_REJECT_UNAUTHORIZED, true),
  LDAP_CA: process.env.LDAP_CA || null,
  LDAP_GROUP_BASE_DN: process.env.LDAP_GROUP_BASE_DN || null,
  LDAP_GROUP_NESTED: bool(process.env.LDAP_GROUP_NESTED, false),
  LDAP_GROUP_PERM_MAP: groupPermMap,
  LDAP_DEFAULT_PERMS: (() => {
    try { return JSON.parse(process.env.LDAP_DEFAULT_PERMS || "{}"); } catch { return {}; }
  })(),

  // --- SMTP (notifications) ---
  MAIL_ENABLED: !!process.env.SMTP_HOST,
  SMTP_HOST: process.env.SMTP_HOST || "",
  SMTP_PORT: parseInt(process.env.SMTP_PORT || "587", 10),
  SMTP_SECURE: bool(process.env.SMTP_SECURE, false),
  SMTP_USER: process.env.SMTP_USER || "",
  SMTP_PASSWORD: process.env.SMTP_PASSWORD || "",
  MAIL_FROM: process.env.MAIL_FROM || "louloute@entreprise.local",
};

assertJwtSecret(env.JWT_SECRET);
