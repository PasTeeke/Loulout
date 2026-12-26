import express from "express";
import "./async-routes.js";
import cors from "cors";
import helmet from "helmet";
import compression from "compression";
import morgan from "morgan";
import rateLimit from "express-rate-limit";
import path from "node:path";
import fs from "node:fs";
import { fileURLToPath } from "node:url";
import { env } from "./env.js";
import { prisma } from "./db.js";
import { getSetting } from "./settings.js";
import { quintusConfig } from "./services/quintus.js";
import { siemEnabled } from "./siem/adapter.js";
import { startScheduler } from "./services/scheduler.js";

import authRoutes from "./auth/routes.js";
import usersRoutes from "./routes/users.js";
import modulesRoutes from "./routes/modules.js";
import settingsRoutes from "./routes/settings.js";
import auditRoutes from "./routes/audit.js";
import aiRoutes from "./routes/ai.js";
import sourcesRoutes from "./routes/sources.js";
import veilleRoutes from "./routes/veille.js";
import ctiRoutes from "./routes/cti.js";
import ctiAdvancedRoutes from "./routes/cti-advanced.js";
import watchRulesRoutes from "./routes/watchrules.js";
import huntsRoutes from "./routes/hunts.js";
import alertsRoutes from "./routes/alerts.js";
import siemRoutes from "./routes/siem.js";
import ingestRoutes from "./routes/ingest.js";
import correlateRoutes from "./routes/correlate.js";
import dashboardRoutes from "./routes/dashboard.js";
import searchRoutes from "./routes/search.js";
import favoritesRoutes from "./routes/favorites.js";
import linkRoutes from "./routes/link.js";
import quintusRoutes from "./routes/quintus.js";
import { notFound, errorHandler } from "./middleware/errors.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const isProd = env.NODE_ENV === "production";

function validateConfig() {
  if (isProd && env.LDAP_ENABLED && !env.LDAP_TLS_REJECT_UNAUTHORIZED)
    console.warn("[config] LDAP_TLS_REJECT_UNAUTHORIZED=false : le certificat LDAPS n'est pas vérifié.");
  if (siemEnabled() && !env.SIEM_URL)
    console.warn(`[config] SIEM_PROVIDER=${env.SIEM_PROVIDER} mais SIEM_URL est vide.`);
  if (!env.INGEST_TOKEN && !siemEnabled())
    console.warn("[config] Aucun SIEM externe et INGEST_TOKEN vide : l'ingestion native de logs est désactivée.");
}
validateConfig();

const app = express();
if (env.TRUST_PROXY) app.set("trust proxy", 1);
app.disable("x-powered-by");

const csp = helmet.contentSecurityPolicy.getDefaultDirectives();
csp["script-src"] = ["'self'", "'unsafe-inline'"];
csp["script-src-attr"] = ["'unsafe-inline'"];
csp["style-src"] = ["'self'", "'unsafe-inline'"];
csp["connect-src"] = ["'self'"];
csp["img-src"] = ["'self'", "data:"];
delete csp["upgrade-insecure-requests"];
app.use(helmet({ contentSecurityPolicy: { directives: csp } }));
app.use(compression());
app.use(cors({ origin: env.CORS_ORIGIN }));
app.use(express.json({ limit: "4mb" }));
app.use(express.text({ type: ["text/plain", "application/x-ndjson"], limit: "8mb" }));
app.use(morgan(isProd ? "combined" : "dev"));

const loginLimiter = rateLimit({
  windowMs: env.LOGIN_RATE_WINDOW_MS,
  max: env.LOGIN_RATE_MAX,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Trop de tentatives de connexion, réessayez plus tard." },
});

// Seuls les refus comptent : une clé juste n'est jamais freinée.
const linkLimiter = rateLimit({ windowMs: 900000, max: 30, skipSuccessfulRequests: true, requestWasSuccessful: (_req, res) => res.statusCode !== 401, standardHeaders: true, legacyHeaders: false, message: { error: "Trop de clés refusées, réessayez plus tard." } });

app.get("/api/health", async (_req, res) => {
  try { await prisma.$queryRaw`SELECT 1`; res.json({ status: "ok" }); }
  catch { res.status(503).json({ status: "db_error" }); }
});

app.get("/api/config", async (_req, res) => {
  const ai = await getSetting("ai_enabled", "false");
  res.json({ orgName: env.ORG_NAME, ldapEnabled: env.LDAP_ENABLED, aiEnabled: ai === "true", quintus: !!(await quintusConfig()).url, siem: env.SIEM_PROVIDER });
});

app.use("/api/auth/login", loginLimiter);
app.use("/api/auth", authRoutes);
app.use("/api/users", usersRoutes);
app.use("/api/modules", modulesRoutes);
app.use("/api/settings", settingsRoutes);
app.use("/api/audit", auditRoutes);
app.use("/api/ai", aiRoutes);
app.use("/api/sources", sourcesRoutes);
app.use("/api/veille", veilleRoutes);
app.use("/api/cti", ctiAdvancedRoutes);
app.use("/api/cti", ctiRoutes);
app.use("/api/watchrules", watchRulesRoutes);
app.use("/api/hunts", huntsRoutes);
app.use("/api/alerts", alertsRoutes);
app.use("/api/siem", siemRoutes);
app.use("/api/ingest", ingestRoutes);
app.use("/api/link", linkLimiter, linkRoutes);
app.use("/api/quintus", quintusRoutes);
app.use("/api/correlate", correlateRoutes);
app.use("/api/dashboard", dashboardRoutes);
app.use("/api/search", searchRoutes);
app.use("/api/favorites", favoritesRoutes);

try { fs.mkdirSync(env.DATA_DIR, { recursive: true }); } catch { /* ignore */ }
app.use(express.static(path.join(__dirname, "..", "public")));

app.use("/api", notFound);
app.use(errorHandler);

const server = app.listen(env.PORT, () => {
  console.log(`Louloute API (${env.NODE_ENV}) → http://localhost:${env.PORT}`);
  console.log(`SIEM : ${env.SIEM_PROVIDER}${siemEnabled() ? " (externe)" : " (ingestion native)"}`);
  startScheduler();
});

async function shutdown(signal) {
  console.log(`\n${signal} reçu, arrêt en cours…`);
  server.close(async () => { await prisma.$disconnect().catch(() => {}); process.exit(0); });
  setTimeout(() => process.exit(1), 10000).unref();
}
process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));
