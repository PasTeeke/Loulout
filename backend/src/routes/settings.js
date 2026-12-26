import { Router } from "express";
import { requireAuth } from "../auth/middleware.js";
import { requireAdmin } from "../auth/permissions.js";
import { getSettings, setSetting, getSetting, integrationsStatus, API_KEY_FIELDS, LOG_DAYS } from "../settings.js";
import { env } from "../env.js";
import { getSiem, siemEnabled } from "../siem/adapter.js";
import { audit } from "../audit.js";
import { prisma } from "../db.js";
import { askQuintus, quintusConfig } from "../services/quintus.js";
import { LINK_KEY_MIN } from "../link.js";
import { getDigestConfig, saveDigestConfig, sendDigest } from "../services/digest.js";

const router = Router();
router.use(requireAuth, requireAdmin);

const quintusView = async () => { const { url, key, auto } = await quintusConfig(); return { url, auto, keySet: !!key }; };

router.get("/", async (_req, res) => {
  const s = await getSettings(["ai_enabled", "ai_provider", "ai_base_url", "ai_model", "ai_api_key"]);
  let siem = { provider: env.SIEM_PROVIDER, enabled: siemEnabled(), ok: false };
  if (siemEnabled()) { try { siem = { ...siem, ...(await getSiem().health()) }; } catch (e) { siem.error = String(e.message).slice(0, 200); } }
  res.json({
    orgName: env.ORG_NAME,
    ai: { enabled: s.ai_enabled === "true", provider: s.ai_provider || "anthropic", base_url: s.ai_base_url || "", model: s.ai_model || "", has_key: !!s.ai_api_key },
    siem,
    logs: { days: Number(await getSetting(LOG_DAYS, "0")), total: await prisma.logEvent.count() },
    feed: { enabled: env.FEED_ENABLED, hour: env.FEED_HOUR, minute: env.FEED_MINUTE, pollMinutes: env.FEED_POLL_MINUTES, allowEgress: env.FEED_ALLOW_EGRESS },
    integrations: await integrationsStatus(),
    ldap: { enabled: env.LDAP_ENABLED },
    quintus: await quintusView(),
  });
});

// PUT /api/settings/keys — clés threat-intel saisies dans l'interface.
// Champ absent = inchangé ; chaîne vide = effacer (le .env reprend le relais).
router.put("/keys", async (req, res) => {
  const body = req.body || {};
  for (const f of API_KEY_FIELDS) {
    if (Object.prototype.hasOwnProperty.call(body, f)) {
      await setSetting(f, String(body[f] ?? "").trim());
    }
  }
  audit(req, "settings.keys", {});
  res.json({ integrations: await integrationsStatus() });
});

// PUT /api/settings/quintus  { url, auto, key? } — clé absente = inchangée. L'adresse vide coupe la liaison dans ce sens.
router.put("/quintus", async (req, res) => {
  const { url = "", auto = false, key } = req.body || {};
  const address = String(url).trim();
  if (address && !/^https?:$/.test(URL.canParse(address) ? new URL(address).protocol : "")) return res.status(400).json({ error: "Adresse attendue : http(s)://…" });
  if (key !== undefined && key !== "" && String(key).trim().length < LINK_KEY_MIN) return res.status(400).json({ error: `Clé trop courte : ${LINK_KEY_MIN} caractères au moins.` });
  await setSetting("quintus_url", address);
  await setSetting("quintus_auto", auto ? "true" : "false");
  if (key !== undefined) await setSetting("quintus_key", String(key).trim());
  audit(req, "settings.quintus", {});
  res.json(await quintusView());
});
router.post("/quintus/test", async (_req, res) => {
  try { await askQuintus("/"); res.json({ ok: true }); }
  catch (e) { res.status(400).json({ error: e.message }); }
});

// PUT /api/settings/logs  { days } — 0 : tout garder. L'effacement passe chaque nuit.
router.put("/logs", async (req, res) => {
  const days = req.body?.days;
  if (!Number.isInteger(days) || days < 0 || days > 3650) return res.status(400).json({ error: "Durée attendue : de 0 à 3650 jours." });
  await setSetting(LOG_DAYS, days);
  audit(req, "settings.logs", { details: { days } });
  res.json({ days });
});

router.put("/ai", async (req, res) => {
  const { enabled = false, provider = "anthropic", base_url = "", model = "", api_key } = req.body || {};
  await setSetting("ai_enabled", enabled ? "true" : "false");
  await setSetting("ai_provider", provider === "openai" ? "openai" : "anthropic");
  await setSetting("ai_base_url", String(base_url));
  await setSetting("ai_model", String(model));
  if (api_key) await setSetting("ai_api_key", String(api_key));
  audit(req, "settings.ai", { details: { enabled, provider, model } });
  res.json({ ok: true });
});

// ── Digest de veille (webhook / e-mail) ─────────────────────────────────────
router.get("/digest", async (_req, res) => {
  const cfg = await getDigestConfig();
  // Ne jamais renvoyer le mot de passe SMTP.
  res.json({ ...cfg, smtp: { ...cfg.smtp, pass: undefined, passSet: !!cfg.smtp.pass } });
});
router.put("/digest", async (req, res) => {
  await saveDigestConfig(req.body || {});
  audit(req, "settings.digest", {});
  const cfg = await getDigestConfig();
  res.json({ ...cfg, smtp: { ...cfg.smtp, pass: undefined, passSet: !!cfg.smtp.pass } });
});
router.post("/digest/test", async (req, res) => {
  try { res.json(await sendDigest({ test: true })); }
  catch (e) { res.status(500).json({ error: String(e.message) }); }
});

export default router;
