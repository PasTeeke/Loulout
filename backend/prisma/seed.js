import { importAttack } from "../src/cti/attack.js";
import bcrypt from "bcryptjs";
import { prisma } from "../src/db.js";
import { env } from "../src/env.js";
import { LOG_DAYS } from "../src/settings.js";
import { assertAdminPassword, PUBLISHED_PASSWORDS } from "../src/check-secrets.js";
import { ADMIN_MODULE } from "../src/auth/permissions.js";

const DEFAULT_SETTINGS = {
  ai_enabled: "false",
  ai_provider: "anthropic",
  ai_base_url: "",
  ai_model: "",
  ai_api_key: "",
};

const MODULES = [
  { key: "dashboard", label: "Tableau de bord", category: "Pilotage", sortOrder: 1 },
  { key: "veille", label: "Veille", description: "CVE, CWE, CPE, flux RSS, bulletins, advisories", category: "Renseignement", sortOrder: 2 },
  { key: "cti", label: "CTI Tracker", description: "IOC, TTP, campagnes, acteurs", category: "Renseignement", sortOrder: 3 },
  { key: "hunting", label: "Threat Hunting", description: "Hypothèses, chasses, requêtes", category: "Détection", sortOrder: 4 },
  { key: "siem", label: "SIEM & Alertes", description: "Logs, recherche, alertes", category: "Détection", sortOrder: 5 },
  { key: "correlation", label: "Corrélations", description: "Vues croisées entre objets", category: "Détection", sortOrder: 6 },
  { key: ADMIN_MODULE, label: "Administration", description: "Comptes, droits, modules, sources", category: "Système", sortOrder: 99 },
];

const SOURCES = [
  { name: "NVD — vulnérabilités (CVE)", kind: "nvd", url: null, category: "vulnérabilités", config: { days: 2 } },
  { name: "FIRST EPSS — probabilité d'exploitation", kind: "epss", url: null, category: "vulnérabilités" },
  { name: "CISA KEV — vulnérabilités exploitées", kind: "kev", url: null, category: "vulnérabilités" },
  { name: "GitHub Security Advisories (GHSA)", kind: "ghsa", url: null, category: "vulnérabilités" },
  { name: "MITRE ATT&CK — techniques", kind: "mitre", url: null, category: "référentiel" },
  { name: "abuse.ch ThreatFox — IOC", kind: "abusech", url: null, category: "threat-intel" },
  { name: "abuse.ch URLhaus — URLs malveillantes", kind: "urlhaus", url: null, category: "threat-intel" },
  { name: "abuse.ch Feodo Tracker — C2 botnets", kind: "feodo", url: null, category: "threat-intel" },
  { name: "CERT-FR — avis & alertes", kind: "cert", url: "https://www.cert.ssi.gouv.fr/feed/", category: "CERT" },
  { name: "CISA — advisories", kind: "cert", url: "https://www.cisa.gov/cybersecurity-advisories/all.xml", category: "CERT" },
  { name: "The Hacker News", kind: "rss", url: "https://feeds.feedburner.com/TheHackersNews", category: "blog" },
  { name: "BleepingComputer", kind: "rss", url: "https://www.bleepingcomputer.com/feed/", category: "blog" },
];

const WATCH_RULES = [
  { name: "Vulnérabilité critique (RCE)", pattern: "remote code execution", field: "all", setPriority: "critique", addTags: "rce" },
  { name: "Rançongiciel", pattern: "ransomware", field: "all", setPriority: "élevé", setTheme: "ransomware", addTags: "ransomware" },
  { name: "Exploitation active (0-day)", pattern: "zero-day", field: "all", setPriority: "critique", addTags: "0day,exploité" },
  { name: "Vulnérabilité exploitée", pattern: "actively exploited", field: "all", setPriority: "critique", addTags: "exploité" },
];

async function main() {
  for (const [key, value] of Object.entries(DEFAULT_SETTINGS)) {
    const existing = await prisma.setting.findUnique({ where: { key } });
    if (!existing) await prisma.setting.create({ data: { key, value: String(value) } });
  }
  // Une base qui a déjà des journaux les garde tous, jusqu'à ce qu'une personne choisisse une durée.
  if (!(await prisma.setting.findUnique({ where: { key: LOG_DAYS } }))) await prisma.setting.create({ data: { key: LOG_DAYS, value: (await prisma.logEvent.count()) ? "0" : "90" } });
  console.log("Réglages initiaux en place.");

  for (const m of MODULES) {
    await prisma.module.upsert({ where: { key: m.key }, update: { label: m.label, description: m.description || null, category: m.category, sortOrder: m.sortOrder }, create: { ...m, description: m.description || null } });
  }
  console.log(`${MODULES.length} modules déclarés.`);

  if ((await prisma.source.count()) === 0) {
    for (const s of SOURCES) await prisma.source.create({ data: { name: s.name, kind: s.kind, url: s.url, category: s.category, config: s.config || undefined, enabled: env.FEED_ALLOW_EGRESS } });
    console.log(`${SOURCES.length} sources de veille créées (${env.FEED_ALLOW_EGRESS ? "activées" : "désactivées : air-gapped"}).`);
  }

  if ((await prisma.watchRule.count()) === 0) {
    for (const r of WATCH_RULES) await prisma.watchRule.create({ data: r });
    console.log(`${WATCH_RULES.length} règles de veille par défaut créées.`);
  }

  const { count } = await importAttack();
  if (count) console.log(`${count} techniques MITRE ATT&CK ajoutées.`);

  if ((await prisma.user.count()) === 0) {
    assertAdminPassword(env.SEED_ADMIN_PASSWORD);
    const admin = await prisma.user.create({
      data: {
        email: env.SEED_ADMIN_EMAIL,
        displayName: "Administrateur",
        provider: "local",
        passwordHash: await bcrypt.hash(env.SEED_ADMIN_PASSWORD, env.BCRYPT_ROUNDS),
      },
    });
    for (const m of MODULES) await prisma.permission.create({ data: { userId: admin.id, moduleKey: m.key, level: "admin" } });
    console.log(`Compte admin local créé : ${env.SEED_ADMIN_EMAIL}`);
  }
  // Installation antérieure : un mot de passe d'exemple encore en base est remplacé par celui de .env.
  const admin = await prisma.user.findUnique({ where: { email: env.SEED_ADMIN_EMAIL } });
  if (admin?.passwordHash && PUBLISHED_PASSWORDS.some((p) => bcrypt.compareSync(p, admin.passwordHash))) {
    assertAdminPassword(env.SEED_ADMIN_PASSWORD);
    await prisma.user.update({ where: { id: admin.id }, data: { passwordHash: await bcrypt.hash(env.SEED_ADMIN_PASSWORD, env.BCRYPT_ROUNDS) } });
    console.log(`Mot de passe d'exemple remplacé pour ${admin.email}`);
  }
  console.log("Seed terminé.");
}

main()
  .then(() => prisma.$disconnect())
  .catch(async (e) => { console.error(e); await prisma.$disconnect(); process.exit(1); });
