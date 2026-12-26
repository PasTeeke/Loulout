// Chaîne de traitement d'une source : collecte -> déduplication -> persistance
// -> enrichissement IA optionnel.
import { prisma } from "../db.js";
import { collect } from "./connectors.js";
import { getSetting } from "../settings.js";
import { enrichFeedItem } from "../ai/pipeline.js";
import { audit } from "../audit.js";
import { extractCves, extractIocs } from "../cti/ioc-utils.js";
import { rescoreCve } from "./prioritize.js";

async function upsertTags(labels = []) {
  const out = [];
  for (const raw of labels.slice(0, 5)) {
    const label = String(raw).trim().toLowerCase();
    if (!label) continue;
    const tag = await prisma.tag.upsert({ where: { label }, update: {}, create: { label } });
    out.push({ id: tag.id });
  }
  return out;
}

// Applique les règles de veille actives à un article ; renvoie les surcharges
// (priorité, thème, tags) et les noms de règles déclenchées.
async function applyWatchRules(title, content) {
  const rules = await prisma.watchRule.findMany({ where: { enabled: true } });
  if (!rules.length) return null;
  const hay = { title: (title || "").toLowerCase(), content: (content || "").toLowerCase(), all: `${title} ${content}`.toLowerCase() };
  const matched = [];
  let priority, theme; const tags = new Set();
  for (const r of rules) {
    const target = hay[r.field] || hay.all;
    let hit = false;
    if (r.isRegex) { try { hit = new RegExp(r.pattern, "i").test(target); } catch { hit = false; } }
    else hit = target.includes(r.pattern.toLowerCase());
    if (!hit) continue;
    matched.push(r.name);
    if (r.setPriority) priority = r.setPriority;
    if (r.setTheme) theme = r.setTheme;
    for (const t of (r.addTags || "").split(",").map((x) => x.trim()).filter(Boolean)) tags.add(t);
    await prisma.watchRule.update({ where: { id: r.id }, data: { hitCount: { increment: 1 } } }).catch(() => {});
  }
  if (!matched.length) return null;
  return { priority, theme, tags: [...tags], matched };
}

// Extrait CVE et IOC d'un article, lie les CVE connues et incrémente leurs mentions.
async function extractEntities(title, content) {
  const text = `${title}\n${content || ""}`;
  const cves = extractCves(text);
  const iocs = extractIocs(text).slice(0, 30);
  for (const id of cves) {
    const cve = await prisma.cve.findUnique({ where: { id } });
    if (cve) {
      await prisma.cve.update({ where: { id }, data: { mentionCount: { increment: 1 } } }).catch(() => {});
      await rescoreCve(id).catch(() => {});
    }
  }
  return { cves, iocs };
}

export async function runSource(source, { enrich = null } = {}) {
  let items = [];
  try {
    items = await collect(source);
    await prisma.source.update({ where: { id: source.id }, data: { lastRunAt: new Date(), lastStatus: "ok", lastError: null } });
  } catch (e) {
    await prisma.source.update({ where: { id: source.id }, data: { lastRunAt: new Date(), lastStatus: "error", lastError: String(e.message).slice(0, 300) } });
    throw e;
  }

  const aiOn = enrich ?? ((await getSetting("ai_enabled", "false")) === "true");
  let created = 0, enriched = 0;

  for (const it of items) {
    const exists = await prisma.feedItem.findUnique({ where: { guid: it.guid } });
    if (exists) continue;

    let ai = {};
    if (aiOn) {
      try { ai = await enrichFeedItem({ title: it.title, content: it.rawContent, url: it.url }); enriched++; }
      catch { /* IA indisponible : on stocke brut */ }
    }

    // Extraction automatique d'entités (CVE, IOC) et application des règles de veille.
    const entities = await extractEntities(it.title, it.rawContent);
    const rule = await applyWatchRules(it.title, it.rawContent);

    const item = await prisma.feedItem.create({
      data: {
        sourceId: source.id, guid: it.guid, title: it.title.slice(0, 500),
        url: it.url || null, publishedAt: it.publishedAt || null,
        rawContent: (it.rawContent || "").slice(0, 8000),
        summary: ai.summary || null,
        theme: rule?.theme || ai.theme || null,
        priority: rule?.priority || ai.priority || "à trier",
        priorityScore: Number.isFinite(ai.priorityScore) ? ai.priorityScore : 0,
        cveRefs: entities.cves.length ? entities.cves.join(",") : null,
        iocRefs: entities.iocs.length ? entities.iocs : undefined,
        matchedRules: rule?.matched?.length ? rule.matched.join(",") : null,
      },
    });
    const allTags = [...(ai.tags || []), ...((rule?.tags) || [])];
    if (allTags.length) {
      const tags = await upsertTags(allTags);
      await prisma.feedItem.update({ where: { id: item.id }, data: { tags: { connect: tags } } });
    }
    created++;
  }

  await prisma.source.update({ where: { id: source.id }, data: { itemCount: { increment: created } } });
  return { source: source.name, collected: items.length, created, enriched };
}

export async function runAllSources(reqUser = null) {
  const sources = await prisma.source.findMany({ where: { enabled: true } });
  const results = [];
  for (const s of sources) {
    try { results.push(await runSource(s)); }
    catch (e) { results.push({ source: s.name, error: String(e.message).slice(0, 200) }); }
  }
  audit({ user: reqUser }, "feed.run_all", { details: { sources: results.length } });
  return results;
}
