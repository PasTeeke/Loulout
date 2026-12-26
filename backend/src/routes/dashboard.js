import { Router } from "express";
import { prisma } from "../db.js";
import { requireAuth } from "../auth/middleware.js";
import { getUserPermissions } from "../auth/permissions.js";
import { cveInPark, getPark } from "../cti/park.js";
import { getSiem, siemEnabled } from "../siem/adapter.js";

const router = Router();
router.use(requireAuth);

const since = (days) => new Date(Date.now() - days * 864e5);

router.get("/overview", async (_req, res) => {
  const park = await getPark();
  const [feedNew, cveCrit, kev, iocActifs, campActives, alertsNew, huntsOpen, mine] = await Promise.all([
    prisma.feedItem.count({ where: { status: "nouveau" } }),
    prisma.cve.count({ where: { severity: "critique", publishedAt: { gte: since(30) } } }),
    prisma.cve.count({ where: { kev: true } }),
    prisma.ioc.count({ where: { status: "actif" } }),
    prisma.campaign.count({ where: { status: "active" } }),
    prisma.alert.count({ where: { status: "nouvelle" } }),
    prisma.hunt.count({ where: { status: { in: ["ouvert", "en cours"] } } }),
    park.length ? prisma.cve.count({ where: { AND: [cveInPark(park), { OR: [{ kev: true }, { publishedAt: { gte: since(30) } }] }] } }) : null,
  ]);
  res.json({ feedNew, cveCrit, kev, iocActifs, campActives, alertsNew, huntsOpen, mine });
});

router.get("/analyste", async (req, res) => {
  const may = await getUserPermissions(req.user.sub);
  const [topFeed, recentAlerts, kevCves] = await Promise.all([
    !may.veille ? [] : prisma.feedItem.findMany({ where: { priority: { in: ["critique", "élevé"] }, status: "nouveau" }, orderBy: { priorityScore: "desc" }, take: 10, include: { source: { select: { name: true } } } }),
    !may.siem ? [] : prisma.alert.findMany({ where: { status: { in: ["nouvelle", "en cours"] } }, orderBy: { createdAt: "desc" }, take: 10 }),
    prisma.cve.findMany({ where: { kev: true }, orderBy: { publishedAt: "desc" }, take: 10 }),
  ]);
  res.json({ topFeed, recentAlerts, kevCves });
});

router.get("/cti", async (_req, res) => {
  const [iocByType, campBySev, topActors, ttpCount] = await Promise.all([
    prisma.ioc.groupBy({ by: ["type"], where: { status: "actif" }, _count: { _all: true } }),
    prisma.campaign.groupBy({ by: ["severity"], _count: { _all: true } }),
    prisma.actor.findMany({ take: 8, include: { _count: { select: { campaigns: true } } }, orderBy: { updatedAt: "desc" } }),
    prisma.ttp.count(),
  ]);
  res.json({ iocByType: iocByType.map((r) => ({ key: r.type, count: r._count._all })), campBySev: campBySev.map((r) => ({ key: r.severity, count: r._count._all })), topActors, ttpCount });
});

router.get("/veille", async (_req, res) => {
  const [byTheme, byPriority, bySource, last7] = await Promise.all([
    prisma.feedItem.groupBy({ by: ["theme"], _count: { _all: true } }),
    prisma.feedItem.groupBy({ by: ["priority"], _count: { _all: true } }),
    prisma.feedItem.groupBy({ by: ["sourceId"], _count: { _all: true } }),
    prisma.feedItem.count({ where: { createdAt: { gte: since(7) } } }),
  ]);
  res.json({ byTheme: byTheme.filter((t) => t.theme).map((t) => ({ key: t.theme, count: t._count._all })), byPriority: byPriority.map((p) => ({ key: p.priority, count: p._count._all })), sourceCount: bySource.length, last7 });
});

router.get("/hunting", async (_req, res) => {
  const [byStatus, recent] = await Promise.all([
    prisma.hunt.groupBy({ by: ["status"], _count: { _all: true } }),
    prisma.hunt.findMany({ orderBy: { updatedAt: "desc" }, take: 8, include: { owner: { select: { displayName: true } } } }),
  ]);
  res.json({ byStatus: byStatus.map((s) => ({ key: s.status, count: s._count._all })), recent });
});

router.get("/siem", async (_req, res) => {
  if (!siemEnabled()) { const c = await prisma.logEvent.count(); return res.json({ enabled: false, events: c }); }
  try { res.json({ enabled: true, ...(await getSiem().stats()) }); } catch (e) { res.json({ enabled: true, error: String(e.message).slice(0, 200) }); }
});

export default router;
