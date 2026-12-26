import { Router } from "express";
import { prisma } from "../db.js";
import { requireAuth } from "../auth/middleware.js";
import { getLevel } from "../auth/permissions.js";

const router = Router();
router.use(requireAuth);

router.get("/", async (req, res, next) => {
  try {
    const q = String(req.query.q || "").trim();
    if (q.length < 2) return res.json({ q, groups: [] });
    const uid = req.user.sub;
    const may = async (mod) => (await getLevel(uid, mod)) != null;
    const groups = [];
    const like = { contains: q, mode: "insensitive" };

    if (await may("veille")) {
      const [feed, cve] = await Promise.all([
        prisma.feedItem.findMany({ where: { OR: [{ title: like }, { summary: like }] }, take: 6, select: { id: true, title: true, priority: true } }),
        prisma.cve.findMany({ where: { OR: [{ id: like }, { description: like }] }, take: 6, select: { id: true, description: true, severity: true } }),
      ]);
      if (feed.length) groups.push({ type: "veille", label: "Veille", items: feed.map((f) => ({ id: f.id, title: f.title, badge: f.priority })) });
      if (cve.length) groups.push({ type: "cve", label: "CVE", items: cve.map((c) => ({ id: c.id, title: `${c.id} — ${(c.description || "").slice(0, 80)}`, badge: c.severity })) });
    }
    if (await may("cti")) {
      const [iocs, camps, actors] = await Promise.all([
        prisma.ioc.findMany({ where: { value: like }, take: 6, select: { id: true, type: true, value: true, severity: true } }),
        prisma.campaign.findMany({ where: { name: like }, take: 6, select: { id: true, name: true, status: true } }),
        prisma.actor.findMany({ where: { OR: [{ name: like }, { aliases: like }] }, take: 6, select: { id: true, name: true } }),
      ]);
      if (iocs.length) groups.push({ type: "ioc", label: "IOC", items: iocs.map((i) => ({ id: i.id, title: `${i.type} ${i.value}`, badge: i.severity })) });
      if (camps.length) groups.push({ type: "campaign", label: "Campagnes", items: camps.map((c) => ({ id: c.id, title: c.name, badge: c.status })) });
      const ttps = await prisma.ttp.findMany({ where: { OR: [{ id: like }, { name: like }] }, take: 6, orderBy: { id: "asc" }, select: { id: true, name: true } });
      if (ttps.length) groups.push({ type: "ttp", label: "Techniques ATT&CK", items: ttps.map((t) => ({ id: t.id, title: `${t.id} ${t.name}` })) });
      if (actors.length) groups.push({ type: "actor", label: "Acteurs", items: actors.map((a) => ({ id: a.id, title: a.name })) });
    }
    if (await may("hunting")) {
      const hunts = await prisma.hunt.findMany({ where: { OR: [{ title: like }, { hypothesis: like }] }, take: 6, select: { id: true, title: true, status: true } });
      if (hunts.length) groups.push({ type: "hunt", label: "Chasses", items: hunts.map((h) => ({ id: h.id, title: h.title, badge: h.status })) });
    }
    if (await may("siem")) {
      const alerts = await prisma.alert.findMany({ where: { title: like }, take: 6, select: { id: true, title: true, severity: true } });
      if (alerts.length) groups.push({ type: "alert", label: "Alertes", items: alerts.map((a) => ({ id: a.id, title: a.title, badge: a.severity })) });
    }
    res.json({ q, groups });
  } catch (e) { next(e); }
});

export default router;
