import { Router } from "express";
import { requireAuth } from "../auth/middleware.js";
import { requireAdmin, requirePerm } from "../auth/permissions.js";
import { chat, synthesize, summarizeCve, findDuplicates } from "../ai/pipeline.js";
import { prisma } from "../db.js";

const router = Router();
router.use(requireAuth);

router.post("/test", requireAdmin, async (_req, res) => {
  try { const txt = await chat("Réponds simplement 'OK'.", { maxTokens: 20 }); res.json({ ok: true, sample: (txt || "").slice(0, 200) }); }
  catch (e) { res.status(400).json({ error: String(e.message).slice(0, 300) }); }
});

router.post("/synthesis", requirePerm("veille", "viewer"), async (req, res) => {
  try {
    const { focus = "", priority, take = 30 } = req.body || {};
    const where = priority ? { priority } : {};
    const items = await prisma.feedItem.findMany({ where, orderBy: { publishedAt: "desc" }, take: Math.min(take, 60), select: { title: true, priority: true } });
    res.json({ synthesis: await synthesize(items, focus) });
  } catch (e) { res.status(400).json({ error: String(e.message).slice(0, 300) }); }
});

router.post("/cve/:id/summary", requirePerm("veille", "modificateur"), async (req, res) => {
  try {
    const cve = await prisma.cve.findUnique({ where: { id: req.params.id } });
    if (!cve) return res.status(404).json({ error: "CVE introuvable" });
    const summary = await summarizeCve(cve);
    await prisma.cve.update({ where: { id: cve.id }, data: { summary } });
    res.json({ summary });
  } catch (e) { res.status(400).json({ error: String(e.message).slice(0, 300) }); }
});

router.post("/dedup", requirePerm("veille", "viewer"), async (_req, res) => {
  try {
    const items = await prisma.feedItem.findMany({ where: { status: "nouveau" }, orderBy: { publishedAt: "desc" }, take: 40, select: { id: true, title: true } });
    const groups = await findDuplicates(items);
    res.json({ groups: groups.map((g) => g.map((i) => items[i]).filter(Boolean)) });
  } catch (e) { res.status(400).json({ error: String(e.message).slice(0, 300) }); }
});

export default router;
