// Fabrique de routeur CRUD réutilisable, gouvernée par les droits par module.
import { Router } from "express";
import { Prisma } from "@prisma/client";
import { prisma } from "../db.js";
import { requireAuth } from "../auth/middleware.js";
import { requirePerm } from "../auth/permissions.js";
import { audit } from "../audit.js";

export function crudRouter({ model, module, searchable = [], orderBy = { createdAt: "desc" }, sorts = {}, include, beforeWrite, narrow }) {
  const router = Router();
  const db = prisma[model];
  router.use(requireAuth);
  // Un corps de requête ne touche que cette table : une relation donnerait accès à celles d'un autre module.
  const relations = Prisma.dmmf.datamodel.models.find((m) => m.name.toLowerCase() === model.toLowerCase()).fields.filter((f) => f.kind === "object").map((f) => f.name);
  router.use((req, _res, next) => { for (const k of relations) if (req.body) delete req.body[k]; next(); });

  router.get("/", requirePerm(module, "viewer"), async (req, res, next) => {
    try {
      const { q, skip = 0, take = 100, sort, ...filters } = req.query;
      const where = narrow ? { AND: await narrow(filters) } : {};
      if (q && searchable.length)
        where.OR = searchable.map((f) => ({ [f]: { contains: String(q), mode: "insensitive" } }));
      for (const [k, v] of Object.entries(filters))
        if (typeof v === "string" && v !== "" && !["skip", "take", "q", "sort"].includes(k)) where[k] = v;
      const effectiveOrder = (sort && sorts[sort]) ? sorts[sort] : orderBy;
      const [total, rows] = await Promise.all([
        db.count({ where }),
        db.findMany({ where, orderBy: effectiveOrder, include, skip: Number(skip) || 0, take: Math.min(Number(take) || 100, 500) }),
      ]);
      res.json({ total, items: rows });
    } catch (e) { next(e); }
  });

  router.get("/:id", requirePerm(module, "viewer"), async (req, res, next) => {
    try {
      const row = await db.findUnique({ where: { id: req.params.id }, include });
      row ? res.json(row) : res.status(404).json({ error: "Introuvable" });
    } catch (e) { next(e); }
  });

  router.post("/", requirePerm(module, "modificateur"), async (req, res, next) => {
    try {
      let data = req.body || {};
      if (beforeWrite) data = beforeWrite(data, req);
      const row = await db.create({ data, include });
      audit(req, `${model}.create`, { entity: model, entityId: row.id });
      res.status(201).json(row);
    } catch (e) { next(e); }
  });

  router.put("/:id", requirePerm(module, "modificateur"), async (req, res, next) => {
    try {
      let data = req.body || {};
      if (beforeWrite) data = beforeWrite(data, req);
      delete data.id;
      const row = await db.update({ where: { id: req.params.id }, data, include });
      audit(req, `${model}.update`, { entity: model, entityId: row.id });
      res.json(row);
    } catch (e) { next(e); }
  });

  router.delete("/:id", requirePerm(module, "modificateur"), async (req, res, next) => {
    try {
      await db.delete({ where: { id: req.params.id } });
      audit(req, `${model}.delete`, { entity: model, entityId: req.params.id });
      res.status(204).end();
    } catch (e) { next(e); }
  });

  return router;
}
