import { Router } from "express";
import bcrypt from "bcryptjs";
import { prisma } from "../db.js";
import { env } from "../env.js";
import { requireAuth } from "../auth/middleware.js";
import { requireAdmin, getUserPermissions, setUserPermissions, isAdministrator } from "../auth/permissions.js";
import { audit } from "../audit.js";

const router = Router();
const publicUser = async (u) => {
  const permissions = await getUserPermissions(u.id);
  return { id: u.id, email: u.email, displayName: u.displayName, firstName: u.firstName, lastName: u.lastName, description: u.description, provider: u.provider, status: u.status, lastLogin: u.lastLogin, permissions, isAdmin: isAdministrator(permissions) };
};

router.use(requireAuth, requireAdmin);

router.get("/", async (_req, res) => {
  const users = await prisma.user.findMany({ orderBy: { createdAt: "asc" } });
  res.json(await Promise.all(users.map(publicUser)));
});

router.post("/", async (req, res) => {
  if (env.LDAP_ENABLED)
    return res.status(403).json({ error: "Création de comptes locaux désactivée : l'authentification Active Directory est active. Les utilisateurs sont provisionnés à leur première connexion." });
  const { email, displayName, description, password, permissions } = req.body || {};
  if (!email || !displayName || !password) return res.status(400).json({ error: "email, displayName et password sont requis" });
  if (await prisma.user.findUnique({ where: { email } })) return res.status(409).json({ error: "Cet email est déjà utilisé" });
  const user = await prisma.user.create({ data: { email, displayName, description: description || null, provider: "local", passwordHash: await bcrypt.hash(password, env.BCRYPT_ROUNDS) } });
  if (permissions) await setUserPermissions(user.id, permissions);
  audit(req, "user.create", { entity: "user", entityId: user.id, details: { email } });
  res.status(201).json(await publicUser(user));
});

router.get("/:id/permissions", async (req, res) => {
  res.json(await getUserPermissions(req.params.id));
});
router.put("/:id/permissions", async (req, res) => {
  const perms = req.body?.permissions || req.body || {};
  const map = Array.isArray(perms) ? Object.fromEntries(perms.map((p) => [p.moduleKey, p.level])) : perms;
  const out = await setUserPermissions(req.params.id, map);
  audit(req, "user.permissions", { entity: "user", entityId: req.params.id, details: map });
  res.json(out);
});

router.patch("/:id/status", async (req, res) => {
  const cur = await prisma.user.findUnique({ where: { id: req.params.id } });
  if (!cur) return res.status(404).json({ error: "Introuvable" });
  const user = await prisma.user.update({ where: { id: cur.id }, data: { status: cur.status === "Actif" ? "Suspendu" : "Actif" } });
  audit(req, "user.status", { entity: "user", entityId: user.id, details: { status: user.status } });
  res.json(await publicUser(user));
});

router.delete("/:id", async (req, res) => {
  if (req.params.id === req.user.sub) return res.status(400).json({ error: "Vous ne pouvez pas supprimer votre propre compte" });
  await prisma.user.delete({ where: { id: req.params.id } }).catch(() => {});
  audit(req, "user.delete", { entity: "user", entityId: req.params.id });
  res.status(204).end();
});

export default router;
