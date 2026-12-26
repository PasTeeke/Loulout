import { Router } from "express";
import bcrypt from "bcryptjs";
import { prisma } from "../db.js";
import { env } from "../env.js";
import { signToken } from "./jwt.js";
import { requireAuth } from "./middleware.js";
import { ldapAuthenticate } from "./ldap.js";
import { getUserPermissions, isAdministrator, setUserPermissions } from "./permissions.js";
import { audit } from "../audit.js";

const router = Router();

async function publicUser(u) {
  const permissions = await getUserPermissions(u.id);
  return {
    id: u.id, email: u.email, firstName: u.firstName, lastName: u.lastName,
    displayName: u.displayName, description: u.description, provider: u.provider,
    status: u.status, permissions, isAdmin: isAdministrator(permissions),
  };
}

// POST /api/auth/login  { username, password, provider?: "local" | "ldap" }
router.post("/login", async (req, res) => {
  const { username, password, provider } = req.body || {};
  if (!username || !password)
    return res.status(400).json({ error: "username et password sont requis" });

  const fail = (code, msg) => {
    audit(req, "login.failed", { userEmail: String(username).slice(0, 200), details: { provider: provider || "local" } });
    return res.status(code).json({ error: msg });
  };

  try {
    let user;
    if (provider === "ldap") {
      if (!env.LDAP_ENABLED) return fail(400, "Authentification LDAP désactivée");
      const ldap = await ldapAuthenticate(username, password);
      const known = await prisma.user.findUnique({ where: { email: ldap.email } });
      // L'e-mail vient de l'annuaire : il ne doit pas donner les droits d'un compte local.
      if (known && known.provider !== "ldap") return fail(403, "Un compte local utilise déjà cet e-mail. Un administrateur doit d'abord le supprimer.");
      const identity = {
        displayName: ldap.displayName, firstName: ldap.firstName || null,
        lastName: ldap.lastName || null, description: ldap.description || null,
        provider: "ldap", lastLogin: new Date(),
      };
      user = await prisma.user.upsert({
        where: { email: ldap.email },
        update: identity,
        create: { email: ldap.email, status: "Actif", ...identity },
      });
      if (ldap.perms && Object.keys(ldap.perms).length)
        await setUserPermissions(user.id, ldap.perms);
    } else {
      user = await prisma.user.findUnique({ where: { email: username } });
      if (!user || user.provider !== "local" || !user.passwordHash)
        return fail(401, "Identifiants invalides");
      const ok = await bcrypt.compare(password, user.passwordHash);
      if (!ok) return fail(401, "Identifiants invalides");
      user = await prisma.user.update({ where: { id: user.id }, data: { lastLogin: new Date() } });
    }

    if (user.status !== "Actif") return fail(403, "Compte suspendu");

    const token = signToken({ sub: user.id, provider: user.provider, email: user.email });
    audit(req, "login.success", { userEmail: user.email, details: { provider: user.provider } });
    res.json({ token, user: await publicUser(user) });
  } catch (e) {
    return fail(401, e.message || "Échec de l'authentification");
  }
});

router.get("/me", requireAuth, async (req, res) => {
  const user = await prisma.user.findUnique({ where: { id: req.user.sub } });
  if (!user) return res.status(404).json({ error: "Utilisateur introuvable" });
  res.json(await publicUser(user));
});

export default router;
