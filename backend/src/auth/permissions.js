import { prisma } from "../db.js";

// Droits par module (repris de Clementia) : viewer / modificateur / admin.
export const LEVELS = ["viewer", "modificateur", "admin"];
const RANK = { viewer: 1, modificateur: 2, admin: 3 };
export const rank = (lvl) => RANK[lvl] || 0;

export const ADMIN_MODULE = "administration";

export async function getUserPermissions(userId) {
  const rows = await prisma.permission.findMany({ where: { userId } });
  const map = {};
  for (const r of rows) map[r.moduleKey] = r.level;
  return map;
}

export async function getLevel(userId, moduleKey) {
  const p = await prisma.permission.findUnique({
    where: { userId_moduleKey: { userId, moduleKey } },
  });
  return p ? p.level : null;
}

export const isAdministrator = (perms) => perms?.[ADMIN_MODULE] === "admin";

export async function setUserPermissions(userId, perms) {
  const entries = Object.entries(perms || {}).filter(([, lvl]) => LEVELS.includes(lvl));
  await prisma.$transaction([
    prisma.permission.deleteMany({ where: { userId } }),
    ...entries.map(([moduleKey, level]) =>
      prisma.permission.create({ data: { userId, moduleKey, level } })
    ),
  ]);
  return getUserPermissions(userId);
}

export const requirePerm = (moduleKey, min) => async (req, res, next) => {
  try {
    const lvl = await getLevel(req.user.sub, moduleKey);
    if (rank(lvl) >= rank(min)) {
      req.permLevel = lvl;
      return next();
    }
    res.status(403).json({ error: "Droits insuffisants" });
  } catch (e) {
    next(e);
  }
};

export const requireAdmin = requirePerm(ADMIN_MODULE, "admin");
