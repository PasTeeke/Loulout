import { prisma } from "./db.js";

// Journal d'audit — traçabilité des actions sensibles.
// Compatible avec un req Express (récupère ip/acteur) ou un appel direct.
export function audit(req, action, { userEmail, entity, entityId, details } = {}) {
  const ip = req?.ip || null; // tient compte de TRUST_PROXY, contrairement à l'en-tête brut
  return prisma.auditLog
    .create({
      data: {
        userEmail: userEmail || req?.user?.email || null,
        action,
        entity: entity || null,
        entityId: entityId || null,
        details: details ? JSON.stringify(details).slice(0, 4000) : null,
        ip,
      },
    })
    .catch(() => {});
}

export const listAudit = (limit = 200) =>
  prisma.auditLog.findMany({ orderBy: { ts: "desc" }, take: limit });
