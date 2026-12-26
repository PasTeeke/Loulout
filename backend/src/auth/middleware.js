import { verifyToken } from "./jwt.js";
import { prisma } from "../db.js";

// Vérifie le jeton PUIS revalide le compte en base (révocation immédiate).
export async function requireAuth(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: "Authentification requise" });

  let payload;
  try {
    payload = verifyToken(token);
  } catch {
    return res.status(401).json({ error: "Jeton invalide ou expiré" });
  }

  try {
    const user = await prisma.user.findUnique({ where: { id: payload.sub } });
    if (!user || user.status !== "Actif")
      return res.status(401).json({ error: "Session invalide" });
    req.user = { sub: user.id, provider: user.provider, email: user.email };
    next();
  } catch (e) {
    next(e);
  }
}
