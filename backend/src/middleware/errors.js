export const notFound = (_req, res) =>
  res.status(404).json({ error: "Ressource introuvable" });

// eslint-disable-next-line no-unused-vars
export function errorHandler(err, _req, res, _next) {
  console.error("[error]", err?.stack || err?.message || err);
  if (res.headersSent) return;
  const known = { P2025: [404, "Introuvable"], P2002: [409, "Cet élément existe déjà"], P2003: [400, "Élément lié introuvable"] }[err?.code]
    || (err?.name === "PrismaClientValidationError" ? [400, "Valeur invalide"] : null);
  if (known) return res.status(known[0]).json({ error: known[1] });
  res.status(err.status || 500).json({ error: err.publicMessage || "Erreur interne" });
}
