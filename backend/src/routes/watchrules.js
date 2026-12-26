import { crudRouter } from "./_crud.js";

// Règles de veille : mots-clés / produits surveillés qui, à la collecte,
// forcent priorité, thème et tags des articles correspondants.
export default crudRouter({
  model: "watchRule",
  module: "veille",
  searchable: ["name", "pattern"],
  orderBy: [{ hitCount: "desc" }],
  beforeWrite: (data) => {
    const refuse = (publicMessage) => { throw Object.assign(new Error(publicMessage), { status: 400, publicMessage }); };
    for (const k of ["name", "pattern"]) if (data[k] !== undefined && !String(data[k] ?? "").trim()) refuse("Le nom et le mot cherché sont requis");
    if (data.isRegex) try { new RegExp(data.pattern); } catch { refuse("Expression régulière invalide"); }
    const { hitCount, createdAt, updatedAt, ...rest } = data;
    return rest;
  },
});
