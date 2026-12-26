// Logiciels de l'organisation : sert à repérer les CVE et les articles qui la concernent.
import { prisma } from "../db.js";
import { getSetting, setSetting } from "../settings.js";

export const parsePark = (text) => [...new Set(String(text || "").split(/[\n,;]/).map((x) => x.trim()).filter((x) => x.length >= 2))].slice(0, 300);
export const getOwnPark = async () => parsePark(await getSetting("my_products", ""));
// Logiciels vus par Quintus sur les actifs exposés, au format « éditeur:produit ».
export const getSeenPark = async () => parsePark((await prisma.setting.findMany({ where: { key: { startsWith: "quintus_products:" } } })).map((s) => s.value).join("\n"));
export const getPark = async () => [...new Set([...(await getOwnPark()), ...(await getSeenPark())])];
export const savePark = (text) => setSetting("my_products", parsePark(text).join("\n"));

// shortcut: recherche du nom dans le texte (« PHP » trouve aussi « phpMyAdmin »), à remplacer par des CPE exacts si le bruit gêne.
export const cveInPark = (products) => (!products.length ? { id: "" } : { OR: products.flatMap((p) => [{ description: { contains: p, mode: "insensitive" } }, { cpes: { contains: p.replace(/\s+/g, "_"), mode: "insensitive" } }]) });
