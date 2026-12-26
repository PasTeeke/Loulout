// Catalogue MITRE ATT&CK Enterprise fourni avec Louloute, et couverture par les campagnes et les chasses.
import { readFileSync } from "node:fs";
import { prisma } from "../db.js";

export const ATTACK = JSON.parse(readFileSync(new URL("./attack.json", import.meta.url), "utf8"));
const TACTIC = Object.fromEntries(ATTACK.tactics);

// Ajoute les techniques absentes. Celles déjà en base ne sont pas touchées.
export const importAttack = () => prisma.ttp.createMany({
  skipDuplicates: true,
  data: ATTACK.techniques.map(([id, name, tactics]) => ({ id, name, tactic: tactics.map((t) => TACTIC[t]).join(", "), url: `https://attack.mitre.org/techniques/${id.replace(".", "/")}/` })),
});

const parent = (id) => id.trim().toUpperCase().split(".")[0];
// Compte, par technique mère, les campagnes qui l'emploient et les chasses qui la visent.
export function countCoverage(campaignTtps, hunts) {
  const seen = {};
  const add = (id, kind, who) => ((seen[parent(id)] ||= { campaigns: new Set(), hunts: new Set() })[kind].add(who));
  for (const c of campaignTtps) add(c.ttpId, "campaigns", c.campaignId);
  for (const h of hunts) for (const id of (h.mitreTtps || "").split(/[\s,;]+/).filter(Boolean)) add(id, "hunts", h.id);
  return Object.fromEntries(Object.entries(seen).map(([id, s]) => [id, { campaigns: s.campaigns.size, hunts: s.hunts.size }]));
}
export async function coverage() {
  const [ct, hunts] = await Promise.all([prisma.campaignTtp.findMany(), prisma.hunt.findMany({ where: { mitreTtps: { not: null } }, select: { id: true, mitreTtps: true } })]);
  const counts = countCoverage(ct, hunts), mothers = ATTACK.techniques.filter(([id]) => !id.includes("."));
  return { version: ATTACK.version, notice: ATTACK.notice, tactics: ATTACK.tactics.map(([key, label]) => ({ label, techniques: mothers.filter((t) => t[2].includes(key)).map(([id, name]) => ({ id, name, campaigns: 0, hunts: 0, ...counts[id] })) })) };
}
