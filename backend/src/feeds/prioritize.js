import { prisma } from "../db.js";

// Score de priorité d'une CVE (0-100) combinant plusieurs signaux :
// - exploitation active (KEV) : signal le plus fort
// - probabilité d'exploitation (EPSS)
// - gravité (CVSS)
// - disponibilité d'un exploit public
// - écho dans la veille (nombre de mentions)
export function cvePriorityScore(cve) {
  let score = 0;
  const cvss = cve.cvssScore || 0;
  score += Math.min(40, cvss * 4); // jusqu'à 40 pts pour CVSS 10
  if (cve.epss != null) score += Math.round(cve.epss * 30); // jusqu'à 30 pts
  if (cve.kev) score += 25; // exploitée activement
  if (cve.exploitAvailable) score += 10;
  if (cve.mentionCount > 0) score += Math.min(5, cve.mentionCount);
  return Math.max(0, Math.min(100, Math.round(score)));
}

export function priorityLabel(score) {
  if (score >= 75) return "critique";
  if (score >= 50) return "élevé";
  if (score >= 25) return "moyen";
  return "faible";
}

// Recalcule et persiste le score de priorité d'une CVE.
export async function rescoreCve(id) {
  const cve = await prisma.cve.findUnique({ where: { id } });
  if (!cve) return null;
  const priorityScore = cvePriorityScore(cve);
  return prisma.cve.update({ where: { id }, data: { priorityScore } });
}

// Recalcule en masse (après collecte NVD/KEV/EPSS).
export async function rescoreAllCves(limit = 2000) {
  const cves = await prisma.cve.findMany({ orderBy: { updatedAt: "desc" }, take: limit });
  for (const cve of cves) {
    const priorityScore = cvePriorityScore(cve);
    if (priorityScore !== cve.priorityScore)
      await prisma.cve.update({ where: { id: cve.id }, data: { priorityScore } }).catch(() => {});
  }
  return cves.length;
}
