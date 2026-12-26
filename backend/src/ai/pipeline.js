// Pipeline IA de Louloute. Opt-in, configuré depuis l'UI (Settings), multi-fournisseur.
import { getSettings } from "../settings.js";

const SYSTEM_BASE =
  "Tu es l'assistant Blue Team de Louloute, plateforme de veille cyber, CTI et threat hunting. " +
  "Tu es factuel, concis et opérationnel. Tu n'inventes jamais d'information absente de l'entrée ; " +
  "si une donnée manque, tu le dis. Tu écris en français.";

export async function chat(userMsg, { system = SYSTEM_BASE, maxTokens = 1000 } = {}) {
  const s = await getSettings(["ai_enabled", "ai_provider", "ai_base_url", "ai_model", "ai_api_key"]);
  if (s.ai_enabled !== "true") throw new Error("Le module IA est désactivé.");
  if (!s.ai_api_key) throw new Error("Aucune clé API configurée.");
  const model = s.ai_model;
  if (!model) throw new Error("Aucun modèle configuré : indiquez son nom dans les réglages IA.");

  if (s.ai_provider === "anthropic" || !s.ai_provider) {
    const b = (s.ai_base_url || "https://api.anthropic.com").replace(/\/$/, "");
    const res = await fetch(b + "/v1/messages", {
      method: "POST",
      headers: { "x-api-key": s.ai_api_key, "anthropic-version": "2023-06-01", "content-type": "application/json" },
      body: JSON.stringify({ model, max_tokens: maxTokens, system, messages: [{ role: "user", content: userMsg }] }),
    });
    if (!res.ok) throw new Error(`API IA : ${res.status} ${(await res.text()).slice(0, 200)}`);
    const data = await res.json();
    return (data.content || []).filter((x) => x.type === "text").map((x) => x.text).join("");
  }

  const b = (s.ai_base_url || "https://api.openai.com").replace(/\/$/, "");
  const res = await fetch(b + "/v1/chat/completions", {
    method: "POST",
    headers: { Authorization: "Bearer " + s.ai_api_key, "Content-Type": "application/json" },
    body: JSON.stringify({ model, max_tokens: maxTokens, messages: [{ role: "system", content: system }, { role: "user", content: userMsg }] }),
  });
  if (!res.ok) throw new Error(`API IA : ${res.status} ${(await res.text()).slice(0, 200)}`);
  const data = await res.json();
  return data.choices?.[0]?.message?.content || "";
}

async function chatJson(userMsg, opts) {
  const raw = await chat(userMsg + "\n\nRéponds UNIQUEMENT par du JSON valide, sans texte autour.", opts);
  const clean = String(raw).replace(/```json|```/g, "").trim();
  try { return JSON.parse(clean); } catch { return null; }
}

export async function enrichFeedItem({ title, content, url }) {
  const out = await chatJson(
    `Élément de veille cyber à traiter.\nTitre : ${title}\nURL : ${url || "—"}\nContenu :\n${String(content || "").slice(0, 6000)}\n\n` +
      `Produis un objet JSON avec les clés : ` +
      `"summary" (résumé en 2-3 phrases pour un analyste, en français), ` +
      `"theme" (un thème parmi : vulnérabilité, ransomware, phishing, malware, APT, fuite de données, ` +
      `patch/correctif, réglementaire, autre), ` +
      `"priority" (parmi : critique, élevé, moyen, faible), ` +
      `"priorityScore" (entier 0-100), ` +
      `"tags" (tableau de 1 à 5 mots-clés courts).`,
    { maxTokens: 700 }
  );
  return out || {};
}

export async function summarizeCve(cve) {
  return chat(
    `Résume cette vulnérabilité pour une équipe Blue Team, en 2 phrases : impact concret et action prioritaire.\n` +
      `${cve.id} — CVSS ${cve.cvssScore ?? "?"} (${cve.severity}). ${cve.kev ? "Exploitée activement (KEV). " : ""}` +
      `Description : ${String(cve.description || "").slice(0, 1500)}`,
    { maxTokens: 300 }
  );
}

export async function findDuplicates(items) {
  const list = items.map((i, n) => `${n}. ${i.title}`).join("\n");
  const out = await chatJson(
    `Voici des titres d'éléments de veille. Regroupe ceux qui traitent du MÊME sujet (doublons).\n${list}\n\n` +
      `Réponds par un JSON : { "groups": [[indices], ...] } ne contenant que les groupes de 2 items ou plus.`,
    { maxTokens: 600 }
  );
  return out?.groups || [];
}

export async function synthesize(items, focus = "") {
  const bullet = items.slice(0, 40).map((i) => `- [${i.priority || "?"}] ${i.title}`).join("\n");
  return chat(
    `À partir de ces éléments de veille récents, rédige une synthèse opérationnelle pour un analyste ` +
      `(3 à 6 points), en mettant en avant les priorités et les actions recommandées.` +
      (focus ? ` Concentre-toi sur : ${focus}.` : "") +
      `\n\n${bullet}`,
    { maxTokens: 900 }
  );
}
