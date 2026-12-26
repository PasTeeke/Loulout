// Utilitaires CTI : validation, normalisation, defang/refang, détection de type,
// extraction d'IOC depuis un texte, export STIX 2.1 et CSV.

// --- Expressions de reconnaissance -----------------------------------------
const RE = {
  ipv4: /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/,
  ipv6: /\b(?:[A-F0-9]{1,4}:){2,7}[A-F0-9]{1,4}\b/i,
  domain: /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b/i,
  url: /\b(?:https?|ftp):\/\/[^\s"'<>()]+/i,
  email: /\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,63}\b/i,
  md5: /\b[a-f0-9]{32}\b/i,
  sha1: /\b[a-f0-9]{40}\b/i,
  sha256: /\b[a-f0-9]{64}\b/i,
  cve: /\bCVE-\d{4}-\d{4,7}\b/i,
};

// Domaines à ne jamais traiter comme IOC lors d'une extraction automatique.
const DOMAIN_DENYLIST = new Set([
  "example.com", "test.com", "localhost", "github.com", "microsoft.com",
  "google.com", "cisa.gov", "nist.gov", "mitre.org", "wazuh.com",
]);

const TLP_VALUES = new Set(["WHITE", "CLEAR", "GREEN", "AMBER", "AMBER+STRICT", "RED"]);

// --- Defang / refang --------------------------------------------------------
export function refang(value = "") {
  return String(value)
    .replace(/\[\.\]|\(\.\)|\{\.\}/g, ".")
    .replace(/\[:\]/g, ":")
    .replace(/\[@\]|\(at\)|\[at\]/gi, "@")
    .replace(/h(?:xx|XX)p(s?):\/\//gi, "http$1://")
    .replace(/\s*\[dot\]\s*/gi, ".")
    .trim();
}

export function defang(value = "", type = "") {
  let v = String(value);
  if (type === "url" || type === "domain" || /^https?:/i.test(v)) {
    v = v.replace(/\./g, "[.]").replace(/:\/\//g, "[://]").replace(/^http/i, "hxxp");
  } else if (type === "ip") {
    v = v.replace(/\./g, "[.]");
  } else if (type === "email") {
    v = v.replace(/@/g, "[@]").replace(/\./g, "[.]");
  }
  return v;
}

// --- Détection de type ------------------------------------------------------
export function detectType(raw = "") {
  const v = refang(raw).trim();
  if (RE.url.test(v) && /^(https?|ftp):/i.test(v)) return "url";
  if (RE.ipv4.test(v) && /^\d/.test(v)) return "ip";
  if (RE.ipv6.test(v) && v.includes(":")) return "ip";
  if (RE.sha256.test(v)) return "sha256";
  if (RE.sha1.test(v)) return "sha1";
  if (RE.md5.test(v)) return "md5";
  if (RE.email.test(v)) return "email";
  if (RE.domain.test(v)) return "domain";
  return null;
}

// --- Validation + normalisation d'une valeur pour un type donné -------------
export function normalize(rawValue, rawType) {
  const value = refang(rawValue).trim();
  const type = rawType || detectType(value);
  if (!type) return { ok: false, error: "Type indéterminé" };
  const matchers = {
    ip: () => RE.ipv4.test(value) || RE.ipv6.test(value),
    domain: () => RE.domain.test(value) && !/\s/.test(value),
    url: () => RE.url.test(value),
    email: () => RE.email.test(value),
    md5: () => RE.md5.test(value),
    sha1: () => RE.sha1.test(value),
    sha256: () => RE.sha256.test(value),
    filename: () => value.length > 0 && value.length < 260,
    registry: () => value.length > 0,
  };
  const check = matchers[type];
  if (!check) return { ok: false, error: `Type inconnu : ${type}` };
  if (!check()) return { ok: false, error: `Valeur invalide pour le type ${type}` };
  const normalized = ["md5", "sha1", "sha256"].includes(type) ? value.toLowerCase()
    : type === "domain" || type === "email" ? value.toLowerCase()
    : value;
  return { ok: true, type, value: normalized };
}

export function normalizeTlp(tlp) {
  const t = String(tlp || "AMBER").toUpperCase();
  return TLP_VALUES.has(t) ? t : "AMBER";
}

// --- Extraction d'IOC et de CVE depuis un texte libre -----------------------
export function extractIocs(text = "") {
  const found = new Map(); // clé "type:value" -> {type, value}
  const add = (type, value) => {
    const n = normalize(value, type);
    if (n.ok) found.set(`${n.type}:${n.value}`, { type: n.type, value: n.value });
  };
  const grabAll = (re, type) => {
    const g = new RegExp(re.source, re.flags.includes("g") ? re.flags : re.flags + "g");
    for (const m of String(text).matchAll(g)) {
      const val = m[0];
      if (type === "domain" && DOMAIN_DENYLIST.has(val.toLowerCase())) continue;
      add(type, val);
    }
  };
  for (const m of String(text).matchAll(new RegExp(RE.url.source, "gi"))) add("url", m[0].replace(/[.,;:!?]+$/, ""));
  grabAll(RE.sha256, "sha256");
  grabAll(RE.sha1, "sha1");
  grabAll(RE.md5, "md5");
  grabAll(RE.ipv4, "ip");
  grabAll(RE.email, "email");
  // Domaines : après les URLs/emails, en excluant ceux déjà capturés dans une URL
  const dg = new RegExp(RE.domain.source, "gi");
  for (const m of String(text).matchAll(dg)) {
    const val = m[0].toLowerCase();
    if (DOMAIN_DENYLIST.has(val)) continue;
    if ([...found.keys()].some((k) => k.includes(val))) continue;
    if (/\.(png|jpg|gif|svg|css|js|html|php|json|xml)$/i.test(val)) continue;
    add("domain", val);
  }
  return [...found.values()];
}

export function extractCves(text = "") {
  const g = new RegExp(RE.cve.source, "gi");
  return [...new Set([...String(text).matchAll(g)].map((m) => m[0].toUpperCase()))];
}

// --- Export STIX 2.1 --------------------------------------------------------
const STIX_PATTERN = {
  ip: (v) => `[ipv4-addr:value = '${v}']`,
  domain: (v) => `[domain-name:value = '${v}']`,
  url: (v) => `[url:value = '${v.replace(/'/g, "\\'")}']`,
  email: (v) => `[email-addr:value = '${v}']`,
  md5: (v) => `[file:hashes.'MD5' = '${v}']`,
  sha1: (v) => `[file:hashes.'SHA-1' = '${v}']`,
  sha256: (v) => `[file:hashes.'SHA-256' = '${v}']`,
};
const uuid = () => "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, (c) => {
  const r = (Math.random() * 16) | 0;
  return (c === "x" ? r : (r & 0x3) | 0x8).toString(16);
});

export function toStixBundle(iocs = [], campaigns = [], actors = []) {
  const objects = [];
  const now = new Date().toISOString();
  const tlpMarking = { WHITE: "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9", GREEN: "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da", AMBER: "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82", RED: "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed" };
  for (const i of iocs) {
    const pattern = STIX_PATTERN[i.type]?.(i.value);
    if (!pattern) continue;
    objects.push({
      type: "indicator", spec_version: "2.1", id: `indicator--${uuid()}`,
      created: (i.firstSeen || now), modified: (i.lastSeen || now),
      name: `${i.type} ${i.value}`, description: i.description || undefined,
      indicator_types: ["malicious-activity"], pattern, pattern_type: "stix",
      valid_from: (i.firstSeen || now),
      confidence: i.confidence === "haute" ? 85 : i.confidence === "faible" ? 25 : 50,
      object_marking_refs: [tlpMarking[normalizeTlp(i.tlp).replace("+STRICT", "")] || tlpMarking.AMBER].filter(Boolean),
    });
  }
  for (const c of campaigns) {
    objects.push({ type: "campaign", spec_version: "2.1", id: `campaign--${uuid()}`, created: c.createdAt || now, modified: c.updatedAt || now, name: c.name, description: c.description || undefined });
  }
  for (const a of actors) {
    objects.push({ type: "threat-actor", spec_version: "2.1", id: `threat-actor--${uuid()}`, created: a.createdAt || now, modified: a.updatedAt || now, name: a.name, aliases: a.aliases ? a.aliases.split(",").map((x) => x.trim()) : undefined, description: a.description || undefined });
  }
  return { type: "bundle", id: `bundle--${uuid()}`, objects };
}

// --- Export CSV -------------------------------------------------------------
export function toCsv(rows = [], columns) {
  const esc = (v) => {
    const s = String(v ?? "").replace(/^[=+\-@]/, "'$&"); // sinon un tableur lit la cellule comme une formule
    return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  const header = columns.map((c) => c.label).join(",");
  const body = rows.map((r) => columns.map((c) => esc(typeof c.get === "function" ? c.get(r) : r[c.key])).join(",")).join("\n");
  return header + "\n" + body;
}
