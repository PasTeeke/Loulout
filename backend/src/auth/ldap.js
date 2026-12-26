import { Client } from "ldapts";
import { env } from "../env.js";

// Échappe les caractères spéciaux d'un filtre LDAP (RFC 4515)
const escapeFilter = (s = "") =>
  String(s).replace(/[*()\\\0]/g, (c) => ({
    "*": "\\2a", "(": "\\28", ")": "\\29", "\\": "\\5c", "\0": "\\00",
  })[c]);

const first = (v) => (Array.isArray(v) ? v[0] : v);
const asArray = (v) => (v == null ? [] : Array.isArray(v) ? v : [v]);
const str = (v) => { const x = first(v); return x == null ? "" : String(x); };
const cnOf = (dn = "") => {
  const m = /^[^=]+=([^,]+)/.exec(String(dn));
  return (m ? m[1] : String(dn)).replace(/\\(.)/g, "$1");
};

function tlsOptions() {
  const opts = { rejectUnauthorized: env.LDAP_TLS_REJECT_UNAUTHORIZED };
  if (env.LDAP_CA) opts.ca = [env.LDAP_CA];
  return opts;
}
function newClient() {
  return new Client({ url: env.LDAP_URL, tlsOptions: tlsOptions(), timeout: 8000, connectTimeout: 8000 });
}

// Fusionne les droits par module issus des groupes AD (niveau le plus élevé conservé).
const RANK = { viewer: 1, modificateur: 2, admin: 3 };
function permsFromGroups(groupCns) {
  const merged = { ...(env.LDAP_DEFAULT_PERMS || {}) };
  for (const [group, perms] of Object.entries(env.LDAP_GROUP_PERM_MAP || {})) {
    if (!groupCns.has(group.toLowerCase())) continue;
    for (const [mod, lvl] of Object.entries(perms || {})) {
      if (!merged[mod] || (RANK[lvl] || 0) > (RANK[merged[mod]] || 0)) merged[mod] = lvl;
    }
  }
  return merged;
}

/**
 * Authentifie via LDAPS : bind service -> recherche -> bind utilisateur ->
 * résolution des droits par module via les groupes.
 */
export async function ldapAuthenticate(username, password) {
  const service = newClient();
  try {
    await service.bind(env.LDAP_BIND_DN, env.LDAP_BIND_PASSWORD);

    const filter = env.LDAP_USER_FILTER.replace(/\{username\}/g, escapeFilter(username));
    const { searchEntries } = await service.search(env.LDAP_BASE_DN, {
      scope: "sub",
      filter,
      attributes: [
        "dn", "cn", "givenName", "sn", "uid", "mail", "displayName",
        "description", "title", "userPrincipalName", "sAMAccountName", "memberOf",
      ],
    });
    if (!searchEntries.length) throw new Error("Utilisateur introuvable dans l'annuaire");

    const entry = searchEntries[0];
    const userDn = entry.dn;

    const userClient = newClient();
    try {
      await userClient.bind(userDn, password);
    } catch {
      throw new Error("Identifiants invalides");
    } finally {
      await userClient.unbind().catch(() => {});
    }

    const groupCns = new Set();
    for (const dn of asArray(entry.memberOf)) groupCns.add(cnOf(dn).toLowerCase());
    try {
      const memberFilter = env.LDAP_GROUP_NESTED
        ? `(member:1.2.840.113556.1.4.1941:=${escapeFilter(userDn)})`
        : `(member=${escapeFilter(userDn)})`;
      const { searchEntries: groups } = await service.search(
        env.LDAP_GROUP_BASE_DN || env.LDAP_BASE_DN,
        { scope: "sub", filter: memberFilter, attributes: ["cn"] }
      );
      for (const g of groups) groupCns.add(String(first(g.cn)).toLowerCase());
    } catch {
      /* attribut absent */
    }

    const email = str(entry.mail) || str(entry.userPrincipalName) || `${username}@${env.LDAP_DEFAULT_DOMAIN}`;
    const firstName = str(entry.givenName);
    const lastName = str(entry.sn);
    const displayName =
      str(entry.displayName) ||
      [firstName, lastName].filter(Boolean).join(" ") ||
      str(entry.cn) ||
      username;
    const description = str(entry.description) || str(entry.title);

    return { email, displayName, firstName, lastName, description, perms: permsFromGroups(groupCns), dn: userDn };
  } finally {
    await service.unbind().catch(() => {});
  }
}
