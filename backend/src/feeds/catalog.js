// Catalogue curé de sources de veille cyber, prêtes à activer en un clic.
// URLs vérifiées. L'utilisateur peut aussi ajouter n'importe quel flux à la main.

export const CATALOG = [
  // --- Actualité & presse spécialisée ---
  { name: "The Hacker News", url: "https://feeds.feedburner.com/TheHackersNews", kind: "rss", category: "Actualité" },
  { name: "BleepingComputer", url: "https://www.bleepingcomputer.com/feed/", kind: "rss", category: "Actualité" },
  { name: "KrebsOnSecurity", url: "https://krebsonsecurity.com/feed/", kind: "rss", category: "Actualité" },
  { name: "Dark Reading", url: "https://www.darkreading.com/rss.xml", kind: "rss", category: "Actualité" },
  { name: "SecurityWeek", url: "https://feeds.feedburner.com/securityweek", kind: "rss", category: "Actualité" },
  { name: "Security Affairs", url: "https://securityaffairs.com/feed", kind: "rss", category: "Actualité" },
  { name: "Help Net Security", url: "https://www.helpnetsecurity.com/view/news/feed/", kind: "rss", category: "Actualité" },
  { name: "The Register — Sécurité", url: "https://www.theregister.com/security/headlines.rss", kind: "rss", category: "Actualité" },
  { name: "Cyber Security News", url: "https://cybersecuritynews.com/feed/", kind: "rss", category: "Actualité" },
  { name: "GBHackers", url: "https://gbhackers.com/feed/", kind: "rss", category: "Actualité" },

  // --- CERT & sources officielles ---
  { name: "CERT-FR — avis & alertes", url: "https://www.cert.ssi.gouv.fr/feed/", kind: "cert", category: "CERT / officiel" },
  { name: "ANSSI / CERT-FR — Avis de sécurité", url: "https://www.cert.ssi.gouv.fr/avis/feed/", kind: "cert", category: "CERT / officiel" },
  { name: "ANSSI / CERT-FR — Alertes", url: "https://www.cert.ssi.gouv.fr/alerte/feed/", kind: "cert", category: "CERT / officiel" },
  { name: "ANSSI / CERT-FR — Actualité & CTI", url: "https://www.cert.ssi.gouv.fr/actualite/feed/", kind: "rss", category: "CERT / officiel" },
  { name: "CISA — advisories", url: "https://www.cisa.gov/cybersecurity-advisories/all.xml", kind: "cert", category: "CERT / officiel" },
  { name: "SANS Internet Storm Center", url: "https://isc.sans.edu/rssfeed.xml", kind: "rss", category: "CERT / officiel" },

  // --- Renseignement sur la menace (éditeurs) ---
  { name: "Palo Alto Unit 42", url: "https://unit42.paloaltonetworks.com/feed/?v=2", kind: "vendor", category: "Threat Intel" },
  { name: "Cisco Talos", url: "https://blog.talosintelligence.com/rss/", kind: "vendor", category: "Threat Intel" },
  { name: "CrowdStrike", url: "https://www.crowdstrike.com/en-us/blog/feed", kind: "vendor", category: "Threat Intel" },
  { name: "Microsoft Security", url: "https://www.microsoft.com/en-us/security/blog/feed/", kind: "vendor", category: "Threat Intel" },
  { name: "Google Cloud Threat Intel (Mandiant)", url: "https://cloudblog.withgoogle.com/topics/threat-intelligence/rss/", kind: "vendor", category: "Threat Intel" },
  { name: "Google Threat Analysis Group (TAG)", url: "https://blog.google/threat-analysis-group/rss/", kind: "vendor", category: "Threat Intel" },
  { name: "Securelist (Kaspersky)", url: "https://securelist.com/feed/", kind: "vendor", category: "Threat Intel" },
  { name: "Check Point Research", url: "https://research.checkpoint.com/feed/", kind: "vendor", category: "Threat Intel" },
  { name: "SentinelLabs", url: "https://www.sentinelone.com/labs/feed/", kind: "vendor", category: "Threat Intel" },
  { name: "WeLiveSecurity (ESET)", url: "https://www.welivesecurity.com/en/rss/feed/", kind: "vendor", category: "Threat Intel" },
  { name: "Trend Micro", url: "http://feeds.trendmicro.com/TrendMicroSimplySecurity", kind: "vendor", category: "Threat Intel" },
  { name: "Sophos (Threat Research)", url: "https://news.sophos.com/en-us/category/threat-research/feed/", kind: "vendor", category: "Threat Intel" },
  { name: "Malwarebytes Labs", url: "https://www.malwarebytes.com/blog/feed/index.xml", kind: "vendor", category: "Threat Intel" },
  { name: "Sekoia", url: "https://blog.sekoia.io/feed/", kind: "vendor", category: "Threat Intel" },
  { name: "Group-IB", url: "https://www.group-ib.com/feed/blogfeed/", kind: "vendor", category: "Threat Intel" },
  { name: "Recorded Future", url: "https://www.recordedfuture.com/feed", kind: "vendor", category: "Threat Intel" },
  { name: "Bitdefender Labs", url: "https://www.bitdefender.com/nuxt/api/en-us/rss/labs/", kind: "vendor", category: "Threat Intel" },

  // --- Analyse d'incidents & recherche DFIR ---
  { name: "The DFIR Report", url: "https://thedfirreport.com/feed/", kind: "rss", category: "DFIR / recherche" },
  { name: "Volexity", url: "https://www.volexity.com/feed/", kind: "rss", category: "DFIR / recherche" },
  { name: "HP Wolf Security (Threat Research)", url: "https://threatresearch.ext.hp.com/feed/", kind: "rss", category: "DFIR / recherche" },
  { name: "Intezer", url: "https://intezer.com/feed/", kind: "rss", category: "DFIR / recherche" },
  { name: "Lab52", url: "https://lab52.io/blog/feed/", kind: "rss", category: "DFIR / recherche" },
  { name: "AhnLab ASEC", url: "https://asec.ahnlab.com/en/feed/", kind: "rss", category: "DFIR / recherche" },
  { name: "SpiderLabs (Trustwave)", url: "https://www.trustwave.com/en-us/resources/blogs/spiderlabs-blog/rss.xml", kind: "rss", category: "DFIR / recherche" },

  // --- Vulnérabilités & cloud ---
  { name: "Rapid7", url: "https://www.rapid7.com/rss.xml", kind: "vendor", category: "Vulnérabilités / cloud" },
  { name: "Qualys", url: "https://blog.qualys.com/feed", kind: "vendor", category: "Vulnérabilités / cloud" },
  { name: "Wiz (Cloud Threat Landscape)", url: "https://www.wiz.io/api/feed/cloud-threat-landscape/rss.xml", kind: "vendor", category: "Vulnérabilités / cloud" },
  { name: "Zscaler (Security Research)", url: "https://www.zscaler.com/blogs/feeds/security-research", kind: "vendor", category: "Vulnérabilités / cloud" },

  // --- Connecteurs techniques (données structurées) ---
  { name: "NVD — vulnérabilités (CVE)", url: null, kind: "nvd", category: "Connecteurs techniques" },
  { name: "FIRST EPSS — probabilité d'exploitation", url: null, kind: "epss", category: "Connecteurs techniques" },
  { name: "CISA KEV — vulnérabilités exploitées", url: null, kind: "kev", category: "Connecteurs techniques" },
  { name: "GitHub Security Advisories (GHSA)", url: null, kind: "ghsa", category: "Connecteurs techniques" },
  { name: "MITRE ATT&CK — techniques", url: null, kind: "mitre", category: "Connecteurs techniques" },
  { name: "abuse.ch ThreatFox — IOC", url: null, kind: "abusech", category: "Connecteurs techniques" },
  { name: "abuse.ch URLhaus — URLs malveillantes", url: null, kind: "urlhaus", category: "Connecteurs techniques" },
  { name: "abuse.ch Feodo Tracker — C2 botnets", url: null, kind: "feodo", category: "Connecteurs techniques" },
  { name: "abuse.ch MalwareBazaar — hachages de malwares", url: null, kind: "malwarebazaar", category: "Connecteurs techniques" },
  { name: "abuse.ch SSLBL — C2 SSL malveillants", url: null, kind: "sslbl", category: "Connecteurs techniques" },
  { name: "AlienVault OTX — pulses souscrits (clé requise)", url: null, kind: "otx", category: "Connecteurs techniques" },
  { name: "MISP — partage d'IOC (URL + clé requises)", url: null, kind: "misp", category: "Connecteurs techniques" },
];

export function catalogByCategory() {
  const cats = {};
  for (const s of CATALOG) (cats[s.category] ||= []).push(s);
  return cats;
}
