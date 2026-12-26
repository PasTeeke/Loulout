# Louloute : CTI automatique (nouveautés)

## Ce qui devient automatique
La CTI n'est plus purement manuelle. Chaque jour, après la collecte de veille (et
via le bouton « Lancer maintenant » de l'onglet CTI), Louloute enchaîne :

1. **Flux d'IOC prêts à l'emploi** : déjà en place et confirmés : abuse.ch
   ThreatFox / URLhaus / Feodo Tracker, CISA KEV, EPSS alimentent la table IOC
   (sources activées par défaut si l'accès réseau est autorisé).
2. **Promotion des IOC de la veille** : les IOC (IP, domaines, hash, CVE) extraits
   des articles sont désormais **ajoutés directement** à la base CTI.
3. **Enrichissement** : réputation via OTX (si clé) et abuse.ch URLhaus ; le score,
   la sévérité et la confiance de l'IOC sont mis à jour automatiquement.
4. **Corrélation** : chaque IOC actif est recherché dans les logs/SIEM ; en cas de
   correspondance, une **alerte** est créée et le compteur d'observations de l'IOC
   est incrémenté (fonctionne aussi sans SIEM, sur les logs locaux). L'IOC doit être
   entier dans la ligne : `10.0.0.1` ne correspond pas à `10.0.0.12`. Un sous-domaine compte.

## Où le voir
Onglet **CTI Tracker** → carte « Automatisation CTI » : IOC actifs/total, alertes
de corrélation (24 h), date du dernier passage, et bouton **Lancer maintenant**.
La **Veille** affiche désormais une colonne **Intel** (nombre de CVE/IOC extraits
par article).

## Réglages utiles (.env)
- `OTX_API_KEY` (optionnel) : enrichissement réputation plus riche.
- `NVD_API_KEY`, `ABUSECH_API_KEY` : quotas accrus.
- `LOULOUTE_FEED_ALLOW_EGRESS=false` : mode air-gapped (aucune sortie réseau,
  l'enrichissement et les flux externes sont alors désactivés).
- `SIEM_PROVIDER` : si configuré (wazuh/opensearch…), la corrélation interroge le
  vrai SIEM ; sinon elle utilise les logs locaux ingérés.

## Déploiement
Aucun nouveau modèle de base, simple reconstruction :
    docker compose -f docker-compose.together.yml up -d --build
