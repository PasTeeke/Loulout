# Choix de la brique SIEM : comparaison décisionnelle

Louloute ne réimplémente pas un moteur de recherche de logs : elle s'appuie sur une brique SIEM **découplée et interchangeable**. Ce document vous aide à choisir. Le choix se matérialise ensuite par une seule variable (`SIEM_PROVIDER`) et un profil Docker à activer, aucune modification de code.

## En une phrase

- **Vous démarrez, équipe réduite, budget nul, besoin de maîtriser la donnée** → **OpenSearch** (recommandé par défaut).
- **Vous voulez un SIEM + détection sur les postes/serveurs clés en main, avec règles prêtes** → **Wazuh**.
- **Vous voulez surtout centraliser des logs simplement (syslog), avec une prise en main rapide** → **Graylog**.
- **Vous n'avez pas encore de SIEM ou êtes en environnement restreint/PoC** → **ingestion native** (`none`), incluse, zéro dépendance.

## Le mode `none` : l'ingestion native incluse

Avant même de choisir un moteur externe, Louloute fonctionne en autonomie totale avec `SIEM_PROVIDER=none`. Les collecteurs (scripts fournis pour Windows et Linux) poussent les journaux sur `POST /api/ingest` ; ils sont normalisés (schéma proche d'ECS), stockés dans PostgreSQL (table `LogEvent`) et **corrélés automatiquement aux IOC actifs** : toute correspondance génère une alerte. C'est suffisant pour un PoC, une petite flotte, ou un environnement air-gapped. Ses limites : PostgreSQL n'est pas optimisé pour des milliards d'événements ni pour la recherche plein-texte avancée, au-delà de quelques millions d'événements ou de plusieurs sources volumineuses, passez à un moteur dédié.

## Les trois moteurs externes

### OpenSearch : le choix par défaut recommandé

OpenSearch est un fork open source (licence Apache 2.0) d'Elasticsearch, maintenu par une fondation avec le soutien d'AWS. C'est un moteur de recherche/analytique distribué, avec ses tableaux de bord (OpenSearch Dashboards).

Points forts : véritablement libre sans piège de licence, très performant en recherche et agrégation, écosystème Beats/Logstash directement compatible, montée en charge horizontale, courbe d'apprentissage raisonnable pour qui connaît Elastic. Pour Louloute, l'API `_search` est utilisée telle quelle par l'adaptateur.

Points d'attention : il faut dimensionner la mémoire (JVM), gérer le cycle de vie des index (rétention), et sécuriser le cluster (le profil fourni active la sécurité avec un mot de passe initial). Ce n'est pas un « SIEM » packagé : les règles de détection et l'enrichissement, c'est vous (ou Louloute) qui les portez.

Cohérence avec Louloute : c'est l'option la plus alignée avec la philosophie du socle, légère, open source franche, API standard. C'est celle que nous recommandons si vous n'avez pas de contrainte imposant l'un des deux autres.

### Wazuh : le SIEM + détection endpoint clé en main

Wazuh est une plateforme de sécurité complète (licence GPLv2) : un manager, un indexeur (basé sur OpenSearch), un tableau de bord, et surtout des **agents** installés sur les hôtes qui font de la détection d'intrusion (HIDS), de l'analyse d'intégrité de fichiers, de la détection de vulnérabilités et de la conformité (CIS, PCI-DSS). Il embarque des milliers de règles prêtes à l'emploi.

Points forts : vous obtenez de la détection immédiatement, sans écrire de règles ; couverture postes + serveurs ; excellent pour la conformité réglementaire ; l'indexeur étant de la famille OpenSearch, l'adaptateur Louloute s'y branche via la même API `_search` (index `wazuh-alerts-*`).

Points d'attention : déploiement plus lourd (plusieurs conteneurs, plus de RAM) ; l'agent doit être déployé sur chaque hôte ; la richesse fonctionnelle a un coût de prise en main. Le `docker-compose.siem.yml` fourni décrit le principe mais renvoie au dépôt officiel `wazuh-docker` pour le déploiement multi-conteneurs complet, qui évolue vite.

Cohérence avec Louloute : excellent complément si votre besoin premier est la **détection sur le parc** et pas seulement l'agrégation de logs. Louloute apporte alors la couche veille/CTI/hunting/corrélation par-dessus les alertes Wazuh.

### Graylog : la centralisation de logs simple

Graylog (édition open source, licence SSPL) est une plateforme de gestion de logs orientée simplicité opérationnelle : réception syslog/GELF native, interface de recherche accessible, extracteurs et pipelines de traitement, alertes. Il s'appuie sur MongoDB (métadonnées) et OpenSearch/Elasticsearch (stockage des messages).

Points forts : prise en main rapide, réception syslog/GELF sans agent propriétaire (idéal pour équipements réseau, pare-feux, appliances), interface pensée pour les logs. L'adaptateur Louloute interroge son API REST universelle.

Points d'attention : la licence SSPL n'est pas OSI-« open source » au sens strict (restriction sur la fourniture en tant que service managé) : sans impact pour un usage interne, mais à connaître ; l'empilement MongoDB + OpenSearch + Graylog fait trois briques à exploiter ; moins de capacités analytiques avancées qu'OpenSearch nu.

Cohérence avec Louloute : bon choix si votre priorité est de **centraliser vite** des logs hétérogènes (surtout syslog) avec une exploitation simple, sans viser l'analytique poussée.

## Tableau de synthèse

| Critère | none (natif) | OpenSearch | Wazuh | Graylog |
|---|---|---|---|---|
| Coût logiciel | inclus | gratuit (Apache 2.0) | gratuit (GPLv2) | gratuit (SSPL) |
| Détection prête à l'emploi | corrélation IOC | non (à construire) | oui (milliers de règles) | basique (alertes) |
| Agents endpoint | scripts fournis | Beats | agent Wazuh (HIDS) | syslog/GELF (sans agent) |
| Réception syslog native | via script | via Logstash | oui | oui (point fort) |
| Analytique / agrégations | limitée (SQL) | excellente | bonne | moyenne |
| Ressources requises | très faibles | moyennes | élevées | moyennes-élevées |
| Prise en main | immédiate | moyenne | plus longue | rapide |
| Passage à l'échelle | faible | fort | fort | fort |
| Idéal pour | PoC, air-gapped, petite flotte | usage général, données maîtrisées | détection parc + conformité | centralisation syslog rapide |

## Comment on bascule (récapitulatif)

1. Choisir le profil et le démarrer, par exemple :
   `docker compose -f docker-compose.yml -f docker-compose.siem.yml --profile opensearch up -d`
2. Dans `.env`, positionner `SIEM_PROVIDER`, `SIEM_URL`, et les identifiants (`SIEM_USER`/`SIEM_PASSWORD` ou `SIEM_API_KEY`).
3. Redémarrer le backend Louloute. L'onglet « SIEM & Alertes » et les réglages afficheront l'état du moteur.
4. Enrôler les hôtes avec les scripts adaptés (`enroll-filebeat.sh`, `enroll-winlogbeat.ps1`) au lieu des scripts d'ingestion native.

Aucune donnée Louloute (veille, CTI, chasses) ne dépend du moteur choisi : changer de SIEM ne remet pas en cause le reste de la plateforme.

## Recommandation finale

Pour la majorité des équipes qui déploient Louloute, **OpenSearch** offre le meilleur équilibre entre liberté (licence Apache 2.0), performance, compatibilité et cohérence avec l'architecture légère de la plateforme. Réservez **Wazuh** aux contextes où la détection sur le parc et la conformité priment, et **Graylog** aux contextes centrés sur la centralisation syslog. Et rien ne vous empêche de démarrer en mode **`none`** pour valider les usages avant d'investir dans un moteur.
