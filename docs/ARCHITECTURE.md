# Architecture

## Vue d'ensemble

Louloute est une application à deux processus principaux : un **backend** unique (qui expose l'API REST *et* sert l'interface web) et une base **PostgreSQL**. Tout le reste est optionnel : un moteur SIEM externe, un reverse proxy HTTPS, un annuaire LDAP. Ce choix « un seul conteneur applicatif » simplifie l'exploitation et le déploiement, au prix d'un couplage assumé entre API et interface.

```
Navigateur ──HTTP(S)──▶ [Caddy]* ──▶ Backend (Express) ──▶ PostgreSQL
                                          │
                                          ├─▶ Moteur SIEM externe*  (OpenSearch / Wazuh / Graylog)
                                          ├─▶ Annuaire LDAPS*        (Active Directory)
                                          └─▶ Fournisseur IA*        (Anthropic / OpenAI-compatible)
Collecteurs (Windows/Linux) ──POST /api/ingest──▶ Backend       (* = optionnel)
```

## Pile technique

Le backend est en **Node.js ≥ 20** (modules ES), avec **Express 4** pour le routage HTTP et **Prisma 5** comme ORM sur **PostgreSQL**. La sécurité de transport et d'en-têtes s'appuie sur Helmet (avec une CSP explicite), la compression, un limiteur de débit sur la connexion, et CORS configurable. L'authentification combine bcrypt (mots de passe locaux) et `ldapts` (LDAPS), avec des jetons JWT de 12 h revalidés en base à chaque requête. La planification de la veille utilise `node-cron`, l'analyse des flux `fast-xml-parser`.

L'interface est une **application monopage en JavaScript nature** (sans framework ni build), servie comme fichier statique unique. Le style commun est dans `backend/public/suite/suite.css` : thème clair et sombre, police Atkinson Hyperlegible, échelle de gravité. Le graphe de corrélation est rendu avec **Cytoscape**.

## Organisation du code

Le backend (`backend/src/`) est découpé par responsabilité : `env.js` centralise la configuration ; `db.js` expose le client Prisma ; `auth/` contient la logique d'authentification (JWT, LDAP, permissions par module, middleware de revalidation, routes de connexion) ; `routes/` regroupe les points d'entrée métier, avec une fabrique CRUD générique (`_crud.js`) gouvernée par les droits ; `siem/` porte l'adaptateur SIEM pluggable et l'ingestion native ; `feeds/` les connecteurs de veille et leur pipeline ; `ai/` le pipeline IA multi-fournisseur ; `correlate/` le moteur de graphe ; `services/` le planificateur. Le point d'entrée `index.js` assemble le tout, valide la configuration au démarrage et gère l'arrêt propre.

## Modèle de données

Le schéma Prisma (`backend/prisma/schema.prisma`) compte 28 modèles, organisés en quatre familles. Le **socle** couvre les comptes (`User`), les droits (`Permission`, une ligne par couple utilisateur/module), les modules déclarés (`Module`), les réglages (`Setting`) et l'audit (`AuditLog`). La **veille** couvre les sources (`Source`), les éléments collectés (`FeedItem`) et les référentiels de vulnérabilités (`Cve`, `Cwe`, `Cpe`). Le **CTI** couvre les indicateurs (`Ioc`), les techniques (`Ttp`), les campagnes (`Campaign` et la table de liaison `CampaignTtp`), les acteurs (`Actor`) et les étiquettes (`Tag`). La **détection** couvre les chasses (`Hunt`, `SavedQuery`, `HuntNote`), les alertes (`Alert`), les événements de logs en mode natif (`LogEvent`), les liens de corrélation explicites (`CorrelationLink`) et les favoris (`Favorite`).

## Le contrôle d'accès par module

Chaque utilisateur reçoit, par module fonctionnel (dashboard, veille, cti, hunting, siem, correlation, administration), un niveau parmi *viewer*, *modificateur*, *admin* (ou aucun accès). Côté serveur, un middleware `requirePerm(module, niveau)` protège chaque route ; côté interface, une fonction `can(module, niveau)` masque les actions non autorisées. Le module `administration` en niveau `admin` confère les droits d'administration.

## La brique SIEM découplée

L'adaptateur (`siem/adapter.js`) expose une interface unique (`search`, `stats`, `health`) et masque le fournisseur réel derrière `SIEM_PROVIDER`. En mode `none`, il interroge la table `LogEvent` ; pour OpenSearch/Elasticsearch/Wazuh, il parle l'API `_search` commune ; pour Graylog, son API REST. Conséquence : le reste de l'application (recherche de logs, exécution de requêtes de chasse, tableaux de bord) est écrit une seule fois et fonctionne quel que soit le moteur. Changer de SIEM ne touche aucune donnée métier.

