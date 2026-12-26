# Configuration

Toute la configuration passe par des variables d'environnement, lues au démarrage (fichier `.env` à la racine, injecté dans le conteneur par `docker-compose`). Le fichier `.env.example` sert de modèle. Cette page décrit chaque variable.

## Général

`NODE_ENV` vaut `production` en exploitation. `LOULOUTE_PORT` est le port exposé sur l'hôte (9000 par défaut) ; le backend écoute lui sur 9000 dans le conteneur. `ORG_NAME` personnalise le nom affiché dans l'interface. `JWT_SECRET` est **obligatoire en production** : c'est le secret de signature des jetons ; générez-le avec `openssl rand -hex 32`, le démarrage échoue s'il reste à sa valeur de développement. `JWT_EXPIRES` fixe la durée de vie des jetons (12 h par défaut). `TRUST_PROXY` doit valoir `true` derrière un reverse proxy pour journaliser les vraies adresses IP.

## Base de données

`POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB` définissent les identifiants PostgreSQL (le conteneur `db` les consomme, et le backend construit `DATABASE_URL` à partir d'eux). Changez impérativement le mot de passe par défaut.

## Compte administrateur initial

`SEED_ADMIN_EMAIL` et `SEED_ADMIN_PASSWORD` créent le premier compte administrateur au tout premier démarrage (avec tous les droits sur tous les modules). Changez le mot de passe, puis connectez-vous et créez vos comptes réels.

## Veille

`LOULOUTE_FEED_ENABLED` active la planification. `LOULOUTE_FEED_HOUR` et `LOULOUTE_FEED_MINUTE` fixent l'heure de la collecte quotidienne complète. `LOULOUTE_FEED_POLL_MINUTES` fixe la fréquence d'un rafraîchissement léger des flux RSS entre deux collectes complètes (0 pour le désactiver). `LOULOUTE_FEED_ALLOW_EGRESS` est le drapeau **air-gapped** : à `false`, aucun connecteur ne sort sur Internet. `NVD_API_KEY`, `OTX_API_KEY`, `ABUSECH_API_KEY` sont des clés optionnelles qui augmentent les quotas/accès des connecteurs correspondants.

## Brique SIEM

`SIEM_PROVIDER` choisit le moteur : `none` (ingestion native incluse), `opensearch`, `elasticsearch`, `wazuh` ou `graylog`. `SIEM_URL` est l'URL du moteur externe. `SIEM_USER`/`SIEM_PASSWORD` ou `SIEM_API_KEY` fournissent les identifiants. `SIEM_INDEX` cible l'index/pattern à interroger (`louloute-logs-*` par défaut, `wazuh-alerts-*` pour Wazuh). `SIEM_TLS_REJECT_UNAUTHORIZED` à `false` accepte un certificat auto-signé (fréquent en interne). `INGEST_TOKEN` est le jeton attendu des collecteurs sur `/api/ingest` en mode natif ; sans lui, l'ingestion native est refusée. Voir `SIEM-COMPARISON.md` pour choisir.

## Quintus

Dans *Administration → Réglages → Quintus*, donnez l'adresse de Quintus et la même clé que dans Quintus. La clé ouvre la réception ; l'adresse sert à interroger Quintus. `QUINTUS_URL` et `QUINTUS_KEY` donnent les valeurs de départ dans `.env`.

Avec « Refaire un scan » sur Oui, Louloute compare après chaque collecte les CVE exploitées (KEV) aux logiciels vus par Quintus. Une nouvelle correspondance demande à Quintus de repasser les modules Vulnérabilités et Exploits sur l'actif. Le scan attend la plage horaire de Quintus et suit ses autorisations. La comparaison ignore la version : le scan tranche.

## Active Directory / LDAPS

`LDAP_ENABLED` active l'authentification par annuaire. `LDAP_URL` pointe le contrôleur de domaine en LDAPS. `LDAP_BASE_DN` est la racine de recherche. `LDAP_BIND_DN`/`LDAP_BIND_PASSWORD` sont le compte de service. `LDAP_USER_FILTER` définit comment retrouver l'utilisateur (par défaut, `sAMAccountName`, `userPrincipalName` ou `mail`). `LDAP_DEFAULT_DOMAIN` complète l'e-mail si l'annuaire n'en fournit pas. `LDAP_TLS_REJECT_UNAUTHORIZED` contrôle la vérification du certificat LDAPS. `LDAP_GROUP_BASE_DN` et `LDAP_GROUP_NESTED` gèrent la résolution des groupes (imbriqués ou non). `LDAP_GROUP_PERM_MAP` est le cœur du provisioning : un objet JSON qui associe chaque groupe AD à des droits par module. `LDAP_DEFAULT_PERMS` donne les droits d'un compte sans groupe mappé. Détails et exemples dans `LDAP.md`.

## HTTPS et notifications

`LOULOUTE_DOMAIN` est le nom de domaine servi par Caddy quand la surcouche HTTPS est active. `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURE`, `SMTP_USER`, `SMTP_PASSWORD`, `MAIL_FROM` configurent l'envoi d'e-mails (notifications), inactif tant que `SMTP_HOST` est vide.

## Réglages en base (IA)

La configuration de l'IA ne passe pas par l'environnement mais par l'interface (Administration → Réglages & IA) et est stockée en base : activation, fournisseur (Anthropic ou compatible OpenAI), URL de base éventuelle (service auto-hébergé), modèle, et clé API (jamais renvoyée à l'interface).
