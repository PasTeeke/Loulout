# Référence de l'API

L'API est REST, en JSON, sous le préfixe `/api`. Sauf mention contraire, l'authentification se fait par en-tête `Authorization: Bearer <jeton>`, obtenu via la connexion. Les accès sont soumis au contrôle par module ; un droit insuffisant renvoie 403, un défaut d'authentification 401.

## Authentification

`POST /api/auth/login` reçoit `{username, password, provider}` (provider `local` ou `ldap`) et renvoie `{token, user}`. `GET /api/auth/me` renvoie le profil courant et ses droits. La connexion est limitée en débit.

## Points d'entrée publics

`GET /api/health` renvoie l'état de la base. `GET /api/config` renvoie le nom de l'organisation, l'état LDAP, l'état IA et le fournisseur SIEM (pour l'interface).

## Veille

`GET /api/veille` liste les éléments (filtres `q`, `status`, `priority`, `theme`, `sourceId`, pagination `skip`/`take`). `GET /api/veille/:id` en donne le détail. `PATCH /api/veille/:id` change statut/priorité. `POST /api/veille/:id/enrich` relance l'enrichissement IA. `GET /api/veille/meta/facets` renvoie les facettes (thèmes, priorités). Les référentiels de vulnérabilités sont sous `/api/cti/cve`, `/api/cti/cwe`, `/api/cti/cpe` (CRUD standard).

## Sources

`GET /api/sources` liste, `POST /api/sources` crée, `PUT`/`DELETE /api/sources/:id` modifient/suppriment. `POST /api/sources/:id/run` collecte une source, `POST /api/sources/run-all` collecte toutes les sources actives.

## CTI

Indicateurs sous `/api/cti/iocs` (liste filtrable par `type`/`status`, création avec contrôle d'unicité renvoyant 409 en cas de doublon, mise à jour, suppression). Campagnes sous `/api/cti/campaigns` (détail incluant acteur, IOC et TTP ; rattachement/détachement de technique via `POST`/`DELETE /api/cti/campaigns/:id/ttps/:ttpId`). Acteurs sous `/api/cti/actors`, techniques sous `/api/cti/ttp`, étiquettes sous `/api/cti/tags`.

## Threat Hunting

`GET`/`POST /api/hunts`, détail et mise à jour par `:id`. Notes via `POST /api/hunts/:id/notes`. Requêtes sauvegardées via `POST /api/hunts/:id/queries`, exécutées contre le SIEM par `POST /api/hunts/queries/:qid/run`.

## SIEM, ingestion, alertes

`GET /api/siem/health`, `GET /api/siem/search?q=...`, `GET /api/siem/stats` interrogent le moteur (natif ou externe). `POST /api/ingest` reçoit les logs des collecteurs, authentifié par `Bearer <INGEST_TOKEN>` (et non par JWT) ; il accepte un objet, un tableau, ou des lignes NDJSON, et déclenche la corrélation IOC→alerte. Alertes sous `/api/alerts` (liste filtrable, création manuelle, changement de statut par `PATCH`).

## Corrélation

`GET /api/correlate/:type/:id` renvoie le voisinage (nœuds + arêtes) d'un objet. `POST /api/correlate/link` crée un lien manuel, `DELETE /api/correlate/link/:id` le retire. `GET /api/correlate/types` liste les types d'entités.

## Tableaux de bord et recherche

`GET /api/dashboard/{overview,analyste,cti,veille,hunting,siem}` renvoient les agrégats de chaque écran. `GET /api/search?q=...` effectue une recherche globale filtrée par les droits de l'utilisateur.

## Administration

`/api/users` (CRUD comptes, réservé admin), `PUT /api/users/:id/permissions` (droits par module), `PATCH /api/users/:id/status` (suspendre/réactiver). `/api/modules` liste les modules et `PATCH /api/modules/:key` les active/désactive. `/api/settings` lit la configuration effective et `PUT /api/settings/ai` règle l'IA. `POST /api/ai/test` vérifie la connexion IA. `GET /api/audit` renvoie le journal d'audit.
