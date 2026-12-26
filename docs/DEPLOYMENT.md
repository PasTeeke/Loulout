# Déploiement

## Prérequis

Un hôte Linux avec Docker et le plugin Docker Compose (v2). Comptez au minimum 2 Go de RAM pour Louloute seule ; prévoyez davantage si vous ajoutez un moteur SIEM (4 à 8 Go selon le profil). Les ports à ouvrir dépendent du mode : `LOULOUTE_PORT` (9000) en direct, ou 80/443 avec la surcouche HTTPS.

## Déploiement de base

```bash
cp .env.example .env
# Éditez au minimum : JWT_SECRET, POSTGRES_PASSWORD, SEED_ADMIN_PASSWORD
docker compose up -d
docker compose logs -f backend
```

Au premier démarrage, l'entrypoint synchronise le schéma (`prisma db push`), initialise les réglages, les sept modules, les sources de veille et le compte administrateur, puis lance l'API. L'interface est sur `http://localhost:9000`, ou sur l'adresse donnée à `BIND_IP`.

## Avec HTTPS (Caddy)

Renseignez `LOULOUTE_DOMAIN` dans `.env` (le domaine doit pointer vers l'hôte), puis superposez le fichier HTTPS :

```bash
docker compose -f docker-compose.yml -f docker-compose.https.yml up -d
```

Caddy obtient et renouvelle automatiquement un certificat, et relaie vers le backend qui n'est alors plus exposé directement.

## Avec un moteur SIEM

Choisissez un profil et démarrez-le en superposant le fichier SIEM. Exemple OpenSearch :

```bash
docker compose -f docker-compose.yml -f docker-compose.siem.yml --profile opensearch up -d
```

Puis dans `.env` : `SIEM_PROVIDER=opensearch`, `SIEM_URL=https://opensearch:9200`, `SIEM_USER=admin`, un `SIEM_PASSWORD` solide choisi avant le premier démarrage, et `SIEM_TLS_REJECT_UNAUTHORIZED=false` (certificat auto-signé). Pour Graylog, remplissez `GRAYLOG_SECRET` et `GRAYLOG_ROOT_SHA2`. Redémarrez le backend. Reportez-vous à `SIEM-COMPARISON.md` pour les autres profils et à `COLLECTE-*.md` pour enrôler les hôtes.

## Derrière un proxy en conteneur

`./install.sh --proxy` place Louloute sur le réseau Docker `edge`, sans port publié. Envoyez le domaine vers `louloute:9000`.

## Sauvegardes

Voir le [README](../README.md#sauvegarder-et-restaurer).

## Mises à jour

Lancez `./update.sh`. Le script sauvegarde avant de mettre à jour et revient en arrière si la nouvelle version ne démarre pas.

## Supervision

`GET /api/health` renvoie l'état de la base (`ok` ou `db_error`) et sert de sonde. Les journaux applicatifs sortent sur la sortie standard du conteneur (`docker compose logs`). Le journal d'audit métier est consultable dans l'interface (Administration → Journal d'audit).
