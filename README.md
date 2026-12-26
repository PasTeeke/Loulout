# Louloute

Louloute regroupe le travail d'une équipe de défense (blue team) : la veille, le renseignement sur les menaces, la chasse, les alertes et les liens entre tout cela. L'interface et la documentation sont en français, et tout reste sur votre serveur.

![Tableau de bord : vue d'ensemble, priorités du moment et alertes récentes](docs/images/louloute-tableau.jpg)

Sommaire : [Fonctions](#fonctions) · [Installer](#installer) · [Premiers pas](#premiers-pas) · [Utiliser](#utiliser) · [Recevoir des journaux](#recevoir-des-journaux) · [Ouvrir l'accès](#ouvrir-laccès) · [Configurer](#configurer) · [Droits](#comptes-et-droits) · [Quintus](#relier-à-quintus) · [Sauvegarder](#sauvegarder-et-restaurer) · [Mettre à jour](#mettre-à-jour) · [Dépannage](#dépannage) · [Sécurité](#sécurité-et-limites)

## Fonctions

| Module | Contenu |
|---|---|
| Tableau de bord | Ce qui est à traiter, favoris, alertes récentes |
| Veille | Flux RSS de CERT et d'éditeurs, CVE (NVD), vulnérabilités exploitées (CISA KEV), ThreatFox. Les doublons sont retirés. Des règles donnent une priorité ou un thème selon les mots trouvés |
| CTI Tracker | Indicateurs de compromission (IOC), campagnes, acteurs, techniques ATT&CK. Import depuis un texte collé, export CSV et STIX 2.1 |
| Threat Hunting | Hypothèses de chasse, requêtes enregistrées, notes et conclusions |
| SIEM et alertes | Réception de journaux intégrée, ou lecture d'un OpenSearch, Elasticsearch, Wazuh ou Graylog |
| Corrélations | Graphe qui relie CVE, indicateurs, campagnes, acteurs, alertes et articles |
| Administration | Comptes, droits, modules, réglages, IA, journal d'audit |

## Installer

Il faut une machine Linux ou macOS avec Docker, son plugin `docker compose`, `git` et `openssl`. Sous Linux, si Docker manque : `curl -fsSL https://get.docker.com | sudo sh`. Prévoyez 2 Go de mémoire pour Louloute seule, et 4 à 8 Go de plus avec un moteur SIEM sur la même machine.

### Avec le script

```bash
git clone https://github.com/PasTeeke/Loulout.git
cd Loulout
ADMIN_EMAIL=vous@exemple.fr ./install.sh
```

Remplacez l'adresse par la vôtre : elle sert d'identifiant. Le script :

1. crée `.env` à partir de `.env.example` et y écrit des secrets tirés au hasard ;
2. construit l'image et démarre les conteneurs ;
3. attend que l'application réponde ;
4. affiche l'adresse, l'identifiant et le mot de passe.

L'interface est alors sur `http://localhost:9000`. Le mot de passe reste lisible dans `.env`, à la ligne `SEED_ADMIN_PASSWORD`. Relancer le script ne change pas un `.env` déjà présent.

### À la main

```bash
cp .env.example .env
chmod 600 .env
```

Remplissez dans `.env` :

- `JWT_SECRET` : le résultat de `openssl rand -hex 32` ;
- `POSTGRES_PASSWORD` : le résultat de `openssl rand -hex 24` ;
- `INGEST_TOKEN` : le résultat de `openssl rand -hex 24`. Vide, la réception de journaux reste fermée ;
- `SEED_ADMIN_EMAIL` et `SEED_ADMIN_PASSWORD` : votre premier compte.

Puis démarrez :

```bash
docker compose up -d --build
```

### Sous Windows

Avec Docker Desktop, dans PowerShell, depuis le dossier du dépôt :

```powershell
.\install.ps1
```

Le script crée `.env` et affiche le mot de passe. Les autres scripts (`backup.sh`, `update.sh`) demandent WSL 2 ou Git Bash.

## Premiers pas

1. Connectez-vous avec l'adresse et le mot de passe affichés par le script.
2. *Veille → Sources* : gardez les flux utiles, coupez les autres, ajoutez les vôtres.
3. *Veille* : « Collecter maintenant » remplit la liste une première fois. Ensuite, la collecte part seule chaque jour à 7 h, et les flux RSS chaque heure.
4. *Veille → CVE → Mon parc* : listez vos logiciels. Les CVE qui les citent passent en tête.
5. *Administration* : créez les comptes de l'équipe et leurs droits.

## Utiliser

**Traiter la veille.** Ouvrez un article, changez son statut (lu, épinglé, archivé). L'onglet Règles classe tout seul les suivants : un mot, une priorité, un thème.

**Suivre son parc.** La recherche se fait sur le nom, donc « PHP » trouve aussi phpMyAdmin. La version n'est pas comparée.

**Travailler les indicateurs.** Collez un rapport dans *CTI Tracker* : Louloute en sort les adresses, domaines et empreintes. La fiche d'un IOC montre ses alertes, les IOC liés et la même campagne.

**Voir ce qui n'a jamais été cherché.** L'onglet Couverture ATT&CK montre les techniques vues dans vos campagnes et jamais visées par une chasse.

**Partir d'une alerte.** Un clic ouvre une chasse à partir de l'alerte. « Voir les corrélations » affiche le graphe autour d'elle.

L'IA qui résume et classe les articles est coupée tant que vous n'avez pas donné de clé dans *Administration*. Elle accepte Anthropic ou un service compatible OpenAI, même hébergé chez vous.

Pour aller plus loin : [guide de l'analyste](docs/GUIDE-UTILISATEUR.md), [guide de l'administrateur](docs/GUIDE-ADMIN.md).

## Recevoir des journaux

Louloute reçoit les journaux sur `/api/ingest`, avec le jeton `INGEST_TOKEN`. Elle accepte un objet JSON, une liste ou des lignes NDJSON. Quand une ligne contient un IOC actif, une alerte s'ouvre.

Depuis une machine Linux :

```bash
sudo INSTALL=1 ./scripts/linux/enroll-ingest.sh https://louloute.exemple.fr <INGEST_TOKEN> /var/log/auth.log
```

Les scripts Windows sont dans `scripts/windows/`. Guides : [Linux](docs/COLLECTE-LINUX.md), [Windows](docs/COLLECTE-WINDOWS.md).

Pour un gros volume, branchez un vrai moteur SIEM. S'il existe déjà, remplissez `SIEM_PROVIDER` et `SIEM_URL`. Sinon, deux piles sont fournies :

```bash
# OpenSearch (ou --profile graylog)
docker compose -f docker-compose.yml -f docker-compose.siem.yml --profile opensearch up -d

# Wazuh : mots de passe et certificats d'abord, une seule fois
./wazuh/generate-passwords.sh
./wazuh/generate-certs.sh
docker compose -f docker-compose.yml -f docker-compose.wazuh.yml up -d
```

[Comparer les moteurs](docs/SIEM-COMPARISON.md), [installer Wazuh](docs/WAZUH.md).

## Ouvrir l'accès

Après l'installation, Louloute ne répond que sur la machine elle-même. Trois façons de l'ouvrir :

### Tunnel SSH

Rien à changer sur le serveur. Depuis votre poste :

```bash
ssh -L 9000:127.0.0.1:9000 vous@serveur
```

Ouvrez ensuite `http://localhost:9000`.

### Réseau privé

Mettez l'adresse privée du serveur dans `BIND_IP` (fichier `.env`), puis lancez `docker compose up -d`. Le trafic passe en clair : gardez ce mode pour un réseau de confiance.

### Domaine en HTTPS

Faites pointer le domaine vers le serveur, ouvrez les ports 80 et 443, puis :

```bash
DOMAIN=louloute.exemple.fr ./install.sh --https
```

Caddy demande le certificat à Let's Encrypt et le renouvelle. Le port 9000 n'est plus publié. La commande marche aussi sur une installation locale déjà en place : les données restent. Elle enregistre le domaine dans `.env`, sous le nom `LOULOUTE_DOMAIN`.

Avec ce mode, toute commande Compose lancée à la main prend les deux fichiers :

```bash
docker compose -f docker-compose.yml -f docker-compose.https.yml up -d
```

### Derrière un proxy que vous avez déjà

Proxy installé sur le serveur (nginx, HAProxy, Caddy) : gardez l'installation locale, envoyez le domaine vers `127.0.0.1:9000` et mettez `TRUST_PROXY=true` dans `.env`.

Proxy en conteneur : lancez `./install.sh --proxy`. Louloute rejoint le réseau Docker `edge` sans publier de port. Raccordez votre proxy à ce réseau et envoyez le domaine vers `louloute:9000`. Avec Caddy :

```
louloute.exemple.fr {
    reverse_proxy louloute:9000
}
```

Avec `--proxy`, les données sont rangées dans d'autres volumes que dans les deux premiers modes. Choisissez-le dès l'installation : y passer plus tard montrerait une application vide.

`docker-compose.lan.yml` sert derrière un HAProxy placé sur une autre machine : voir [docs/HAPROXY.md](docs/HAPROXY.md).

## Configurer

Tous les réglages de démarrage sont dans `.env`. Après un changement, lancez `docker compose up -d`. Ne publiez jamais ce fichier : il contient vos secrets, et `.gitignore` l'exclut de git. « Créé » veut dire qu'`install.sh` tire la valeur au hasard.

### À remplir

| Variable | Valeur de départ | Rôle |
|---|---|---|
| `JWT_SECRET` | créé | Signe les connexions. 32 caractères au moins. Le changer déconnecte tout le monde |
| `POSTGRES_PASSWORD` | créé | Mot de passe de la base, en lettres et chiffres. À ne plus changer ensuite |
| `SEED_ADMIN_EMAIL` | `admin@louloute.local` | Identifiant du premier administrateur |
| `SEED_ADMIN_PASSWORD` | créé | Son mot de passe, lu au premier démarrage seulement |
| `ORG_NAME` | `Louloute` | Nom affiché |

### Réseau

| Variable | Valeur de départ | Rôle |
|---|---|---|
| `BIND_IP` | `127.0.0.1` | Adresse d'écoute. IP du réseau local, ou `0.0.0.0` pour toutes |
| `TRUST_PROXY` | `false` | `true` si un proxy est placé devant. Laissez `false` sinon : un client pourrait mentir sur son adresse IP |
| `LOULOUTE_DOMAIN` | exemple | Domaine servi en HTTPS. Rempli par `./install.sh --https` |
| `LOULOUTE_PORT` | `9000` | Port sur la machine |
| `ALLOW_PRIVATE_URLS` | `false` | `true` permet des sources de veille sur votre réseau interne |

### Veille

| Variable | Valeur de départ | Rôle |
|---|---|---|
| `LOULOUTE_FEED_ENABLED` | `true` | Collecte automatique |
| `LOULOUTE_FEED_HOUR`, `LOULOUTE_FEED_MINUTE` | `7`, `0` | Heure de la collecte complète |
| `LOULOUTE_FEED_POLL_MINUTES` | `60` | Temps entre deux lectures des flux RSS. `0` : jamais |
| `LOULOUTE_FEED_ALLOW_EGRESS` | `true` | `false` coupe toute collecte sur Internet |
| `NVD_API_KEY` | vide | Quota plus large sur les CVE. [Clé gratuite](https://nvd.nist.gov/developers/request-an-api-key) |
| `OTX_API_KEY` | vide | Réputation des IOC (AlienVault OTX) |
| `ABUSECH_API_KEY` | vide | URLhaus et ThreatFox. [Clé gratuite](https://auth.abuse.ch) |

### Journaux et SIEM

| Variable | Valeur de départ | Rôle |
|---|---|---|
| `INGEST_TOKEN` | créé | Jeton des machines qui envoient leurs journaux. Vide : réception fermée |
| `SIEM_PROVIDER` | `none` | `none`, `opensearch`, `elasticsearch`, `wazuh` ou `graylog` |
| `SIEM_URL` | vide | Adresse du moteur |
| `SIEM_USER`, `SIEM_PASSWORD`, `SIEM_API_KEY` | vide | Identifiants, ou clé |
| `SIEM_INDEX` | `louloute-logs-*` | Index lu. `wazuh-alerts-*` pour Wazuh |
| `SIEM_TLS_REJECT_UNAUTHORIZED` | `true` | `false` accepte un certificat auto-signé, pour un moteur sur le même réseau Docker |
| `INDEXER_PASSWORD`, `API_PASSWORD`, `DASHBOARD_PASSWORD`, `WAZUH_CONFIG` | vide | Pile Wazuh. Remplies par `wazuh/generate-passwords.sh` |
| `GRAYLOG_SECRET`, `GRAYLOG_ROOT_SHA2` | vide | Pile Graylog. Les commandes sont dans `.env.example` |

### Quintus

| Variable | Valeur de départ | Rôle |
|---|---|---|
| `QUINTUS_URL`, `QUINTUS_KEY` | vide | Remplies par `./link.sh` |

### E-mails, facultatif

| Variable | Valeur de départ | Rôle |
|---|---|---|
| `SMTP_HOST`, `SMTP_PORT` | vide, `587` | Serveur d'envoi. Vide : aucun e-mail |
| `SMTP_SECURE` | `false` | `true` pour le port 465 |
| `SMTP_USER`, `SMTP_PASSWORD` | vide | Identifiants |
| `MAIL_FROM` | `louloute@entreprise.local` | Expéditeur |

### Annuaire LDAPS, facultatif

| Variable | Valeur de départ | Rôle |
|---|---|---|
| `LDAP_ENABLED` | `false` | `true` active la connexion par annuaire |
| `LDAP_URL` |  | Contrôleur de domaine, par exemple `ldaps://dc01.exemple.fr:636` |
| `LDAP_BASE_DN` |  | Où chercher les comptes, par exemple `DC=exemple,DC=fr` |
| `LDAP_BIND_DN`, `LDAP_BIND_PASSWORD` |  | Compte de service, en lecture seule |
| `LDAP_USER_FILTER` | sAMAccountName, UPN ou e-mail | Filtre de recherche. `{username}` est remplacé par la saisie |
| `LDAP_DEFAULT_DOMAIN` |  | Domaine ajouté si l'annuaire ne donne pas d'e-mail |
| `LDAP_TLS_REJECT_UNAUTHORIZED` | `true` | Vérifie le certificat de l'annuaire |
| `LDAP_CA` |  | Certificat de votre autorité interne, au format PEM, sur une ligne avec `\n` |
| `LDAP_GROUP_BASE_DN` | base générale | Où chercher les groupes |
| `LDAP_GROUP_NESTED` | `false` | Suit les groupes imbriqués |
| `LDAP_GROUP_PERM_MAP` | exemple | Droits par module de chaque groupe, en JSON sur une ligne. Voir [docs/LDAP.md](docs/LDAP.md) |
| `LDAP_DEFAULT_PERMS` | `{}` | Droits sans groupe reconnu. `{}` : aucun accès |

### Technique

| Variable | Valeur de départ | Rôle |
|---|---|---|
| `POSTGRES_USER`, `POSTGRES_DB` | `louloute` | Noms techniques de la base. À laisser |
| `JWT_EXPIRES` | `12h` | Durée d'une session |
| `NODE_ENV` | `production` | À laisser : active les contrôles de sécurité |

Le digest par e-mail, l'IA et la liaison avec Quintus se règlent aussi à l'écran, dans *Administration*.

## Comptes et droits

Chaque compte reçoit un niveau par module. Sans niveau, le module est invisible.

| Niveau | Peut |
|---|---|
| Lecteur | Consulter |
| Modificateur | Créer et modifier |
| Administrateur | Tout dans ce module. Sur le module Administration : gérer les comptes et les réglages |

Suspendre un compte coupe son accès tout de suite. Avec un annuaire, les droits viennent des groupes. Un journal d'audit garde les connexions et les modifications.

## Relier à Quintus

[Quintus](https://github.com/PasTeeke/Quintus) scanne ce que vous exposez sur Internet. La liaison est facultative, chaque outil marche seul. Une fois reliés :

- les constats graves de Quintus arrivent en alertes, les domaines sosies en IOC, et les logiciels vus dans Mon parc ;
- la fiche d'une alerte montre ce que Quintus sait du serveur, avec un bouton « Refaire le scan » ;
- si vous l'activez, une nouvelle faille exploitée qui touche un logiciel vu demande seule un nouveau scan.

Les deux sur la même machine, chacun installé dans son dossier :

```bash
./link.sh
```

Le script crée un réseau Docker commun et une clé, puis redémarre les deux applications. Si vous relancez Compose à la main ensuite, ajoutez `-f docker-compose.link.yml`, ou relancez `./link.sh`.

Sur deux machines : *Administration → Réglages* de chaque côté, avec l'adresse de l'autre et la même clé (`openssl rand -hex 24`). Passez par HTTPS, car la clé voyage dans chaque requête.

## Sauvegarder et restaurer

```bash
./backup.sh                    # dans backups/
./backup.sh /mnt/sauvegardes   # dans un autre dossier
```

L'archive contient la base et le fichier `.env`. Louloute continue de tourner. Les 14 dernières archives sont gardées, ou un autre nombre avec `KEEP=30 ./backup.sh`.

Un moteur SIEM installé avec les piles fournies n'est pas dans l'archive.

Pour une sauvegarde chaque nuit à 2 h 17, ajoutez cette ligne avec `crontab -e`, en adaptant les chemins. Choisissez si possible un autre disque :

```
17 2 * * * /chemin/vers/Loulout/backup.sh /mnt/sauvegardes
```

### Chiffrer les archives

Une archive contient des mots de passe. Pour la chiffrer, créez une fois un fichier de clé :

```bash
(umask 077; openssl rand -hex 32 > ~/.louloute-backup.key)
```

Donnez ensuite son chemin à `backup.sh`, `restore.sh` et `update.sh`, y compris dans la ligne `crontab` :

```bash
BACKUP_KEY_FILE=~/.louloute-backup.key ./backup.sh
```

Gardez une copie de la clé hors du serveur. Sans elle, l'archive est perdue.

### Restaurer

```bash
./restore.sh backups/louloute-2027-01-31_021700.tar.gz
```

Le script sauvegarde les données actuelles, puis les remplace. Sur une machine neuve, clonez le dépôt et lancez la même commande : elle installe d'abord Louloute avec le `.env` de l'archive. Si l'ancienne installation était en HTTPS, lancez ensuite `./install.sh --https`.

## Mettre à jour

```bash
./update.sh
```

Le script sauvegarde, récupère la nouvelle version, reconstruit et vérifie que Louloute répond. Sinon, il remet l'ancienne version avec ses données. Il signale aussi les réglages ajoutés à `.env.example`. Louloute s'arrête quelques secondes au redémarrage.

Les changements de chaque version sont dans [CHANGELOG.md](CHANGELOG.md).

## Arrêter ou désinstaller

```bash
docker compose stop       # arrêter, tout garder
docker compose start      # relancer
docker compose down       # supprimer les conteneurs, garder les données
docker compose down -v    # tout supprimer, données comprises
```

La dernière commande est définitive.

## Dépannage

Commencez par le journal :

```bash
docker compose ps
docker compose logs --tail 50 backend
```

| Problème | Cause probable | Que faire |
|---|---|---|
| `JWT_SECRET` refusé au démarrage | Valeur vide, trop courte ou recopiée du modèle | Mettez le résultat de `openssl rand -hex 32` dans `.env`, puis `docker compose up -d` |
| `Authentication failed against database` | `POSTGRES_PASSWORD` a changé après l'installation | Remettez l'ancienne valeur : la base a été créée avec elle |
| Page inaccessible depuis un autre poste | L'application n'écoute que sur la machine | Voir [Ouvrir l'accès](#ouvrir-laccès) |
| « port is already allocated » | Un autre programme utilise le port 9000 | Changez `LOULOUTE_PORT` dans `.env` |
| Certificat HTTPS refusé par le navigateur | Le domaine ne pointe pas vers le serveur, ou le port 80 est fermé | Corrigez, puis lisez `docker compose -f docker-compose.yml -f docker-compose.https.yml logs caddy` |
| Un changement dans `.env` ne fait rien | Le conteneur garde les anciennes valeurs | `docker compose up -d` (pas `restart`) |
| La veille reste vide | Pas d'accès à Internet, ou collecte coupée | Vérifiez `LOULOUTE_FEED_ALLOW_EGRESS`, puis « Collecter maintenant » |
| Une source interne est refusée | Les adresses privées sont bloquées au départ | `ALLOW_PRIVATE_URLS=true` |
| 401 sur `/api/ingest` | Jeton absent ou différent | Comparez avec `INGEST_TOKEN` dans `.env` |
| SIEM injoignable | Moteur absent, ou certificat auto-signé | `SIEM_PROVIDER=none` pour s'en passer. `SIEM_TLS_REJECT_UNAUTHORIZED=false` sur le même réseau Docker |
| Wazuh ne démarre pas | Mots de passe ou certificats absents | Lancez les deux scripts de `wazuh/` avant |

### Mot de passe oublié

L'interface ne propose pas de le changer, et modifier `SEED_ADMIN_PASSWORD` après le premier démarrage n'a pas d'effet. Cette commande donne un nouveau mot de passe à un compte local :

```bash
docker compose exec backend node -e '
  const { PrismaClient } = require("@prisma/client"), bcrypt = require("bcryptjs"), [email, mdp] = process.argv.slice(1);
  new PrismaClient().user.update({ where: { email }, data: { passwordHash: bcrypt.hashSync(mdp, 12) } })
    .then(() => console.log("Mot de passe changé."), () => console.log("Compte introuvable."))
    .finally(() => process.exit())' vous@exemple.fr 'nouveau mot de passe'
```

## Sécurité et limites

- Louloute n'a pas reçu d'audit de sécurité externe. Gardez-la derrière un VPN ou une liste d'adresses permises.
- Les clés saisies à l'écran sont en clair dans la base. Protégez vos sauvegardes.
- Pas de double authentification.
- La réception de journaux intégrée convient à quelques machines. Pour une flotte, utilisez un moteur SIEM.
- Avec l'IA activée, le contenu des articles part chez le fournisseur choisi.

Plus de détails : [docs/SECURITY.md](docs/SECURITY.md).

## Documentation

- Prise en main : [analyste](docs/GUIDE-UTILISATEUR.md), [administrateur](docs/GUIDE-ADMIN.md)
- Installation : [déploiement](docs/DEPLOYMENT.md), [variables](docs/CONFIGURATION.md), [HAProxy sur une autre machine](docs/HAPROXY.md)
- SIEM : [choisir](docs/SIEM-COMPARISON.md), [Wazuh](docs/WAZUH.md), collecte [Linux](docs/COLLECTE-LINUX.md) et [Windows](docs/COLLECTE-WINDOWS.md)
- Veille : [sources](docs/VEILLE.md), [automatisation](docs/CTI-AUTOMATISATION.md)
- Référence : [architecture](docs/ARCHITECTURE.md), [API](docs/API.md), [LDAP](docs/LDAP.md), [sécurité](docs/SECURITY.md)

## Travailler sur le code

Le back-end Node.js (Express) sert l'API et une page HTML sans étape de build. La base est décrite dans `backend/prisma/schema.prisma`.

```bash
npm --prefix backend ci
(cd backend && npx prisma generate)
tests/run.sh
```

`tests/run.sh` vérifie les pages, le refus des secrets d'exemple, le blocage des adresses internes, l'extraction des IOC, les scripts et les fichiers Compose. Il n'a besoin ni de base ni de conteneur. Sur GitHub, chaque proposition lance ces tests, cherche les failles connues dans les dépendances et construit l'image. Dependabot propose les mises à jour chaque semaine.

Pour publier une version : complétez `CHANGELOG.md`, puis `git tag v2.4.0` et `git push --tags`.

## Licence

[MIT](LICENSE). Le dépôt contient aussi les polices Atkinson Hyperlegible Next et Mono, Cytoscape.js, asciinema-player et les icônes Lucide, avec leur licence dans `backend/public/suite/`.

MITRE ATT&CK : © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.
