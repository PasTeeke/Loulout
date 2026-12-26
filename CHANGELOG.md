# Changements

## 2.4.0

- Un IOC n'est reconnu que s'il est entier : `10.0.0.1` ne se déclenche plus sur `10.0.0.12`, ni `exemple.fr` sur `notexemple.fr`. Les sous-domaines comptent toujours.
- Une seule alerte par IOC et par hôte, avec le nombre de passages. Un faux positif reste fermé, une alerte résolue se rouvre si l'IOC revient.
- La recherche de la nuit ne recrée plus d'alerte pour des journaux déjà vus.
- Le digest contient aussi les alertes nées des journaux reçus en direct.
- Les journaux reçus en direct s'effacent après une durée réglable, 90 jours sur une installation neuve. Une base déjà remplie garde tout tant que vous ne choisissez pas.
- L'assistant IA n'a plus de modèle choisi d'avance : donnez son nom dans les réglages avant de l'activer. Une installation existante garde le sien.
- README refait : visite guidée en images, schéma, cas d'usage, API, questions fréquentes et glossaire.

## 2.3.0

- Louloute a son propre dépôt, avec ses scripts : ils ne demandent plus le nom de l'application.
- `./install.sh --https` met en place le HTTPS avec un domaine, et `ADMIN_EMAIL` choisit l'identifiant du premier compte.
- Le README décrit l'installation, l'usage et chaque variable du `.env`.

## 2.2.0

- Le certificat de l'annuaire est vérifié par défaut, et aucun autre site ne peut appeler l'API (`CORS_ORIGIN` vide).
- `LDAP_CA` est enfin transmis au conteneur, et le certificat du SIEM est vérifié par défaut.
- Wazuh, OpenSearch et Graylog n'ont plus de mot de passe connu de tous. `wazuh/generate-passwords.sh` crée ceux de Wazuh.
- Un nom de domaine qui change d'adresse pendant la requête ne mène plus au réseau interne.
- `backup.sh` chiffre les archives quand `BACKUP_KEY_FILE` est renseigné.

## 2.1.0

- Quintus et Louloute peuvent être reliés : `./link.sh`, ou les réglages des deux côtés. Les constats deviennent des alertes, les domaines sosies des IOC, les logiciels vus entrent dans le parc. Louloute peut demander un nouveau scan.
- Le jeton d'ingestion de Louloute est comparé en temps constant.
- Un compte d'annuaire ne peut plus prendre les droits d'un compte local qui porte le même e-mail. Pour passer un compte local à l'annuaire, supprimez-le d'abord.
- Accepter le certificat auto-signé du SIEM ne coupe plus la vérification des autres connexions.
- Les listes et les fiches ne donnent plus accès aux données d'un autre module, et le journal d'audit ignore une adresse IP annoncée par le client.
- Le modèle `.env.example` vérifie le certificat LDAPS. Une installation existante garde son réglage.
- L'export CSV des IOC et des CVE ne peut plus contenir de formule.

## 2.0.0

- Interface refaite, en clair, en sombre et sur mobile.
- Parc, couverture ATT&CK, favoris, règles de veille, import d'IOC et export STIX.
- Scripts `install.sh`, `backup.sh`, `restore.sh` et `update.sh`.
- Images en Node.js 24.
