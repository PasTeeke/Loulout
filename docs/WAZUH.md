# Wazuh : déploiement et intégration

Wazuh est le moteur SIEM retenu pour Louloute. C'est une plateforme de sécurité complète : des **agents** installés sur les hôtes remontent des événements (intégrité de fichiers, détection d'intrusion, vulnérabilités, conformité) vers un **manager** qui les analyse avec des milliers de règles prêtes à l'emploi, puis les stocke dans un **indexeur** (famille OpenSearch). Louloute lit ces alertes directement dans l'indexeur et les met en regard de sa veille, de son CTI et de ses chasses.

## Architecture de la pile

Trois services, décrits dans `docker-compose.wazuh.yml`, sur le réseau partagé `louloute` :

- **wazuh.indexer** : stockage et recherche des alertes (index `wazuh-alerts-*`), exposé sur le port 9200. C'est ce que Louloute interroge.
- **wazuh.manager** : réception des agents (1514), enrôlement (1515), syslog (514/udp), API (55000), détection de vulnérabilités activée.
- **wazuh.dashboard** : interface Wazuh officielle, exposée sur `https://<hôte>:8443`.

Louloute (backend + PostgreSQL) reste indépendant : il consomme l'indexeur en lecture via l'adaptateur SIEM, sans couplage fort.

## Déploiement pas à pas

Générez d'abord les certificats TLS (une seule fois) :

```bash
./wazuh/generate-passwords.sh
```

```bash
./wazuh/generate-certs.sh
```

Le premier script crée les mots de passe, les écrit dans `.env` et prépare les fichiers de Wazuh dans `wazuh/local/`. Sans lui, rien ne démarre. Le second produit l'autorité racine et les certificats de chaque nœud dans `wazuh/config/wazuh_indexer_ssl_certs/`.

Démarrez ensuite Louloute et Wazuh ensemble :

```bash
docker compose -f docker-compose.yml -f docker-compose.wazuh.yml up -d
```

Au premier lancement, l'indexeur applique sa configuration de sécurité ; laissez une à deux minutes aux services pour se stabiliser. Le dashboard Wazuh est alors sur `https://<hôte>:8443` (compte `admin`, mot de passe = `INDEXER_PASSWORD`).

## Connexion de Louloute à Wazuh

Mettez ces valeurs dans votre `.env` :

```
SIEM_PROVIDER=wazuh
SIEM_URL=https://wazuh.indexer:9200
SIEM_INDEX=wazuh-alerts-*
SIEM_USER=admin
SIEM_PASSWORD=...                     # la valeur de INDEXER_PASSWORD
SIEM_TLS_REJECT_UNAUTHORIZED=false    # certificats internes
```

Redémarrez le backend Louloute. Dans l'interface, l'onglet « SIEM & Alertes » interroge désormais Wazuh : la recherche de logs porte sur les alertes Wazuh, avec le niveau de règle traduit en sévérité Louloute (règle ≥ 12 → critique, ≥ 8 → élevé, ≥ 5 → moyen, ≥ 3 → faible), le nom d'agent comme hôte, la description de règle comme message, et le tag ATT&CK si présent. Les tableaux de bord affichent la répartition par groupe de règles, par agent et les règles les plus fréquentes.

## Enrôlement des agents

Sur chaque hôte à surveiller, installez l'agent Wazuh (il pointe vers le manager). Scripts fournis :

Linux :
```bash
sudo ./scripts/linux/enroll-wazuh-agent.sh wazuh.entreprise.fr
```

Windows (PowerShell administrateur) :
```powershell
.\scripts\windows\enroll-wazuh-agent.ps1 -Manager "wazuh.entreprise.fr"
```

L'agent apparaît d'abord dans le dashboard Wazuh, puis ses alertes remontent dans Louloute. Pour les équipements réseau et appliances sans agent, envoyez leurs logs en **syslog** vers le manager (port 514/udp), déjà activé dans la configuration fournie.

## Corrélation avec le CTI de Louloute

L'intérêt de la combinaison : les alertes Wazuh (ce qui se passe sur le parc) rencontrent le renseignement de Louloute (ce que l'on sait des menaces). Concrètement, quand vous menez une chasse, vos requêtes sauvegardées s'exécutent contre Wazuh d'un clic ; quand vous analysez une alerte, vous pouvez la relier à une campagne ou un IOC dans le graphe de corrélation ; et la détection de vulnérabilités de Wazuh recoupe les CVE suivies dans la veille.

## Détection de vulnérabilités

La configuration du manager active le module de détection de vulnérabilités : Wazuh corrèle l'inventaire logiciel des agents avec les bases de CVE et génère des alertes de vulnérabilité, visibles dans le dashboard Wazuh et interrogeables depuis Louloute. Cela complète la veille CVE de Louloute (qui, elle, suit les vulnérabilités indépendamment de votre parc).

## Dimensionnement et production

Wazuh est plus gourmand que le mode natif : prévoyez au moins 4 Go de RAM pour la pile single-node, davantage avec de nombreux agents. Pour la production, augmentez la mémoire de la JVM de l'indexeur, mettez en place une rétention d'index, remplacez tous les mots de passe par défaut, et restreignez l'exposition des ports (seul 8443 pour le dashboard et éventuellement 1514/1515 pour les agents devraient être joignables depuis le réseau d'administration). Le déploiement single-node fourni convient aux petites et moyennes flottes ; pour un cluster multi-nœuds, adaptez à partir du dépôt officiel `wazuh-docker`.

## Repli

Si vous souhaitez revenir temporairement au mode autonome (par exemple pour une démonstration hors ligne), repositionnez `SIEM_PROVIDER=none` : Louloute réutilise alors son ingestion native sans rien perdre de la veille et du CTI.
