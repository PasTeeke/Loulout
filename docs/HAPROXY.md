# Louloute derrière un HAProxy sur une autre machine

Louloute écoute sur l'adresse privée de son serveur, port 9000. Le HAProxy, sur l'autre machine, reçoit le HTTPS et lui envoie le domaine `louloute.exemple.fr`.

## 1. DNS

Ajoutez un enregistrement **A** pour Louloute, vers l'**IP publique du serveur HAProxy** :

```
louloute.exemple.fr.   A   <IP_PUBLIQUE_HAPROXY>
```

## 2. Récupérer Louloute sur le serveur

```bash
git clone https://github.com/PasTeeke/Loulout.git
```

## 3. Configurer le .env

```bash
cd Loulout
cp .env.example .env
openssl rand -hex 32        # -> JWT_SECRET
openssl rand -hex 24        # -> POSTGRES_PASSWORD (alphanumérique)
openssl rand -hex 24        # -> INGEST_TOKEN (si vous poussez des logs vers Louloute)
nano .env
```

Renseignez au minimum :

```ini
JWT_SECRET=<openssl rand -hex 32>
POSTGRES_PASSWORD=<openssl rand -hex 24>
SEED_ADMIN_EMAIL=vous@exemple.fr
SEED_ADMIN_PASSWORD=<votre mot de passe admin Louloute>
ORG_NAME=Louloute
BIND_IP=<IP_PRIVEE_VPS>          # ip -4 addr show | grep -v 127.0.0.1
```

Le `.env` livré met `SIEM_PROVIDER=none` : Louloute marche sans SIEM. Vous pourrez activer
le SIEM plus tard (voir §6).

Les clés `NVD_API_KEY`, `OTX_API_KEY`, `ABUSECH_API_KEY` sont **optionnelles** (veille
enrichie). `LOULOUTE_FEED_ALLOW_EGRESS=false` en environnement air-gapped.

Sécurisez : `chmod 600 .env`.

## 4. Démarrer Louloute (mode LAN)

```bash
docker compose -f docker-compose.lan.yml up -d --build
docker compose -f docker-compose.lan.yml logs -f backend
```

Le back-end initialise seul le schéma (prisma db push) et le compte admin (seed).
Vérifiez qu'il répond sur l'IP privée :

```bash
curl -I http://<IP_PRIVEE_VPS>:9000        # 200 ou 302 = OK
```

## 5. Côté serveur HAProxy (l'autre machine)

Ajoutez un backend et l'ACL :

```
    acl host_louloute hdr(host) -i louloute.exemple.fr
    use_backend be_louloute if host_louloute

backend be_louloute
    option forwardfor
    http-request set-header X-Forwarded-Proto https
    server louloute IP_PRIVEE_VPS:9000 check
```

`X-Forwarded-Proto https` est important (Louloute a `TRUST_PROXY=true`). Rechargez
HAProxy (`haproxy -c -f ... && systemctl reload haproxy`). Le certificat TLS de
louloute.exemple.fr est géré par CE serveur, rien à faire sur le VPS.

## 6. (Optionnel) Activer le SIEM plus tard

Louloute peut lire les alertes d'un SIEM. Pile Wazuh complète (indexeur + manager +
dashboard), sur le VPS :

```bash
cd Loulout
# 1) mots de passe et certificats (une fois)
./wazuh/generate-passwords.sh
./wazuh/generate-certs.sh
# 2) démarrer la pile
docker compose -f docker-compose.yml -f docker-compose.wazuh.yml up -d
```

Puis dans `.env` : `SIEM_PROVIDER=wazuh`, `SIEM_URL=https://wazuh.indexer:9200`,
`SIEM_INDEX=wazuh-alerts-*`, `SIEM_USER=admin`, `SIEM_PASSWORD=${INDEXER_PASSWORD}`,
`SIEM_TLS_REJECT_UNAUTHORIZED=false` (certificats internes), et redémarrez Louloute. Le Dashboard Wazuh écoute sur `https://<VPS>:8443` (à router
via HAProxy sur un sous-domaine dédié, ou à garder en accès interne).

> Attention : Wazuh/OpenSearch est gourmand (≥ 4 Go RAM rien que pour l'indexeur).
> Vérifiez les ressources du VPS avant. Alternatives plus légères : `--profile
> opensearch` ou `--profile graylog` via `docker-compose.siem.yml`.

## 7. Pare-feu (ufw)

N'exposez le port 9000 qu'au serveur HAProxy :

```bash
sudo ufw allow from <IP_PRIVEE_HAPROXY> to any port 9000 proto tcp
```

---

## Exploitation

```bash
# Mise à jour (données conservées)
cd Loulout && ./update.sh
# Logs
docker compose -f docker-compose.lan.yml logs -f backend
# Sauvegarde base
./backup.sh
```

## Dépannage

| Symptôme | Cause | Solution |
|---|---|---|
| HAProxy 503 sur louloute | back-end injoignable | depuis HAProxy : `curl -I http://IP_PRIVEE_VPS:9000` |
| Erreurs SIEM au démarrage | `SIEM_PROVIDER=wazuh` sans pile Wazuh | mettre `SIEM_PROVIDER=none` ou déployer Wazuh (§6) |
| Port bindé sur mauvaise IP | BIND_IP incorrect | `ss -tlnp | grep 9000` ; corriger BIND_IP puis `up -d` |
| Redirections en http:// | en-tête proxy manquant | ajouter `X-Forwarded-Proto https` au backend HAProxy |
