#!/usr/bin/env bash
# Génère les certificats TLS de la pile Wazuh (indexeur/manager/dashboard).
# À lancer UNE fois depuis la racine du projet, avant le premier démarrage.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "[Wazuh] Génération des certificats TLS…"
docker compose -f docker-compose.wazuh.yml --profile certs run --rm generator

CERTS=wazuh/config/wazuh_indexer_ssl_certs
# Le manager attend root-ca sous un nom distinct
cp "$CERTS/root-ca.pem" "$CERTS/root-ca-manager.pem"
echo "[Wazuh] Certificats générés dans $CERTS/"
ls -1 "$CERTS" | sed 's/^/   - /'
echo "[Wazuh] Vous pouvez maintenant démarrer :"
echo "   docker compose -f docker-compose.yml -f docker-compose.wazuh.yml up -d"
