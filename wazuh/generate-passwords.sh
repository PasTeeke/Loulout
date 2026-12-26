#!/usr/bin/env bash
# Crée les mots de passe de la pile Wazuh et les écrit dans .env et wazuh/local/ (ignorés par git).
# À lancer UNE fois, avant le premier démarrage de Wazuh.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
[ -f .env ] || { echo "Fichier .env absent : lancez d'abord ./install.sh." >&2; exit 1; }
# L'indexeur garde les mots de passe de son premier démarrage : en changer ici le rendrait muet.
if docker volume ls -q | grep -qx "${COMPOSE_PROJECT_NAME:-louloute}_wazuh-indexer-data"; then
  echo "Wazuh a déjà démarré ici. Changez ses mots de passe avec l'outil de Wazuh : https://documentation.wazuh.com/4.9/deployment-options/docker/wazuh-container.html" >&2; exit 1
fi
image="$(sed -n 's/^ *image: \(wazuh\/wazuh-indexer:.*\)/\1/p' docker-compose.wazuh.yml)"
new() { echo "Aa1.$(openssl rand -hex 16)"; }   # l'API de Wazuh veut majuscule, minuscule, chiffre et symbole
hash() {
  P="$1" docker run --rm -e P --entrypoint bash "$image" -c \
    'export OPENSEARCH_JAVA_HOME=/usr/share/wazuh-indexer/jdk; bash /usr/share/wazuh-indexer/plugins/opensearch-security/tools/hash.sh -env P' | grep -oE '\$2[aby]\$[0-9]+\$[./A-Za-z0-9]{53}'
}
indexer="$(new)"; api="$(new)"; dashboard="$(new)"
indexer_hash="$(hash "$indexer")"; dashboard_hash="$(hash "$dashboard")"

rm -rf wazuh/local; mkdir -p wazuh/local
cp -R wazuh/config/wazuh_indexer wazuh/config/wazuh_dashboard wazuh/local/
swap() { awk "$2" "$1" > "$1.tmp" && mv "$1.tmp" "$1"; }
export indexer_hash dashboard_hash api dashboard
swap wazuh/local/wazuh_indexer/internal_users.yml '/^admin:/{h=ENVIRON["indexer_hash"]} /^kibanaserver:/{h=ENVIRON["dashboard_hash"]} /^  hash:/{print "  hash: \"" h "\""; next} {print}'
swap wazuh/local/wazuh_dashboard/opensearch_dashboards.yml '/^opensearch.password:/{print "opensearch.password: " ENVIRON["dashboard"]; next} {print}'
swap wazuh/local/wazuh_dashboard/wazuh.yml '/^ *password:/{print "      password: " ENVIRON["api"]; next} {print}'
# Les conteneurs lisent ces fichiers avec leur propre compte ; le dossier .env voisin reste fermé.
chmod -R a+rX wazuh/local

tmp="$(mktemp .env.XXXXXX)"
grep -vE '^(INDEXER_PASSWORD|API_PASSWORD|DASHBOARD_PASSWORD|WAZUH_CONFIG)=' .env > "$tmp"
printf 'INDEXER_PASSWORD=%s\nAPI_PASSWORD=%s\nDASHBOARD_PASSWORD=%s\nWAZUH_CONFIG=./wazuh/local\n' "$indexer" "$api" "$dashboard" >> "$tmp"
mv "$tmp" .env
echo "Mots de passe écrits dans louloute/.env. Pour relier Louloute : SIEM_USER=admin et SIEM_PASSWORD = la valeur de INDEXER_PASSWORD."
