#!/usr/bin/env bash
# Raccorde un serveur Linux à Louloute EN MODE INGESTION NATIVE (SIEM_PROVIDER=none).
# Envoie en continu les nouvelles lignes de journaux vers /api/ingest.
# Usage : sudo ./enroll-ingest.sh https://louloute.entreprise.fr <INGEST_TOKEN> [/var/log/auth.log ...]
set -euo pipefail

LOULOUTE_URL="${1:?URL Louloute requise}"
TOKEN="${2:?INGEST_TOKEN requis}"
shift 2
FILES=("${@:-/var/log/syslog /var/log/auth.log}")
HOST="$(hostname)"

echo "[Louloute] Enrôlement de ${HOST} vers ${LOULOUTE_URL}"

send_line() {
  local file="$1" line="$2"
  # Échappe pour JSON
  local msg; msg=$(printf '%s' "$line" | python3 -c 'import json,sys;print(json.dumps(sys.stdin.read()))' 2>/dev/null || printf '"%s"' "${line//\"/\\\"}")
  curl -s -m 5 -X POST "${LOULOUTE_URL%/}/api/ingest" \
    -H "Authorization: Bearer ${TOKEN}" -H "Content-Type: application/json" \
    -d "{\"host\":\"${HOST}\",\"source\":\"${file}\",\"message\":${msg}}" >/dev/null || true
}

# Installe un service systemd persistant si demandé (--install)
if [ "${INSTALL:-}" = "1" ]; then
  cp "$0" /usr/local/bin/louloute-ingest.sh
  cat > /etc/systemd/system/louloute-ingest.service <<UNIT
[Unit]
Description=Louloute log shipper
After=network.target
[Service]
ExecStart=/usr/local/bin/louloute-ingest.sh ${LOULOUTE_URL} ${TOKEN} ${FILES[*]}
Restart=always
[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload && systemctl enable --now louloute-ingest
  echo "[Louloute] Service systemd installé et démarré."
  exit 0
fi

echo "[Louloute] Suivi de : ${FILES[*]} (Ctrl+C pour arrêter)"
tail -F "${FILES[@]}" 2>/dev/null | while IFS= read -r line; do
  send_line "syslog" "$line"
done
