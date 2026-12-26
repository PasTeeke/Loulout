#!/usr/bin/env bash
# Raccorde un serveur Linux à la brique SIEM (OpenSearch/Elasticsearch) via Filebeat.
# Usage : sudo ./enroll-filebeat.sh <SIEM_HOST:9200> <user> <password>
set -euo pipefail
SIEM="${1:?hôte SIEM requis (ex. opensearch.entreprise.fr:9200)}"
USER="${2:-admin}"
PASS="${3:?mot de passe requis}"

echo "[Louloute] Installation de Filebeat…"
if command -v apt-get >/dev/null; then
  curl -L -O https://artifacts.elastic.co/downloads/beats/filebeat/filebeat-8.15.0-amd64.deb
  dpkg -i filebeat-8.15.0-amd64.deb
elif command -v yum >/dev/null; then
  rpm -Uvh https://artifacts.elastic.co/downloads/beats/filebeat/filebeat-8.15.0-x86_64.rpm
fi

cat > /etc/filebeat/filebeat.yml <<YML
filebeat.inputs:
  - type: filestream
    id: system-logs
    enabled: true
    paths:
      - /var/log/*.log
      - /var/log/auth.log
      - /var/log/syslog
filebeat.modules:
  - module: system
    syslog: { enabled: true }
    auth: { enabled: true }
output.elasticsearch:
  hosts: ["https://${SIEM}"]
  username: "${USER}"
  password: "${PASS}"
  ssl.verification_mode: none
  index: "louloute-logs-%{+yyyy.MM.dd}"
setup.template.name: "louloute-logs"
setup.template.pattern: "louloute-logs-*"
setup.ilm.enabled: false
YML

filebeat setup --index-management >/dev/null 2>&1 || true
systemctl enable --now filebeat
echo "[Louloute] Filebeat configuré et démarré. Index : louloute-logs-*"
