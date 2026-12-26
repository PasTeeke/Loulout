#!/usr/bin/env bash
# Installe et enrôle l'agent Wazuh sur un hôte Linux, pointant vers le manager.
# Usage : sudo ./enroll-wazuh-agent.sh <IP_OU_DNS_DU_MANAGER> [nom_agent] [version]
set -euo pipefail
MANAGER="${1:?adresse du manager Wazuh requise (ex. wazuh.entreprise.fr)}"
AGENT_NAME="${2:-$(hostname)}"
VERSION="${3:-4.9.2}"

echo "[Wazuh] Installation de l'agent $VERSION (manager=$MANAGER, nom=$AGENT_NAME)…"

if command -v apt-get >/dev/null; then
  curl -sO https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/wazuh-agent_${VERSION}-1_amd64.deb
  WAZUH_MANAGER="$MANAGER" WAZUH_AGENT_NAME="$AGENT_NAME" dpkg -i ./wazuh-agent_${VERSION}-1_amd64.deb
elif command -v yum >/dev/null; then
  curl -sO https://packages.wazuh.com/4.x/yum/wazuh-agent-${VERSION}-1.x86_64.rpm
  WAZUH_MANAGER="$MANAGER" WAZUH_AGENT_NAME="$AGENT_NAME" rpm -ihv ./wazuh-agent-${VERSION}-1.x86_64.rpm
else
  echo "Gestionnaire de paquets non pris en charge."; exit 1
fi

systemctl daemon-reload
systemctl enable --now wazuh-agent
echo "[Wazuh] Agent enrôlé et démarré. Vérifiez son apparition dans le dashboard Wazuh, puis dans Louloute (onglet SIEM)."
