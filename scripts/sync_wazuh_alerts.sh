#!/usr/bin/env bash
# Copy recent Wazuh alerts from your SIEM lab into this project's evidence folder
# so the assistant can triage them:  ./scripts/sync_wazuh_alerts.sh [container] [lines]
#
# It only READS from the Wazuh container (tail of alerts.json) and writes one
# file, evidence/wazuh-alerts.json. Find your container name with: docker ps
set -euo pipefail
CONTAINER="${1:-wazuh.manager}"
LINES="${2:-20000}"
case "$LINES" in ''|*[!0-9]*) echo "lines must be a number" >&2; exit 1;; esac
cd "$(dirname "$0")/.."
mkdir -p evidence
docker exec "$CONTAINER" tail -n "$LINES" /var/ossec/logs/alerts/alerts.json > evidence/wazuh-alerts.json.tmp
mv evidence/wazuh-alerts.json.tmp evidence/wazuh-alerts.json
echo "Saved $(wc -l < evidence/wazuh-alerts.json) alerts to evidence/wazuh-alerts.json"
echo "Now ask the assistant:  triage alerts wazuh-alerts.json"
