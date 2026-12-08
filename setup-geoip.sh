#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Nicolas Malok
# Ocellane — Setup GeoIP pipeline dans Elasticsearch
# A lancer une seule fois apres 'docker compose up -d'
# Usage : ./setup-geoip.sh [ES_URL]
set -euo pipefail

ES_URL=${1:-http://localhost:9200}

echo "[Ocellane] Attente Elasticsearch..."
until curl -sf "$ES_URL/_cluster/health" > /dev/null 2>&1; do
  sleep 3
done
echo "[Ocellane] Elasticsearch pret."

# Creer le pipeline GeoIP
echo "[Ocellane] Creation du pipeline ocellane-geoip..."
curl -sf -X PUT "$ES_URL/_ingest/pipeline/ocellane-geoip" \
  -H 'Content-Type: application/json' \
  -d @elasticsearch/pipelines/ocellane-geoip.json \
  && echo " OK" || echo " ERREUR"

# Index template zeek-* avec pipeline par defaut
echo "[Ocellane] Index template zeek-*..."
curl -sf -X PUT "$ES_URL/_index_template/ocellane-zeek" \
  -H 'Content-Type: application/json' \
  -d '{"index_patterns":["zeek-*"],"priority":1,"template":{"settings":{"default_pipeline":"ocellane-geoip","number_of_shards":1,"number_of_replicas":0}}}' \
  && echo " OK" || echo " ERREUR"

# Index template snort-* avec pipeline par defaut
echo "[Ocellane] Index template snort-*..."
curl -sf -X PUT "$ES_URL/_index_template/ocellane-snort" \
  -H 'Content-Type: application/json' \
  -d '{"index_patterns":["snort-*"],"priority":1,"template":{"settings":{"default_pipeline":"ocellane-geoip","number_of_shards":1,"number_of_replicas":0}}}' \
  && echo " OK" || echo " ERREUR"

# Index template suricata-* avec pipeline par defaut
echo "[Ocellane] Index template suricata-*..."
curl -sf -X PUT "$ES_URL/_index_template/ocellane-suricata" \
  -H 'Content-Type: application/json' \
  -d '{"index_patterns":["suricata-*"],"priority":1,"template":{"settings":{"default_pipeline":"ocellane-geoip","number_of_shards":1,"number_of_replicas":0}}}' \
  && echo " OK" || echo " ERREUR"

echo ""
echo "[Ocellane] Setup GeoIP termine !"
echo "[Ocellane] Les nouveaux documents seront automatiquement enrichis."
echo "[Ocellane] Verifier : curl $ES_URL/_ingest/pipeline/ocellane-geoip"
