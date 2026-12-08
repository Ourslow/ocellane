#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Lance la démonstration en lecture seule (docs/demo-en-ligne.md).
set -euo pipefail
cd "$(dirname "$0")/../.."

if [ -z "${DEMO_SECRET_KEY:-}" ]; then
  DEMO_SECRET_KEY="$(openssl rand -hex 32)"
fi
export DEMO_SECRET_KEY

docker compose -f scripts/demo/docker-compose.demo.yml up -d --build
echo "Démonstration : http://localhost:5050 (les données arrivent en 2 à 3 minutes)"
