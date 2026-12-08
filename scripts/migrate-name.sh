#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Nicolas Malok
# scripts/migrate-name.sh — Passe une installation d'avant le renommage au nom Ocellane
#
#   1. .env : variables <ANCIEN>_* → OCELLANE_* (copie de sauvegarde .env.avant-renommage)
#   2. Docker Compose : garde le nom de projet d'origine (COMPOSE_PROJECT_NAME) pour que
#      les volumes existants (index, dashboards, NetBox…) restent utilisés
#   3. systemd : unités <ancien>-portal / <ancien>-mcp → ocellane-portal / ocellane-mcp
#   4. Elasticsearch : copie des index de détection <ancien>-beacons-* et <ancien>-autoblock-*
#      vers ocellane-* (les anciens index restent en place, rien n'est supprimé)
# Idempotent : sans trace d'un ancien nom, le script ne change rien.
#
# Usage : scripts/migrate-name.sh [--dry-run]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
DRY=false; [ "${1:-}" = "--dry-run" ] && DRY=true
# Anciens noms du projet, écrits en deux morceaux pour ne pas réintroduire le mot dans le dépôt
OLD_NAMES=("net""watch" "osti""nel")
NEW=ocellane
ok()   { printf '  ✓ %s\n' "$1"; }
warn() { printf '  ! %s\n' "$1" >&2; }
run()  { if $DRY; then printf '  (simulation) %s\n' "$*"; else "$@"; fi; }
SUDO=""; [ "$(id -u)" -eq 0 ] || SUDO="sudo"
changed=false

# ── 1. .env ──────────────────────────────────────────────────────────────────
if [ -f .env ]; then
  for old in "${OLD_NAMES[@]}"; do
    up="${old^^}"
    if grep -Eq "^#?${up}_" .env; then
      $DRY || { [ -f .env.avant-renommage ] || cp -p .env .env.avant-renommage; }
      run sed -i -E "s/^(#?)${up}_/\1${NEW^^}_/" .env
      ok ".env : variables ${up}_* → ${NEW^^}_* (sauvegarde : .env.avant-renommage)"; changed=true
    fi
  done
fi

# ── 2. Nom de projet Compose (préfixe des volumes) ───────────────────────────
if command -v docker >/dev/null 2>&1 && ! grep -q '^COMPOSE_PROJECT_NAME=' .env 2>/dev/null; then
  project="$(docker volume ls --format '{{.Name}}' 2>/dev/null | sed -n 's/_es-data$//p' | head -1 || true)"
  default="$(basename "$ROOT" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9_-')"
  if [ -n "$project" ] && [ "$project" != "$default" ]; then
    $DRY || printf '\n# Nom de projet Compose conservé : les volumes existants portent ce préfixe\nCOMPOSE_PROJECT_NAME=%s\n' "$project" >> .env
    ok "COMPOSE_PROJECT_NAME=$project écrit dans .env (volumes ${project}_* conservés)"; changed=true
  fi
fi

# ── 3. Unités systemd ────────────────────────────────────────────────────────
for old in "${OLD_NAMES[@]}"; do
  for svc in portal mcp; do
    unit="/etc/systemd/system/${old}-${svc}.service"
    [ -f "$unit" ] || continue
    new_unit="/etc/systemd/system/${NEW}-${svc}.service"
    run $SUDO systemctl disable -q --now "${old}-${svc}" || true
    run $SUDO mv "$unit" "$new_unit"
    run $SUDO sed -i -E "s/^(Description=.*)${old}/\1${NEW^}/I; s/${old}-(portal|mcp)\.service/${NEW}-\1.service/g" "$new_unit"
    run $SUDO systemctl daemon-reload
    run $SUDO systemctl enable -q --now "${NEW}-${svc}"
    ok "systemd : ${old}-${svc} → ${NEW}-${svc}"; changed=true
  done
done

# ── 4. Index de détection ────────────────────────────────────────────────────
ES="${OCELLANE_ES_URL:-http://localhost:9200}"
if curl -sf "$ES/_cluster/health" >/dev/null 2>&1; then
  for old in "${OLD_NAMES[@]}"; do
    for idx in $(curl -sf "$ES/_cat/indices/${old}-beacons-*,${old}-autoblock-*?h=index" 2>/dev/null || true); do
      dest="${NEW}${idx#"$old"}"
      curl -sf -o /dev/null -I "$ES/$dest" 2>/dev/null && continue
      if $DRY; then printf '  (simulation) copie %s → %s\n' "$idx" "$dest"; continue; fi
      curl -sf -o /dev/null -XPOST "$ES/_reindex?wait_for_completion=true" -H 'Content-Type: application/json' \
        -d "{\"source\":{\"index\":\"$idx\"},\"dest\":{\"index\":\"$dest\"}}" \
        && ok "index $idx copié vers $dest" || warn "copie de $idx en échec"
      changed=true
    done
  done
else
  warn "Elasticsearch injoignable ($ES) : index de détection non copiés — relancer ce script une fois la stack démarrée"
fi

if $changed; then
  echo "  Ensuite : docker compose up -d --remove-orphans && bash setup-es.sh && make setup-ilm"
else
  ok "rien à migrer"
fi
