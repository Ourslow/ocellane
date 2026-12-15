#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Nicolas Malok
# scripts/upgrade.sh — Mise à jour de Ocellane vers une version publiée
#
#   1. Sauvegarde de la configuration (scripts/backup.sh --config-only)
#   2. git : dernière version taguée (vX.Y.Z) — ou la référence donnée, ou origin/main
#   3. Dépendances du portail, images (pull) et moteurs (build)
#   4. docker compose up -d (profil de .env — une installation d'avant les profils passe
#      en lab, sans changement), initialisations idempotentes (setup-es, netflow, kibana)
#   5. Redémarrage du portail, health check, résumé des changements
# Aucune donnée n'est touchée : volumes et index restent en place. En cas de
# problème : scripts/restore.sh backups/ocellane-config-… puis git checkout <ancienne version>.
#
# Usage :
#   scripts/upgrade.sh              # dernière version taguée (sinon origin/main)
#   scripts/upgrade.sh v2.2.0       # version précise
#   scripts/upgrade.sh origin/main  # suivre la branche principale
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

TARGET="${1:-}"
ES="${OCELLANE_ES_URL:-http://localhost:9200}"
ok()   { printf '  ✓ %s\n' "$1"; }
warn() { printf '  ! %s\n' "$1" >&2; }
die()  { printf '  ✗ %s\n' "$1" >&2; exit 1; }

command -v git >/dev/null || die "git requis"
command -v docker >/dev/null || die "docker requis"
[ -z "$(git status --porcelain --untracked-files=no)" ] || die "modifications locales non commitées — git stash ou git commit d'abord"

OLD_VERSION="$(cat VERSION 2>/dev/null || echo unknown)"
OLD_COMMIT="$(git rev-parse HEAD)"

echo "=== Mise à jour Ocellane (actuellement $OLD_VERSION, $(git rev-parse --short HEAD)) ==="
git fetch -q --tags origin
if [ -z "$TARGET" ]; then
  # Uniquement les tags de version vX.Y.Z (le glob 'v[0-9]*' attrapait aussi v2-before-redesign)
  TARGET="$(git tag --list 'v[0-9]*' --sort=-v:refname | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | head -1 || true)"
  [ -n "$TARGET" ] || TARGET="origin/main"
fi
NEW_COMMIT="$(git rev-parse "$TARGET^{commit}" 2>/dev/null || die "référence introuvable : $TARGET")"
if [ "$NEW_COMMIT" = "$OLD_COMMIT" ]; then
  echo "  déjà à jour ($TARGET)."; exit 0
fi
echo "  cible : $TARGET ($(git rev-parse --short "$NEW_COMMIT"))"

# ── 1. Sauvegarde de la configuration ───────────────────────────────────────
bash scripts/backup.sh --config-only --keep 10 | tail -2

# ── 2. Code ──────────────────────────────────────────────────────────────────
case "$TARGET" in
  origin/*)
    branch="${TARGET#origin/}"
    git checkout -q "$branch" 2>/dev/null || git checkout -q -b "$branch" "$TARGET"
    git merge -q --ff-only "$TARGET" ;;
  *) git checkout -q "$TARGET" ;;
esac
NEW_VERSION="$(cat VERSION 2>/dev/null || echo unknown)"
ok "code : $OLD_VERSION → $NEW_VERSION"

# ── 3. Dépendances et images ─────────────────────────────────────────────────
# Installation d'avant le renommage : .env, nom de projet Compose, unités systemd (idempotent)
bash scripts/migrate-name.sh
# Profils de déploiement (docs/profils.md) : un .env d'avant les profils garde tous ses services
bash scripts/profile.sh migrate
if [ -x portal/.venv/bin/pip ]; then
  portal/.venv/bin/pip install -q -r portal/requirements.txt && ok "dépendances du portail"
fi
# Images publiées (GHCR) tirées, y compris celles des moteurs ; construction locale seulement si le pull échoue
if docker compose pull -q >/dev/null 2>&1; then
  ok "images tirées"
else
  warn "pull incomplet (hors ligne ou GHCR indisponible) — construction locale des moteurs"
  docker compose build -q >/dev/null 2>&1 || docker compose build -q || warn "build en échec — voir docker compose build"
fi

# ── 4. Stack ─────────────────────────────────────────────────────────────────
docker compose up -d --remove-orphans
bash scripts/profile.sh prune
printf '  attente Elasticsearch'
for _ in $(seq 1 60); do curl -sf "$ES/_cluster/health" >/dev/null 2>&1 && break; printf '.'; sleep 5; done; echo
bash setup-es.sh >/dev/null && ok "setup-es"
ES="$ES" bash scripts/setup-netflow.sh >/dev/null 2>&1 && ok "setup-netflow" || warn "setup-netflow en échec (make setup-netflow)"
bash scripts/update-yara-rules.sh >/dev/null 2>&1 && ok "règles Yara tierces" || warn "règles Yara tierces non mises à jour (make yara-update)"
if bash scripts/profile.sh services | grep -x kibana >/dev/null; then
  bash scripts/setup-kibana.sh >/dev/null 2>&1 && ok "data views Kibana" || warn "Kibana pas prêt (make kibana-setup plus tard)"
fi

# ── 5. Portail ───────────────────────────────────────────────────────────────
# Unité systemd installée avant le passage à gunicorn : elle lance encore le serveur de
# développement (python3 app.py). On ne réécrit que la commande, le reste est conservé.
UNIT=/etc/systemd/system/ocellane-portal.service
if [ -f "$UNIT" ] && grep -Eq '^ExecStart=.*python3 app\.py[[:space:]]*$' "$UNIT"; then
  sudo sed -i -E 's#^(ExecStart=.*python3) app\.py[[:space:]]*$#\1 -m gunicorn -c gunicorn.conf.py app:app#' "$UNIT" \
    && sudo systemctl daemon-reload && ok "service ocellane-portal : passage à gunicorn"
fi
if systemctl is-enabled -q ocellane-portal 2>/dev/null; then
  sudo systemctl restart ocellane-portal && ok "portail redémarré (systemd)"
else
  make -s portal-stop >/dev/null 2>&1 || true
  make -s portal >/dev/null 2>&1 && ok "portail redémarré" || warn "portail non redémarré : make portal"
fi
if systemctl is-enabled -q ocellane-mcp 2>/dev/null; then
  sudo systemctl restart ocellane-mcp && ok "serveur MCP redémarré (systemd)"
elif [ -f logs/mcp.pid ]; then
  make -s mcp-stop >/dev/null 2>&1 || true
  make -s mcp >/dev/null 2>&1 && ok "serveur MCP redémarré" || warn "serveur MCP non redémarré : make mcp"
fi

# Le portail vient d'être relancé : lui laisser le temps de répondre avant le health (sinon « HTTP 000 » à tort)
for _ in $(seq 1 15); do curl -sf -o /dev/null "${OCELLANE_FLASK_URL:-http://localhost:5050}/login" 2>/dev/null && break; sleep 2; done
bash scripts/health-check.sh --no-color || true

echo
echo "=== Ocellane $OLD_VERSION → $NEW_VERSION ==="
git log --oneline --no-decorate "$OLD_COMMIT..$NEW_COMMIT" | head -40
echo "Détails : CHANGELOG.md — retour arrière : git checkout $(git rev-parse --short "$OLD_COMMIT") && docker compose up -d"
