#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Nicolas Malok
# Ocellane — mise à jour des règles Yara tierces (docs/yara.md)
# Usage : scripts/update-yara-rules.sh [--sources FICHIER]      (make yara-update)
# Cron suggéré : 30 6 * * 1 /chemin/vers/ocellane/scripts/update-yara-rules.sh
#
# Pour chaque source de yara/sources.conf : téléchargement de l'archive, contrôle de la
# licence déclarée, copie des règles dans un répertoire neuf, compilation de contrôle,
# puis remplacement d'un seul coup de yara/rules/vendor/<nom>/. Une source en échec
# (réseau, archive, aucune règle valide) laisse l'ancien jeu en place.
# Le service yara-scan recharge seul les règles quand elles changent : pas de redémarrage.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SOURCES="$ROOT/yara/sources.conf"
[ "${1:-}" = "--sources" ] && [ -n "${2:-}" ] && SOURCES="$2"
VENDOR="$ROOT/yara/rules/vendor"
ALLOWED_LICENSES="MIT BSD-2-Clause BSD-3-Clause ISC Apache-2.0 CC0-1.0 0BSD GPL-3.0-only GPL-3.0-or-later AGPL-3.0-only AGPL-3.0-or-later"
MAX_ARCHIVE_MB="${YARA_UPDATE_MAX_MB:-100}"

TEMP_DIR=$(mktemp -d)
trap 'rm -rf "$TEMP_DIR"' EXIT

ok()   { printf '  \033[32m✓\033[0m %s\n' "$*"; }
warn() { printf '  \033[33m!\033[0m %s\n' "$*"; }

# Compilation de contrôle : Python local avec yara-python, sinon l'image yara-scan.
check_rules() { # <répertoire>
  local dir="$1"
  if python3 -I -c "import yara; yara.compile" >/dev/null 2>&1; then
    python3 "$ROOT/yara-scan/yara_scan.py" --check --rules "$dir"
  elif command -v docker >/dev/null 2>&1; then
    (cd "$ROOT" && docker compose run --rm --no-deps -T -v "$dir:/check:ro" yara-scan \
      python yara_scan.py --check --rules /check)
  else
    echo "ni yara-python ni docker : contrôle impossible" >&2
    return 1
  fi
}

license_ok() {
  local l
  for l in $ALLOWED_LICENSES; do [ "$1" = "$l" ] && return 0; done
  return 1
}

echo "[Ocellane Yara] Mise à jour des règles tierces..."
[ -f "$SOURCES" ] || { echo "Fichier de sources introuvable : $SOURCES" >&2; exit 1; }
mkdir -p "$VENDOR"
updated=0 failed=0

while IFS='|' read -r name url subdir license; do
  name="$(echo "$name" | tr -d '[:space:]')"
  [ -z "$name" ] || [ "${name:0:1}" = "#" ] && continue
  license="$(echo "$license" | tr -d '[:space:]')"
  subdir="$(echo "$subdir" | tr -d '[:space:]')"
  url="$(echo "$url" | tr -d '[:space:]')"
  echo "→ $name ($license)"
  if ! [[ "$name" =~ ^[A-Za-z0-9_-]+$ ]]; then warn "nom invalide : $name"; failed=$((failed+1)); continue; fi
  if ! license_ok "$license"; then
    warn "licence $license non acceptée (compatibilité AGPL v3) : source ignorée"; failed=$((failed+1)); continue
  fi
  work="$TEMP_DIR/$name"; mkdir -p "$work/x" "$work/new"
  if ! curl -fsSL --max-time 300 --max-filesize $((MAX_ARCHIVE_MB << 20)) -o "$work/a.tgz" "$url"; then
    warn "téléchargement en échec : règles précédentes conservées"; failed=$((failed+1)); continue
  fi
  if ! tar -xzf "$work/a.tgz" -C "$work/x" --no-same-owner --no-same-permissions 2>/dev/null; then
    warn "archive illisible : règles précédentes conservées"; failed=$((failed+1)); continue
  fi
  top="$(find "$work/x" -mindepth 1 -maxdepth 1 -type d | head -1)"
  src="$top/$subdir"; [ -n "$subdir" ] || src="$top"
  if [ -z "$top" ] || [ ! -d "$src" ]; then
    warn "sous-répertoire « $subdir » absent de l'archive"; failed=$((failed+1)); continue
  fi
  # Règles seulement (pas de liens ni d'exécutables), arborescence conservée.
  (cd "$src" && find . -type f \( -name '*.yar' -o -name '*.yara' \) -print0 \
    | xargs -0 -r cp --parents -t "$work/new")
  for f in LICENSE LICENSE.md LICENSE.txt COPYING; do
    [ -f "$top/$f" ] && cp "$top/$f" "$work/new/LICENSE" && break
  done
  n=$(find "$work/new" -type f \( -name '*.yar' -o -name '*.yara' \) | wc -l)
  if [ "$n" -eq 0 ]; then warn "aucune règle dans l'archive"; failed=$((failed+1)); continue; fi
  printf 'source: %s\nlicense: %s\nsha256: %s\nfetched: %s\n' "$url" "$license" \
    "$(sha256sum "$work/a.tgz" | cut -d' ' -f1)" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$work/new/SOURCE"
  if ! summary="$(check_rules "$work/new")"; then
    warn "aucune règle ne compile : règles précédentes conservées"; failed=$((failed+1)); continue
  fi
  echo "$summary" | python3 -c "import json,sys; d=json.load(sys.stdin); \
print(f'    {d[\"rules\"]} règles valides dans {d[\"files\"]} fichiers, {len(d[\"errors\"])} fichiers écartés')" || true
  # Remplacement d'un seul coup (même système de fichiers).
  rm -rf "$VENDOR/.$name.new" "$VENDOR/.$name.old"
  cp -r "$work/new" "$VENDOR/.$name.new"
  [ -d "$VENDOR/$name" ] && mv "$VENDOR/$name" "$VENDOR/.$name.old"
  mv "$VENDOR/.$name.new" "$VENDOR/$name"
  rm -rf "$VENDOR/.$name.old"
  ok "$name : $n fichiers de règles en place"
  updated=$((updated+1))
done < "$SOURCES"

echo "[Ocellane Yara] $updated source(s) à jour, $failed en échec."
[ "$failed" -eq 0 ]
