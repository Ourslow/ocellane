#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Nicolas Malok
# scripts/profile.sh — Profils de déploiement Ocellane (docs/profils.md)
#
#   lite  pilote PME : Zeek + Suricata, NetFlow, Elasticsearch, Grafana, Prometheus,
#         Blackbox, beacon-detect, yara-scan, portail (+ Caddy avec --public-url)
#   full  complet : lite + Kibana + n8n ; options à la carte avec --with
#   lab   labo / formation : tous les services
#
# Options (--with, séparées par des virgules, valables avec tout profil) :
#   snort  arkime  ntopng  netbox  blocking (CrowdSec + AutoBlock)  kibana  n8n
#   (l'assistant IA se règle avec ./install.sh --ia, le proxy avec --public-url)
#
# Le profil vit dans .env : OCELLANE_PROFILE (lisible) et COMPOSE_PROFILES (lu par
# docker compose). Les profils « ia » et « proxy » déjà présents sont conservés.
#
# Usage :
#   scripts/profile.sh show                        # profil, services actifs et coupés
#   scripts/profile.sh set lite                    # changer de profil (.env + URL du portail)
#   scripts/profile.sh set full --with snort,netbox
#   scripts/profile.sh prune                       # arrêter les conteneurs hors profil (volumes conservés)
#   scripts/profile.sh migrate                     # .env d'avant les profils → lab (comportement inchangé)
#   scripts/profile.sh services                    # services actifs, un par ligne (pour les scripts)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PROFILES="lite full lab"
OPTIONS="snort arkime ntopng netbox blocking kibana n8n"
# Noms de profils compose gérés ici ; les autres (ia, proxy, profils maison) sont laissés tels quels
MANAGED="full lab $OPTIONS"

DOCKER="${DOCKER:-docker}"
compose() { $DOCKER compose "$@"; }

die() { printf '  ✗ %s\n' "$1" >&2; exit 2; }

env_get() { [ -f "$1" ] && grep -E "^$2=" "$1" | tail -1 | cut -d= -f2- | sed 's/[[:space:]]*#.*$//' || true; }

# env_put FICHIER CLÉ VALEUR — remplace (ou ajoute) la ligne CLÉ=, commentée ou non
env_put() {
  [ -f "$1" ] || return 0
  python3 - "$1" "$2" "$3" <<'PY'
import re, sys
path, key, value = sys.argv[1:4]
lines = open(path, encoding="utf-8").read().splitlines()
pattern = re.compile(r"^(#\s*)?" + re.escape(key) + r"=")
for i, line in enumerate(lines):
    if pattern.match(line) and not line.lstrip().startswith("#"):
        lines[i] = f"{key}={value}"; break
else:
    for i, line in enumerate(lines):
        if pattern.match(line):
            lines[i] = f"{key}={value}"; break
    else:
        lines.append(f"{key}={value}")
open(path, "w", encoding="utf-8").write("\n".join(lines) + "\n")
PY
}

in_list() { case " $2 " in *" $1 "*) return 0 ;; esac; return 1; }

current_profiles() { env_get .env COMPOSE_PROFILES | tr ',' '\n' | sed '/^$/d'; }

# Services compose actifs avec le .env courant
active_services() { compose config --services 2>/dev/null | sort; }

# Tous les services, quel que soit le profil
all_services() {
  local all
  all="$(compose config --profiles 2>/dev/null | paste -sd, -)"
  COMPOSE_PROFILES="$all" compose config --services 2>/dev/null | sort
}

# Le portail ne montre lien et contrôle de santé que pour les outils dont l'URL est renseignée
sync_portal_urls() {
  local active public; active=" $(active_services | tr '\n' ' ') "
  public="$(env_get .env OCELLANE_PUBLIC_URL)"
  local netbox_default="http://localhost:8000"; [ -n "$public" ] && netbox_default="http://localhost:8000/netbox"
  _url() {  # _url FICHIER CLÉ SERVICE DÉFAUT
    local cur; cur="$(env_get "$1" "$2")"
    if in_list "$3" "$active"; then
      [ -n "$cur" ] || env_put "$1" "$2" "$4"
    else
      [ -z "$cur" ] || env_put "$1" "$2" ""
    fi
  }
  _url .env        OCELLANE_KIBANA_URL    kibana    "http://localhost:5601"
  _url .env        OCELLANE_NTOPNG_URL    ntopng    "http://localhost:3001"
  _url .env        OCELLANE_ARKIME_URL    arkime    "http://localhost:8005"
  _url .env        OCELLANE_NETBOX_URL    netbox    "$netbox_default"
  _url portal/.env OCELLANE_AUTOBLOCK_URL autoblock "http://localhost:5001"
}

cmd_set() {
  local profile="${1:-}"; shift || true
  local with=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --with) with="${2:?--with attend une liste (ex. snort,netbox)}"; shift ;;
      *) die "argument inconnu : $1" ;;
    esac
    shift
  done
  in_list "$profile" "$PROFILES" || die "profil inconnu « $profile » (lite | full | lab)"
  local opts=""
  for o in $(printf '%s' "$with" | tr ',' ' '); do
    [ "$o" = "ia" ] && die "l'assistant IA s'active avec ./install.sh --ia (il configure aussi le portail)"
    in_list "$o" "$OPTIONS" || die "option inconnue « $o » ($OPTIONS)"
    opts="$opts $o"
  done
  [ -f .env ] || die ".env absent — lancer ./install.sh"

  local keep add
  keep="$(current_profiles | while read -r p; do in_list "$p" "$MANAGED" || echo "$p"; done)"
  case "$profile" in lite) add="" ;; full) add="full" ;; lab) add="lab" ;; esac
  local profiles
  profiles="$(printf '%s\n' $keep $add $opts | awk 'NF && !seen[$0]++' | paste -sd, -)"
  env_put .env OCELLANE_PROFILE "$profile"
  env_put .env COMPOSE_PROFILES "$profiles"
  sync_portal_urls
  printf '  ✓ profil %s%s (COMPOSE_PROFILES=%s)\n' "$profile" "${opts:+ +$(echo $opts | tr ' ' ',')}" "$profiles"
}

cmd_migrate() {
  [ -f .env ] || return 0
  grep -qE '^OCELLANE_PROFILE=' .env && return 0
  # Avant les profils, tous les services démarraient : on garde ce comportement
  local profiles
  profiles="$( { current_profiles; echo lab; } | awk 'NF && !seen[$0]++' | paste -sd, -)"
  env_put .env OCELLANE_PROFILE lab
  env_put .env COMPOSE_PROFILES "$profiles"
  echo "  ✓ profil lab (tous les services, comme avant) — alléger : scripts/profile.sh set lite (docs/profils.md)"
}

cmd_prune() {
  local active stale=""
  active=" $(active_services | tr '\n' ' ') "
  for s in $(all_services); do
    in_list "$s" "$active" && continue
    [ -n "$(compose ps -a -q "$s" 2>/dev/null)" ] && stale="$stale $s"
  done
  if [ -n "$stale" ]; then
    # shellcheck disable=SC2086
    compose rm -s -f $stale >/dev/null 2>&1 || true
    echo "  ✓ hors profil, arrêtés (volumes conservés) :$stale"
  fi
}

cmd_show() {
  local active off=""
  active="$(active_services)"
  for s in $(all_services); do printf '%s\n' "$active" | grep -qx "$s" || off="$off $s"; done
  echo "Profil        : $(env_get .env OCELLANE_PROFILE || true)"
  echo "COMPOSE_PROFILES=$(env_get .env COMPOSE_PROFILES || true)"
  echo "Actifs ($(printf '%s\n' "$active" | sed '/^$/d' | wc -l)) : $(printf '%s' "$active" | paste -sd' ' -)"
  echo "Coupés        :${off:- aucun}"
}

case "${1:-show}" in
  set)      shift; cmd_set "$@" ;;
  migrate)  cmd_migrate ;;
  prune)    cmd_prune ;;
  show)     cmd_show ;;
  services) active_services ;;
  sync-urls) sync_portal_urls ;;
  -h|--help) sed -n '4,24p' "$0" ;;
  *) die "commande inconnue : $1 (show | set | prune | migrate | services)" ;;
esac
