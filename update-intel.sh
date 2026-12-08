#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Nicolas Malok
# Ocellane — Mise à jour des feeds Threat Intelligence pour Zeek Intel Framework
# Usage : ./update-intel.sh [--restart]
# Cron suggéré : 0 6 * * * /path/to/ocellane/update-intel.sh
#
# Zeek relit seul les fichiers intel quand ils changent (Input framework, mode REREAD) :
# pas de redémarrage, donc pas de trou de capture. --restart force un redémarrage du
# conteneur si besoin.
#
# Chaque liste est construite dans un fichier temporaire puis mise en place d'un seul
# coup : un téléchargement en échec ou tronqué laisse la liste précédente intacte.

set -euo pipefail

INTEL_DIR="$(cd "$(dirname "$0")" && pwd)/zeek/intel"
FEODO_URL="${FEODO_URL:-https://feodotracker.abuse.ch/downloads/ipblocklist.csv}"
URLHAUS_URL="${URLHAUS_URL:-https://urlhaus.abuse.ch/downloads/text/}"
MAX_DOMAINS="${MAX_DOMAINS:-5000}"
RESTART=false
[ "${1:-}" = "--restart" ] && RESTART=true

TEMP_DIR=$(mktemp -d)
trap 'rm -rf "$TEMP_DIR"' EXIT
HEADER='#fields\tindicator\tindicator_type\tmeta.source\tmeta.desc\tmeta.url\n'

count_of() { grep -c "$1" "$2" 2>/dev/null || true; }

# Met la nouvelle liste en place (même système de fichiers : remplacement atomique)
install_list() {
  local new="$1" dest="$2"
  cp "$new" "$dest.tmp" && mv "$dest.tmp" "$dest"
}

echo "[Ocellane Intel] Mise à jour des feeds TI..."
mkdir -p "$INTEL_DIR"

# ============================================================
# FEED 1 — Feodo Tracker (IP de serveurs C2 actifs)
# ============================================================
echo "[Ocellane Intel] Feodo Tracker..."
if curl -sf --max-time 30 "$FEODO_URL" -o "$TEMP_DIR/feodo_raw.csv"; then
  # shellcheck disable=SC2059
  printf "$HEADER" > "$TEMP_DIR/ip_watchlist.dat"
  # CSV : first_seen_utc,dst_ip,dst_port,c2_status,last_online,malware — champs entre
  # guillemets ou non selon les époques du flux : lecture par un vrai analyseur CSV
  # (un simple grep ",online," ne reconnaît pas "online" entre guillemets).
  python3 - "$TEMP_DIR/feodo_raw.csv" >> "$TEMP_DIR/ip_watchlist.dat" <<'PY'
import csv
import ipaddress
import sys

seen = set()
with open(sys.argv[1], encoding="utf-8", errors="replace", newline="") as fh:
    for row in csv.reader(line for line in fh if line.strip() and not line.startswith("#")):
        if len(row) < 6 or row[3].strip().lower() != "online":
            continue
        try:
            ip = str(ipaddress.ip_address(row[1].strip()))
        except ValueError:
            continue
        if ip in seen:
            continue
        seen.add(ip)
        malware = "".join(c for c in row[5].strip() if c.isalnum() or c in " ._-")[:40] or "Botnet"
        print(f"{ip}\tIntel::ADDR\tFeodo Tracker\t{malware} C2\thttps://feodotracker.abuse.ch")
PY
  install_list "$TEMP_DIR/ip_watchlist.dat" "$INTEL_DIR/ip_watchlist.dat"
  echo " OK — $(count_of 'Intel::ADDR' "$INTEL_DIR/ip_watchlist.dat") IPs chargées"
else
  echo " ERREUR téléchargement Feodo — liste précédente conservée"
fi

# ============================================================
# FEED 2 — URLhaus (domaines distribution malware)
# ============================================================
echo "[Ocellane Intel] URLhaus domains..."
if curl -sf --max-time 60 "$URLHAUS_URL" -o "$TEMP_DIR/urlhaus_raw.txt"; then
  # shellcheck disable=SC2059
  printf "$HEADER" > "$TEMP_DIR/domain_watchlist.dat"
  # Une seule passe (auparavant : deux sed et un grep lancés pour chaque URL du flux)
  python3 - "$TEMP_DIR/urlhaus_raw.txt" "$MAX_DOMAINS" >> "$TEMP_DIR/domain_watchlist.dat" <<'PY'
import re
import sys
from urllib.parse import urlsplit

domain_re = re.compile(r"^[a-z0-9][a-z0-9._-]+\.[a-z]{2,}$")
domains = set()
with open(sys.argv[1], encoding="utf-8", errors="replace") as fh:
    for line in fh:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            host = (urlsplit(line).hostname or "").lower().rstrip(".")
        except ValueError:
            continue
        if domain_re.match(host):          # écarte les IP littérales et les noms invalides
            domains.add(host)
for host in sorted(domains)[: int(sys.argv[2])]:
    print(f"{host}\tIntel::DOMAIN\tURLhaus\tMalware distribution\thttps://urlhaus.abuse.ch")
PY
  install_list "$TEMP_DIR/domain_watchlist.dat" "$INTEL_DIR/domain_watchlist.dat"
  echo " OK — $(count_of 'Intel::DOMAIN' "$INTEL_DIR/domain_watchlist.dat") domaines chargés"
else
  echo " ERREUR téléchargement URLhaus — liste précédente conservée"
fi

# ============================================================
# Rechargement par Zeek
# ============================================================
echo ""
if $RESTART; then
  if docker ps --format '{{.Names}}' | grep -q "ocellane-zeek"; then
    docker restart ocellane-zeek >/dev/null
    echo "[Ocellane Intel] Zeek redémarré (--restart)"
  else
    echo "[Ocellane Intel] Conteneur ocellane-zeek non trouvé"
  fi
else
  echo "[Ocellane Intel] Zeek relit les listes automatiquement (pas de redémarrage)."
fi

echo "[Ocellane Intel] Mise à jour terminée !"
echo "[Ocellane Intel] IPs : $(count_of 'Intel::ADDR' "$INTEL_DIR/ip_watchlist.dat")"
echo "[Ocellane Intel] Domaines : $(count_of 'Intel::DOMAIN' "$INTEL_DIR/domain_watchlist.dat")"
