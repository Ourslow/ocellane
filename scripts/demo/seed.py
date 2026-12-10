# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Nicolas Malok
"""Alimente la démonstration : données fictives uniquement (simulateurs du dépôt).

Au démarrage : 7 jours de trafic sain, 48 h de NetFlow, 48 h d'alertes et de scénarios
d'attaque (deux jours, pour que la comparaison avec la période précédente ait un sens). Ensuite, toutes les DEMO_REFRESH_HOURS heures : le trafic sain est recalculé
par rapport à maintenant, une tranche d'alertes est ajoutée et les index de plus de
DEMO_KEEP_DAYS jours sont supprimés, pour que la démo reste à jour sans grossir.

Avec --once : la première alimentation seulement, puis fin (copie figée, scripts/demo/snapshot.js).
"""
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

ES = os.environ.get("OCELLANE_ES_URL", "http://elasticsearch:9200").rstrip("/")
REFRESH_HOURS = int(os.environ.get("DEMO_REFRESH_HOURS", "6"))
KEEP_DAYS = int(os.environ.get("DEMO_KEEP_DAYS", "8"))
EVENT_HOURS = 48   # alertes et NetFlow simulés au démarrage
ROOT = Path(__file__).resolve().parents[2]
DAY_RE = re.compile(r"(\d{4}\.\d{2}\.\d{2})")


def es(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(ES + path, data=data, method=method,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def indices(pattern="*"):
    status, body = es("GET", f"/_cat/indices/{pattern}?h=index&format=json")
    return [row["index"] for row in json.loads(body)] if status == 200 else []


def wait_for_es():
    while True:
        try:
            if es("GET", "/_cluster/health?wait_for_status=yellow&timeout=5s")[0] == 200:
                return
        except OSError:
            pass
        print("attente d'Elasticsearch…", flush=True)
        time.sleep(3)


def run(*args):
    subprocess.run([sys.executable, *args], cwd=ROOT, check=True, env={**os.environ, "ES_URL": ES})


def stale_sim_indices(names, today):
    """Index *-sim des jours précédents : ils contiennent la même fenêtre glissante que
    celui du jour, que les simulateurs recréent."""
    return [n for n in names if n.endswith("-sim") and f"-{today}-sim" not in n]


def expired(names, limit):
    """Index datés (…-AAAA.MM.JJ…) antérieurs à `limit` (AAAA.MM.JJ)."""
    out = []
    for n in names:
        m = DAY_RE.search(n)
        if m and m.group(1) < limit:
            out.append(n)
    return out


def baseline():
    today = datetime.now(timezone.utc).strftime("%Y.%m.%d")
    for name in stale_sim_indices(indices("*-sim"), today):
        es("DELETE", f"/{name}")
    run("scripts/demo/sim-perf.py", "7")
    run("scripts/demo/sim-netflow.py", str(EVENT_HOURS))


def events(hours):
    run("simulate-traffic.py", "--hours", str(hours), "--intensity", "medium", "--attack", "--es", ES)
    es("PUT", "/_all/_settings", {"index": {"number_of_replicas": 0}})


def purge():
    limit = (datetime.now(timezone.utc) - timedelta(days=KEEP_DAYS)).strftime("%Y.%m.%d")
    for name in expired(indices(), limit):
        es("DELETE", f"/{name}")
        print("supprimé :", name, flush=True)


def main(argv=None):
    once = "--once" in (sys.argv[1:] if argv is None else argv)
    wait_for_es()
    if indices("zeek-*"):
        print("données déjà présentes : pas de nouvelle initialisation", flush=True)
    else:
        baseline()
        events(EVENT_HOURS)
    if once:
        return
    while True:
        time.sleep(REFRESH_HOURS * 3600)
        baseline()
        events(REFRESH_HOURS)
        purge()


if __name__ == "__main__":
    main()
