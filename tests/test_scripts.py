# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Nicolas Malok
"""Scripts du dépôt : tout fichier Python compile, update-intel.sh produit des listes valides."""
import os
import py_compile
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {".git", ".venv", "node_modules", "__pycache__"}
PY_FILES = sorted(p for p in ROOT.rglob("*.py") if not SKIP_DIRS & set(p.relative_to(ROOT).parts))


@pytest.mark.parametrize("path", PY_FILES, ids=lambda p: str(p.relative_to(ROOT)))
def test_python_file_compiles(path, tmp_path):
    """Une erreur de syntaxe dans un script lancé par cron ou n8n ne se voit qu'en exploitation
    (ruff E9 ne signale pas, par exemple, un `global` placé après l'usage du nom)."""
    py_compile.compile(str(path), cfile=str(tmp_path / "out.pyc"), doraise=True)


FEODO_QUOTED = '''# abuse.ch Feodo Tracker
"first_seen_utc","dst_ip","dst_port","c2_status","last_online","malware"
"2025-01-10 08:12:13","203.0.113.10","8080","online","2025-05-28","Emotet"
"2025-01-11 08:12:13","203.0.113.11","443","offline","2025-05-28","QakBot"
"2025-01-12 08:12:13","pas-une-ip","443","online","2025-05-28","X"
'''
FEODO_PLAIN = '''first_seen_utc,dst_ip,dst_port,c2_status,last_online,malware
2025-01-10 08:12:13,203.0.113.20,8080,online,2025-05-28,Emotet
'''
URLHAUS = "# en-tête\nhttp://evil.example.com/a.exe\nhttps://Bad.Example.org:8443/x\nhttp://198.51.100.7/p\nhttp://evil.example.com/b\n"


def _run_intel(work, feodo_url, urlhaus_url):
    env = {**os.environ, "FEODO_URL": feodo_url, "URLHAUS_URL": urlhaus_url}
    return subprocess.run(["bash", str(work / "update-intel.sh")], env=env, capture_output=True, text=True, timeout=60)


@pytest.mark.skipif(not (shutil.which("bash") and shutil.which("curl")), reason="bash et curl requis")
@pytest.mark.parametrize("feed,expected", [(FEODO_QUOTED, "203.0.113.10"), (FEODO_PLAIN, "203.0.113.20")])
def test_update_intel_builds_watchlists(tmp_path, feed, expected):
    shutil.copy(ROOT / "update-intel.sh", tmp_path / "update-intel.sh")
    (tmp_path / "feodo.csv").write_text(feed, encoding="utf-8")
    (tmp_path / "urlhaus.txt").write_text(URLHAUS, encoding="utf-8")
    res = _run_intel(tmp_path, f"file://{tmp_path}/feodo.csv", f"file://{tmp_path}/urlhaus.txt")
    assert res.returncode == 0, res.stderr
    ips = (tmp_path / "zeek" / "intel" / "ip_watchlist.dat").read_text(encoding="utf-8").splitlines()
    assert ips[0].startswith("#fields\tindicator\tindicator_type")
    assert [line.split("\t")[0] for line in ips[1:]] == [expected]          # « online » seulement, IP valides
    domains = (tmp_path / "zeek" / "intel" / "domain_watchlist.dat").read_text(encoding="utf-8").splitlines()
    assert [line.split("\t")[0] for line in domains[1:]] == ["bad.example.org", "evil.example.com"]

    # Téléchargement en échec : les listes précédentes sont conservées telles quelles
    res = _run_intel(tmp_path, f"file://{tmp_path}/absent.csv", f"file://{tmp_path}/absent.txt")
    assert res.returncode == 0 and "liste précédente conservée" in res.stdout
    assert (tmp_path / "zeek" / "intel" / "ip_watchlist.dat").read_text(encoding="utf-8").splitlines() == ips


def test_beacon_detections_are_indexed_once_per_day(monkeypatch):
    """Deux passages sur la même fenêtre : mêmes identifiants, donc mise à jour et non doublon."""
    pytest.importorskip("elasticsearch")
    import importlib.util
    spec = importlib.util.spec_from_file_location("beacon_under_test", ROOT / "beacon-detect" / "beacon_detect.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    sent = []
    monkeypatch.setattr(mod.helpers, "bulk", lambda es, actions, **kw: (sent.append(list(actions)) or (len(sent[-1]), [])))
    a = {"detection_type": "beaconing", "src_ip": "10.0.0.5", "dst_ip": "203.0.113.9", "dst_port": 443, "@timestamp": "t1"}
    b = {"detection_type": "dns_tunneling", "src_ip": "10.0.0.5", "query": "x.example.com", "@timestamp": "t1"}
    mod.index_detections(None, [a, b])
    mod.index_detections(None, [{**a, "@timestamp": "t2"}])
    ids = [[act["_id"] for act in batch] for batch in sent]
    assert ids[0][0] == ids[1][0] and ids[0][0] != ids[0][1]
    assert mod.detection_id(a, "2026.01.01") != mod.detection_id(a, "2026.01.02")
