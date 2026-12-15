# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Nicolas Malok
"""Correspondances Yara côté portail : lecture de l'index yara-*, rattachement ATT&CK,
extraction Zeek alignée sur la liste des fichiers suspects (docs/yara.md)."""
import re
from pathlib import Path

from ocellane import es_client

ROOT = Path(__file__).resolve().parents[2]


def test_zeek_extracts_every_suspicious_mime_of_the_portal():
    text = (ROOT / "zeek" / "scripts" / "file-extract.zeek").read_text(encoding="utf-8")
    block = text.split("const mime_types", 1)[1].split("} &redef;", 1)[0]
    mimes = set(re.findall(r'"([^"]+)"', block))
    assert set(es_client._SUSPICIOUS_MIMES) <= mimes
    assert "@load ./scripts/file-extract" in (ROOT / "zeek" / "local.zeek").read_text(encoding="utf-8")


def test_es_client_normalizes_yara_hit():
    src = {"@timestamp": "2026-12-15T10:00:00Z", "event_type": "alert", "src_ip": "203.0.113.50",
           "dest_ip": "192.168.10.20", "community_id": "1:x=",
           "alert": {"signature": "YARA Ocellane_Webshell", "signature_id": 3000005, "severity": 1,
                     "category": "Webshell",
                     "metadata": {"mitre_technique_id": ["T1505.003"], "mitre_tactic_name": ["Persistence"]}},
           "file": {"name": "x.php", "sha256": "b" * 64, "source": "HTTP", "truncated": False},
           "yara": {"rule": "Ocellane_PHP_Webshell_Generic"}}
    a = es_client._normalize({"_index": "yara-2026.12.15", "_source": src})
    assert a["engine"] == "yara" and a["sid"] == 3000005 and a["severity"] == 1
    assert a["file"]["name"] == "x.php" and a["file"]["rule"] == "Ocellane_PHP_Webshell_Generic"
    assert (a["mitre_tactic"], a["mitre_tech"], a["mitre_source"]) == ("Persistence", "T1505.003", "règle")
    assert "yara-*" in es_client.ALERT_INDICES
    assert es_client._rule_id(src, "yara") == 3000005
