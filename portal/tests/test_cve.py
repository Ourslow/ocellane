# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Nicolas Malok
"""Références CVE des alertes (ocellane.cve) : lecture des métadonnées EVE, de l'index des
règles et de la signature, index construit depuis des règles, champ `cves` des alertes
normalisées, affichage sur la page Alertes et dans l'export CSV."""
import json

from ocellane import cve, es_client


def test_normalize_and_find_all():
    assert cve.normalize("CVE_2021_41773") == "CVE-2021-41773"
    assert cve.normalize("cve-2024-6387") == "CVE-2024-6387"
    assert cve.normalize("2021-44228") == "CVE-2021-44228"
    assert cve.normalize("T1190") is None and cve.normalize(None) is None
    text = "ET EXPLOIT Apache (CVE-2021-41773) puis CVE-2021-42013, encore CVE-2021-41773"
    assert cve.find_all(text) == ["CVE-2021-41773", "CVE-2021-42013"]
    assert cve.find_all("XCVE-2021-41773 et CVE-2021-417731234") == []


def test_lookup_prefers_rule_metadata_then_index_then_signature():
    alert = {"sid": 2034125, "signature": "ET EXPLOIT foo (CVE-2020-0001)"}
    assert cve.lookup(alert, {"cve": ["CVE_2021_41773"]}, index={}) == (["CVE-2021-41773"], "règle")
    assert cve.lookup(alert, {"cve": "CVE_2021_41773 CVE_2021_42013"}, index={})[0] == \
        ["CVE-2021-41773", "CVE-2021-42013"]
    assert cve.lookup(alert, {}, index={"2034125": ["CVE-2021-42013"]}) == (["CVE-2021-42013"], "index")
    assert cve.lookup(alert, None, index={}) == (["CVE-2020-0001"], "signature")
    assert cve.lookup({"signature": "ET SCAN nmap"}, None, index={}) == ([], None)


def test_enrich_is_idempotent():
    a = cve.enrich({"signature": "x CVE-2021-44228"}, index={})
    assert a["cves"] == ["CVE-2021-44228"] and a["cve_source"] == "signature"
    a["cves"] = ["CVE-1999-0001"]
    assert cve.enrich(a, index={})["cves"] == ["CVE-1999-0001"]


def test_parse_rules_reads_references_and_metadata():
    lines = [
        'alert http any any -> $HOME_NET any (msg:"ET EXPLOIT x"; reference:cve,2021-41773; '
        'metadata: cve CVE_2021_42013, created_at 2021_10_05; sid:2034125; rev:2;)',
        '# alert tcp any any -> any 22 (msg:"commentée"; reference:cve,CVE-2024-6387; sid:2053451; rev:1;)',
        'alert tcp any any -> any any (msg:"sans cve"; reference:url,example.org; sid:1000001; rev:1;)',
        "",
    ]
    assert cve.parse_rules(lines) == {"2034125": ["CVE-2021-41773", "CVE-2021-42013"],
                                      "2053451": ["CVE-2024-6387"]}


def test_load_index_follows_file_changes(tmp_path):
    path = tmp_path / "rules-index.json"
    assert cve.load_index(str(path)) == {}
    path.write_text(json.dumps({"rules": {"1": ["CVE_2021_41773"]}}))
    assert cve.load_index(str(path)) == {"1": ["CVE-2021-41773"]}
    path.write_text("{pas du json")
    import os
    os.utime(path, (1, 1))
    assert cve.load_index(str(path)) == {}


def test_normalized_alerts_carry_cves():
    suri = {"_index": "suricata-2026.12.15", "_source": {
        "@timestamp": "2026-12-15T10:00:00Z", "src_ip": "198.51.100.7", "dest_ip": "10.10.7.15",
        "alert": {"signature": "ET EXPLOIT Apache HTTP Server 2.4.49 Path Traversal", "signature_id": 2034125,
                  "category": "web-application-attack", "severity": 1,
                  "metadata": {"cve": ["CVE_2021_41773"], "mitre_tactic_name": ["Initial Access"],
                               "mitre_technique_id": ["T1190"]}}}}
    a = es_client._normalize(suri)
    assert a["cves"] == ["CVE-2021-41773"] and a["cve_source"] == "règle" and a["mitre_tech"] == "T1190"
    snort = {"_index": "snort-2026.12.15", "_source": {
        "@timestamp": "2026-12-15T10:00:00Z", "src_addr": "198.51.100.7", "dst_addr": "10.10.7.15",
        "msg": "SERVER-WEBAPP log4j attempt CVE-2021-44228", "class": "attempted-admin", "priority": 1,
        "rule": "1:58722:3"}}
    b = es_client._normalize(snort)
    assert b["cves"] == ["CVE-2021-44228"] and b["cve_source"] == "signature"


def test_alerts_page_and_csv_show_cves(logged_in, monkeypatch):
    alert = cve.enrich({"engine": "suricata", "timestamp": "2026-12-15T10:00:00Z", "src_ip": "198.51.100.7",
                        "dest_ip": "10.10.7.15", "signature": "ET EXPLOIT Apache (CVE-2021-41773)",
                        "category": "web-application-attack", "severity": 1, "sid": 2034125,
                        "mitre_tactic": None, "mitre_tech": None, "community_id": None}, index={})
    monkeypatch.setattr(es_client, "get_recent_alerts", lambda *a, **k: ([alert], None))
    html = logged_in.get("/alerts").get_data(as_text=True)
    assert "https://nvd.nist.gov/vuln/detail/CVE-2021-41773" in html and "cve-badge" in html
    csv_text = logged_in.get("/alerts/export.csv").get_data(as_text=True)
    assert csv_text.splitlines()[0].endswith(",cves") and "CVE-2021-41773" in csv_text
