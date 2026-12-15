# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Nicolas Malok
"""Rattachement MITRE ATT&CK des alertes (ocellane.attack) et page de couverture."""
import pytest

from ocellane import attack, es_client


# ── Référentiel ───────────────────────────────────────────────────────

def test_catalog_is_consistent():
    names = {t[1] for t in attack.TACTICS}
    assert len(attack.TACTICS) == 14 and len({t[0] for t in attack.TACTICS}) == 14
    for tech, (en, fr, tactic) in attack.TECHNIQUES.items():
        assert tactic in names, tech
        assert en and fr
    keys = [(d[0], d[1]) for d in attack.DETECTIONS]
    assert len(keys) == len(set(keys)), "détection en double"
    for source, key, label, tech, tactic in attack.DETECTIONS:
        assert source in attack.SOURCE_LABELS and label
        assert tech is None or tech in attack.TECHNIQUES, (source, key)
        assert tactic is None or tactic in names
    for tech in set(attack._CLASSTYPES.values()) | {t for _, t in attack._SIGNATURE_PREFIXES}:
        assert tech in attack.TECHNIQUES


@pytest.mark.parametrize("value,expected", [
    ("Command_And_Control", "Command and Control"),
    ("CommandAndControl", "Command and Control"),
    ("lateral movement", "Lateral Movement"),
    ("TA0007", "Discovery"),
    ("ta0043", "Reconnaissance"),
    ("Pas une tactique", None),
    (None, None),
])
def test_tactic_name(value, expected):
    assert attack.tactic_name(value) == expected


def test_technique_url():
    assert attack.technique_url("T1021.002") == "https://attack.mitre.org/techniques/T1021/002/"
    assert attack.technique_url("T1046") == "https://attack.mitre.org/techniques/T1046/"


# ── classify / enrich ─────────────────────────────────────────────────

@pytest.mark.parametrize("alert,expected", [
    # Règle maison Snort : SID seul, ou champ rule gid:sid:rev
    ({"engine": "snort", "sid": 1000002}, ("Credential Access", "T1110.001")),
    ({"engine": "snort", "rule": "1:1000017:2"}, ("Impact", "T1499.001")),
    # Règle maison Suricata sans métadonnées (ancienne version de la règle)
    ({"engine": "suricata", "sid": 2000003}, ("Command and Control", "T1071.004")),
    # Notices Zeek, balises, règles Grafana
    ({"engine": "zeek", "signature": "LateralMovement::Lateral_SMB_Access"}, ("Lateral Movement", "T1021.002")),
    ({"engine": "zeek", "signature": "DNSEntropy::High_Entropy_DNS"}, ("Command and Control", "T1568.002")),
    ({"engine": "zeek", "signature": "PortScan::Port_Scan_Detected"}, ("Discovery", "T1046")),
    ({"engine": "beacon", "signature": "beaconing"}, ("Command and Control", "T1071")),
    ({"engine": "beacon", "detection_type": "dns_tunneling"}, ("Command and Control", "T1071.004")),
    ({"engine": "grafana", "signature": "ocellane-zeek-lateral"}, ("Lateral Movement", "T1021")),
    # Hygiène : hors ATT&CK
    ({"engine": "suricata", "sid": 2000004}, (None, None)),
    ({"engine": "zeek", "signature": "SSL::Certificate_Expired"}, (None, None)),
    # Règles tierces : classtype puis préfixe de signature
    ({"engine": "suricata", "sid": 2010935, "category": "Detection of a Network Scan"}, ("Discovery", "T1046")),
    ({"engine": "snort", "sid": 1, "category": "web-application-attack"}, ("Initial Access", "T1190")),
    ({"engine": "suricata", "sid": 9, "category": "Misc activity", "signature": "ET TOR Known Tor Relay"},
     ("Command and Control", "T1090.003")),
    ({"engine": "suricata", "sid": 9, "category": "Misc activity", "signature": "ET INFO something"}, (None, None)),
    ({}, (None, None)),
])
def test_classify(alert, expected):
    assert attack.classify(alert) == expected


def test_rule_metadata_wins_and_is_normalized():
    a = {"engine": "suricata", "sid": 1000002, "mitre_tactic": "Command_And_Control", "mitre_tech": "T1573"}
    assert attack.classify(a) == ("Command and Control", "T1573")
    # Technique inconnue du référentiel local : conservée, tactique de la règle
    a = {"engine": "suricata", "mitre_tactic": "Execution", "mitre_tech": "T1059.001"}
    assert attack.classify(a) == ("Execution", "T1059.001")
    # Tactique seule dans la règle
    assert attack.classify({"engine": "suricata", "mitre_tactic": "Discovery"}) == ("Discovery", None)


def test_enrich_fields_and_idempotence():
    a = attack.enrich({"engine": "snort", "sid": 1000009})
    assert a["mitre_tactic"] == "Command and Control" and a["mitre_tech"] == "T1571"
    assert a["mitre_tactic_id"] == "TA0011" and a["mitre_tech_name"] == "Non-Standard Port"
    assert a["mitre_source"] == "catalogue"
    a["mitre_tech"] = "modifié"
    assert attack.enrich(a)["mitre_tech"] == "modifié"
    d = attack.enrich({"engine": "suricata", "sid": 5, "category": "Attempted Denial of Service"})
    assert d["mitre_source"] == "déduit" and d["mitre_tech"] == "T1499"
    n = attack.enrich({"engine": "snort", "sid": 7})
    assert n["mitre_tactic"] is None and n["mitre_source"] is None and n["mitre_tactic_id"] is None


def test_es_normalize_enriches_both_engines():
    sur = es_client._normalize({"_index": "suricata-2026.12.15", "_source": {
        "@timestamp": "t", "src_ip": "10.0.0.1", "dest_ip": "10.0.0.2",
        "alert": {"signature_id": 2000002, "signature": "OCELLANE - SSH Brute Force Attempt", "category": "x",
                  "severity": 2, "metadata": {"mitre_tactic_name": ["Credential_Access"],
                                               "mitre_technique_id": ["T1110.001"]}}}})
    assert sur["sid"] == 2000002 and sur["mitre_tactic"] == "Credential Access" and sur["mitre_source"] == "règle"
    snort = es_client._normalize({"_index": "snort-2026.12.15", "_source": {
        "timestamp": "t", "src_addr": "10.0.0.1", "dst_addr": "10.0.0.2", "msg": "OCELLANE - ICMP Ping Sweep",
        "class": "Detection of a Network Scan", "priority": 3, "rule": "1:1000001:5"}})
    assert snort["sid"] == 1000001
    assert (snort["mitre_tactic"], snort["mitre_tech"], snort["mitre_source"]) == ("Discovery", "T1018", "catalogue")


# ── Matrice ───────────────────────────────────────────────────────────

def test_coverage_matrix():
    m = attack.coverage({"T1046": 4, "T1190": 2, "T9999": 1})
    assert [t["id"] for t in m["tactics"]] == [t[0] for t in attack.TACTICS]
    disc = next(t for t in m["tactics"] if t["name"] == "Discovery")
    scan = next(x for x in disc["techniques"] if x["id"] == "T1046")
    assert scan["observed"] == 4 and {d["source"] for d in scan["detections"]} >= {"zeek", "grafana"}
    # Technique vue seulement par une règle tierce : présente, sans détection maison
    ia = next(t for t in m["tactics"] if t["name"] == "Initial Access")
    assert ia["techniques"][0]["id"] == "T1190" and ia["techniques"][0]["detections"] == []
    s = m["summary"]
    assert s["observed_alerts"] == 6 and s["observed_techniques"] == 2
    assert 6 <= s["tactics_covered"] <= s["tactics_total"]
    assert any(d["key"] == "2000004" for d in m["hygiene"])


class _Resp:
    def __init__(self, data):
        self._data = data

    def raise_for_status(self):
        pass

    def json(self):
        return self._data


def test_observed_counts_every_source(monkeypatch):
    def fake_es(path, body=None, method="post"):
        if path.startswith("/suricata-"):
            return _Resp({"aggregations": {"k": {"buckets": [
                {"key": [2000002, "Attempted Administrator Privilege Gain", "OCELLANE - SSH", "T1110.001"], "doc_count": 3},
                {"key": [2010935, "Detection of a Network Scan", "ET SCAN x", ""], "doc_count": 5},
            ]}}})
        if path.startswith("/snort-"):
            return _Resp({"aggregations": {"k": {"buckets": [
                {"key": ["1:1000002:4", "attempted-admin", "OCELLANE - SSH"], "doc_count": 2}]}}})
        if path.startswith("/zeek-"):
            return _Resp({"aggregations": {"k": {"buckets": [
                {"key": "PortScan::Port_Scan_Detected", "doc_count": 1},
                {"key": "SSL::Certificate_Expired", "doc_count": 9}]}}})
        raise ConnectionError("beacons absents")

    monkeypatch.setattr(es_client, "_es", fake_es)
    counts, err = attack.observed(24)
    assert counts == {"T1110.001": 5, "T1046": 6}
    assert "ocellane-beacons" in err


# ── Pages ─────────────────────────────────────────────────────────────

def test_attack_page_and_api(logged_in, monkeypatch):
    monkeypatch.setattr(attack, "observed", lambda hours=24: ({"T1021.002": 3}, None))
    es_client.cache_clear()
    r = logged_in.get("/attack")
    assert r.status_code == 200
    html = r.get_data(as_text=True)
    assert "Mouvement latéral" in html and "T1021.002" in html and "TA0008" in html
    data = logged_in.get("/api/attack/coverage").get_json()
    assert data["summary"]["observed_alerts"] == 3 and data["error"] is None


def test_attack_page_requires_login(client):
    assert client.get("/attack").status_code in (302, 401)
