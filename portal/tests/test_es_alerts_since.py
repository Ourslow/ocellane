# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Nicolas Malok
"""es_client.get_alerts_since : lecture incrémentale des alertes (ordre, bornes, champs ajoutés)."""
import requests

from ocellane import es_client


class _Resp:
    def __init__(self, payload):
        self.payload = payload

    def raise_for_status(self):
        return None

    def json(self):
        return self.payload


HITS = {"hits": {"hits": [
    {"_id": "a1", "_index": "suricata-2026.12.15", "_source": {
        "@timestamp": "2026-12-15T09:00:00.000Z", "src_ip": "10.0.0.5", "dest_ip": "203.0.113.9",
        "src_port": 51000, "dest_port": 443, "proto": "TCP", "event_type": "alert",
        "alert": {"signature": "ET TEST", "category": "Trojan", "severity": 1, "signature_id": 2010001}}},
    {"_id": "b2", "_index": "snort-2026.12.15", "_source": {
        "@timestamp": "2026-12-15T09:00:01.000Z", "src_addr": "10.0.0.6", "dst_addr": "198.51.100.1",
        "src_ap": "10.0.0.6:40000", "dst_ap": "198.51.100.1:80", "proto": "TCP", "rule": "1:1000001:2",
        "msg": "Test Snort", "class": "misc", "priority": 2}},
]}}


def test_reads_in_order_with_bounds_and_extra_fields(monkeypatch):
    seen = {}

    def fake(path, body=None, method="post"):
        seen.update(path=path, body=body)
        return _Resp(HITS)
    monkeypatch.setattr(es_client, "_es", fake)
    alerts, err = es_client.get_alerts_since("2026-12-15T08:00:00Z", size=50, until="2026-12-15T09:59:00Z")
    assert err is None
    assert seen["path"] == "/suricata-*,snort-*,yara-*/_search"
    assert seen["body"]["sort"] == [{"@timestamp": {"order": "asc"}}] and seen["body"]["size"] == 50
    assert {"range": {"@timestamp": {"gte": "2026-12-15T08:00:00Z", "lte": "2026-12-15T09:59:00Z"}}} \
        in seen["body"]["query"]["bool"]["filter"]
    sur, sno = alerts
    assert (sur["id"], sur["rule_id"], sur["src_port"], sur["dest_port"], sur["severity"]) == ("a1", 2010001, 51000, 443, 1)
    assert (sno["engine"], sno["id"], sno["rule_id"], sno["src_port"], sno["dest_port"]) == ("snort", "b2", "1000001", 40000, 80)


def test_without_upper_bound_and_when_elasticsearch_is_down(monkeypatch):
    bodies = []
    monkeypatch.setattr(es_client, "_es", lambda path, body=None, method="post": bodies.append(body) or _Resp({}))
    assert es_client.get_alerts_since("2026-12-15T08:00:00Z") == ([], None)
    assert {"range": {"@timestamp": {"gte": "2026-12-15T08:00:00Z"}}} in bodies[0]["query"]["bool"]["filter"]

    def down(*a, **k):
        raise requests.exceptions.ConnectionError()
    monkeypatch.setattr(es_client, "_es", down)
    alerts, err = es_client.get_alerts_since("2026-12-15T08:00:00Z")
    assert alerts == [] and "non joignable" in err
