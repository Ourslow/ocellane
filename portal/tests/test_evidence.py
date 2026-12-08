# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Nicolas Malok
"""Preuves d'une alerte : flux, journaux liés, paire d'hôtes, liens vers les paquets."""
import json
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlsplit

import config
from ocellane import es_client, evidence


class _Resp:
    def __init__(self, data):
        self._data = data

    def raise_for_status(self):
        pass

    def json(self):
        return self._data


def _hits(*sources, total=None, aggs=None, index="zeek-2026.12.08"):
    data = {"hits": {"hits": [{"_index": index, "_source": s} for s in sources],
                     "total": {"value": total if total is not None else len(sources)}}}
    if aggs:
        data["aggregations"] = aggs
    return _Resp(data)


CID = "1:abcdEFGH="
CONN = {"@timestamp": "2026-12-08T10:00:00.000Z", "uid": "CxYz1", "proto": "tcp", "service": "http",
        "id": {"orig_h": "192.0.2.10", "orig_p": 51000, "resp_h": "198.51.100.7", "resp_p": 80},
        "orig_bytes": 300, "resp_bytes": 4000, "conn_state": "SF"}


def fake_es(path, body=None, method="post"):
    text = json.dumps(body)
    if "community_id.keyword" in text and path.startswith("/zeek"):
        return _hits(CONN)
    if "community_id.keyword" in text:
        return _hits({"@timestamp": "2026-12-08T10:00:01Z", "src_ip": "192.0.2.10", "dest_ip": "198.51.100.7",
                      "event_type": "alert", "community_id": CID,
                      "alert": {"signature": "Test sig", "category": "x", "severity": 2}},
                     index="suricata-2026.12.08")
    if '"uid.keyword"' in text:
        return _hits(dict(CONN, log_source="conn"),
                     {"@timestamp": "2026-12-08T10:00:00.5Z", "uid": "CxYz1", "log_source": "http",
                      "method": "GET", "host": "example.com", "uri": "/a", "status_code": 200, "secret": "x"})
    if path.startswith("/zeek"):
        return _hits(CONN, total=12, aggs={"orig": {"value": 300.0}, "resp": {"value": 4000.0}})
    return _hits()


def test_gather_with_community_id(monkeypatch):
    monkeypatch.setattr(es_client, "_es", fake_es)
    monkeypatch.setattr(config, "OCELLANE_ARKIME_URL", "")
    d = evidence.gather(community_id=CID)
    assert d["zeek_flow"]["uid"] == "CxYz1"
    assert [log["type"] for log in d["zeek_logs"]] == ["http"]           # conn exclu
    assert d["zeek_logs"][0]["fields"] == {"method": "GET", "host": "example.com", "uri": "/a", "status_code": 200}
    assert d["alerts"][0]["signature"] == "Test sig"
    assert (d["src_ip"], d["dst_ip"]) == ("192.0.2.10", "198.51.100.7")  # repris du flux
    assert d["pair"]["flow_count"] == 12 and d["pair"]["bytes"] == 4300
    assert d["pcap"] is None                                              # pas de capture configurée
    assert d["error"] is None


def test_pcap_links_window(monkeypatch):
    monkeypatch.setattr(config, "OCELLANE_ARKIME_URL", "http://localhost:8005/")
    ts = datetime(2026, 12, 8, 10, 0, tzinfo=timezone.utc)
    links = evidence.pcap_links("192.0.2.10", "198.51.100.7", ts)
    q = parse_qs(urlsplit(links["download"]).query)
    assert urlsplit(links["download"]).path.startswith("/api/sessions/pcap/ocellane-")
    assert q["expression"] == ["ip == 192.0.2.10 && ip == 198.51.100.7"]
    assert int(q["stopTime"][0]) - int(q["startTime"][0]) == 2 * evidence.WINDOW_MIN * 60
    assert links["sessions"].startswith("http://localhost:8005/sessions?")


def test_invalid_ips_are_ignored(monkeypatch):
    monkeypatch.setattr(config, "OCELLANE_ARKIME_URL", "http://localhost:8005")
    assert evidence.pcap_links("192.0.2.10 || ip == 0.0.0.0", "198.51.100.7", None) is None
    d = evidence.gather(src="not-an-ip", dst="198.51.100.7")
    assert d["src_ip"] is None and d["pair"] is None and d["pcap"] is None


def test_parse_ts():
    assert evidence.parse_ts("2026-12-08T10:00:00Z") == datetime(2026, 12, 8, 10, 0, tzinfo=timezone.utc)
    assert evidence.parse_ts("hier") is None


def test_api_evidence_requires_params(logged_in):
    r = logged_in.get("/api/evidence")
    assert r.status_code == 400


def test_api_evidence_pair_only(logged_in, monkeypatch):
    monkeypatch.setattr(es_client, "_es", fake_es)
    r = logged_in.get("/api/evidence?src=192.0.2.10&dst=198.51.100.7&ts=2026-12-08T10:00:00Z")
    assert r.status_code == 200
    d = r.get_json()
    assert d["community_id"] is None and d["pair"]["flow_count"] == 12


def test_api_evidence_login_required(client):
    r = client.get("/api/evidence?src=192.0.2.10&dst=198.51.100.7")
    assert r.status_code in (302, 401)


def test_incident_pcap_links(monkeypatch):
    monkeypatch.setattr(config, "OCELLANE_ARKIME_URL", "http://localhost:8005")
    links = evidence.incident_pcap_links(["192.0.2.10", "bad"], ["198.51.100.7"],
                                         "2026-12-08T10:10:00+00:00", "2026-12-08T10:00:00+00:00")
    q = parse_qs(urlsplit(links["download"]).query)
    assert q["expression"] == ["ip == [192.0.2.10,198.51.100.7] && ip.src == [192.0.2.10] && ip.dst == [198.51.100.7]"]
    assert int(q["stopTime"][0]) - int(q["startTime"][0]) == 10 * 60 + 2 * evidence.WINDOW_MIN * 60
    assert evidence.incident_pcap_links([], ["198.51.100.7"], "2026-12-08T10:00:00Z", "2026-12-08T10:00:00Z") is None
    monkeypatch.setattr(config, "OCELLANE_ARKIME_URL", "")
    assert evidence.incident_pcap_links(["192.0.2.10"], ["198.51.100.7"], "2026-12-08T10:00:00Z",
                                        "2026-12-08T10:00:00Z") is None


def test_incidents_page_has_evidence(logged_in, monkeypatch):
    monkeypatch.setattr(config, "OCELLANE_ARKIME_URL", "http://localhost:8005")
    alert = {"engine": "snort", "timestamp": "2026-12-08T10:00:01+00:00", "src_ip": "192.0.2.10",
             "dest_ip": "198.51.100.7", "signature": "Test", "category": "x", "severity": 2,
             "mitre_tactic": None, "mitre_tech": None, "community_id": None}
    monkeypatch.setattr(es_client, "get_recent_alerts", lambda **k: ([alert], None))
    html = logged_in.get("/incidents").get_data(as_text=True)
    assert 'class="btn-ai-icon evidence-btn"' in html and 'data-src="192.0.2.10"' in html
    assert "PCAP de l&#39;incident" in html or "PCAP de l'incident" in html
    assert 'id="evidenceModal"' in html


def test_zeek_id_flat_and_nested():
    flat = {"id.orig_h": "192.0.2.10", "id.orig_p": 1, "id.resp_h": "198.51.100.7", "id.resp_p": 80}
    nested = {"id": {"orig_h": "192.0.2.10", "orig_p": 1, "resp_h": "198.51.100.7", "resp_p": 80}}
    assert es_client.zeek_id(flat) == es_client.zeek_id(nested) == {
        "orig_h": "192.0.2.10", "orig_p": 1, "resp_h": "198.51.100.7", "resp_p": 80}


def test_flow_with_flat_keys(monkeypatch):
    flat = {k: v for k, v in CONN.items() if k != "id"}
    flat.update({"id.orig_h": "192.0.2.10", "id.orig_p": 51000, "id.resp_h": "198.51.100.7", "id.resp_p": 80})
    monkeypatch.setattr(es_client, "_es", lambda path, body=None, method="post": _hits(flat))
    flow, _ = es_client.get_zeek_flow_by_community_id(CID)
    assert (flow["src_ip"], flow["dst_port"]) == ("192.0.2.10", 80)
