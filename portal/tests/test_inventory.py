# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Nicolas Malok
"""Inventaire passif des équipements et score par hôte."""
import json

from ocellane import es_client, inventory


class _Resp:
    def __init__(self, data):
        self._data = data

    def raise_for_status(self):
        pass

    def json(self):
        return self._data


def _bucket(ip, n, first, last, ports=None):
    b = {"key": ip, "doc_count": n, "min": {"value_as_string": first}, "max": {"value_as_string": last},
         "ob": {"value": 1000.0}, "rb": {"value": 9000.0}}
    if ports is not None:
        b["served"] = {"ports": {"buckets": [{"key": p} for p in ports]}}
    return b


def fake_es(path, body=None, method="post"):
    text = json.dumps(body)
    if path.startswith("/ocellane-beacons"):
        return _Resp({"aggregations": {"src": {"buckets": [{"key": "10.0.0.5", "doc_count": 2}]}}})
    if '"dhcp"' in text:
        return _Resp({"hits": {"hits": [{"_source": {"assigned_addr": "10.0.0.5", "host_name": "poste-compta",
                                                     "mac": "02:00:5e:10:00:05"}}]}})
    if '"software"' in text:
        return _Resp({"hits": {"hits": [{"_source": {"host": "10.0.0.5", "name": "Firefox",
                                                     "unparsed_version": "90.0"}}]}})
    return _Resp({"aggregations": {
        "orig": {"buckets": [_bucket("10.0.0.5", 40, "2026-12-01T08:00:00.000Z", "2026-12-08T09:00:00.000Z"),
                             _bucket("8.8.8.8", 5, "2026-12-01T08:00:00.000Z", "2026-12-08T09:00:00.000Z")]},
        "resp": {"buckets": [_bucket("10.0.0.5", 10, "2026-11-30T08:00:00.000Z", "2026-12-08T10:00:00.000Z",
                                     ports=[3389, 80]),
                             _bucket("10.0.0.9", 3, "2026-12-08T09:00:00.000Z", "2026-12-08T09:30:00.000Z",
                                     ports=[443])]},
    }})


ALERTS = [{"src_ip": "10.0.0.5", "dest_ip": "203.0.113.9", "severity": 1},
          {"src_ip": "203.0.113.9", "dest_ip": "10.0.0.5", "severity": 2}]


def _build(monkeypatch):
    es_client._CACHE.clear()
    monkeypatch.setattr(es_client, "_es", fake_es)
    monkeypatch.setattr(es_client, "get_recent_alerts", lambda **k: (ALERTS, None))
    return inventory.build(hours=168)


def test_build_merges_sources_and_scores(monkeypatch):
    hosts, err = _build(monkeypatch)
    assert err is None
    assert [h["ip"] for h in hosts] == ["10.0.0.5", "10.0.0.9"]          # 8.8.8.8 externe exclu, tri par score
    h = hosts[0]
    assert (h["name"], h["mac"]) == ("poste-compta", "02:00:5e:10:00:05")
    assert h["connections"] == 50 and h["bytes"] == 20000
    assert h["first_seen"].startswith("2026-11-30") and h["last_seen"].startswith("2026-12-08T10")
    assert h["services"] == [3389, 80] and h["service_labels"] == ["RDP", "80"]
    assert h["software"] == ["Firefox 90.0"]
    # 25 (critique source) + 3 (moyenne cible) + 30 (beacon) + 10 (RDP) + 10 (Firefox obsolète)
    assert h["score"] == 78 and h["level"] == "critique"
    assert len(h["reasons"]) == 4
    assert hosts[1]["score"] == 0 and hosts[1]["level"] == "sain"
    assert h["new"] is False                                             # vu depuis le 30/11


def test_score_caps():
    host = {"services": [21, 23, 3389, 445], "software_versions": {}}
    s, reasons = inventory.score(host, {1: 10}, {}, 0)
    assert s == 70                                                       # 50 (plafond alertes) + 20 (plafond services)
    assert inventory.level(s) == ("critique", "danger")
    assert inventory.level(20)[0] == "à surveiller" and inventory.level(0)[0] == "sain"


def test_is_internal():
    assert inventory.is_internal("192.168.1.10") and inventory.is_internal("10.0.0.1")
    assert not inventory.is_internal("8.8.8.8") and not inventory.is_internal("127.0.0.1")
    assert not inventory.is_internal("pas-une-ip")


def test_inventory_page_and_csv(logged_in, monkeypatch):
    _build(monkeypatch)
    html = logged_in.get("/inventory?range=7d").get_data(as_text=True)
    assert "poste-compta" in html and "78 · critique" in html
    r = logged_in.get("/inventory/export.csv?range=7d")
    assert r.status_code == 200 and "text/csv" in r.headers["Content-Type"]
    lines = r.get_data(as_text=True).splitlines()
    assert lines[0].startswith("adresse;nom;mac") and lines[1].startswith("10.0.0.5;poste-compta")


def test_inventory_es_down(logged_in):
    es_client._CACHE.clear()
    r = logged_in.get("/inventory")
    assert r.status_code == 200
