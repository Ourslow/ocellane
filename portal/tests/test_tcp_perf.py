# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Nicolas Malok
"""Santé TCP : le pourcentage de retransmissions et de zero-windows d'une IP se rapporte à
toutes ses connexions, jamais au seul nombre de connexions en défaut."""
from ocellane import es_client


class _Resp:
    def __init__(self, data):
        self._data = data

    def raise_for_status(self):
        pass

    def json(self):
        return self._data


def test_per_ip_ratios_use_each_ip_total(monkeypatch):
    seen = {}

    def fake_es(path, body=None, method="post"):
        seen["aggs"] = body["aggs"]
        return _Resp({"hits": {"total": {"value": 1000}}, "aggregations": {
            "rtt": {"cnt": {"value": 0}},
            "retrans_ip": {"buckets": [
                {"key": "10.0.0.7", "doc_count": 200, "retrans": {"doc_count": 10}},
                {"key": "10.0.0.8", "doc_count": 40, "retrans": {"doc_count": 8}},
                {"key": "10.0.0.9", "doc_count": 500, "retrans": {"doc_count": 0}},
            ]},
            "zero_win": {"doc_count": 12, "tl": {"buckets": []}},
            "zero_win_ip": {"buckets": [{"key": "10.0.0.7", "doc_count": 200, "zw": {"doc_count": 12}}]},
        }})

    es_client.cache_clear()
    monkeypatch.setattr(es_client, "_es", fake_es)
    data, error = es_client.get_tcp_perf(hours=24)
    es_client.cache_clear()
    assert error is None
    # Le total vient du même bucket que le compteur : pas de 100 % par défaut
    assert seen["aggs"]["retrans_ip"]["terms"]["order"] == {"retrans": "desc"}
    assert data["top_retransmit_ips"] == [
        {"ip": "10.0.0.8", "count": 8, "total": 40, "retransmit_pct": 20.0},
        {"ip": "10.0.0.7", "count": 10, "total": 200, "retransmit_pct": 5.0},
    ]
    assert data["top_zero_window_ips"] == [{"ip": "10.0.0.7", "count": 12, "total": 200, "zero_window_pct": 6.0}]
    assert data["zero_window_pct"] == 1.2
