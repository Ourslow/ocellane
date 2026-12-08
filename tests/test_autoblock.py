# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Nicolas Malok
"""AutoBlock : extraction des IP d'une alerte, validation, allowlist, sonde /healthz.

Le module est chargé en DRY_RUN, sans effet de bord au démarrage (ni iptables ni thread)."""
import importlib.util
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture()
def ab(monkeypatch):
    pytest.importorskip("flask")
    monkeypatch.setenv("DRY_RUN", "true")
    monkeypatch.setenv("WEBHOOK_SECRET", "s3cret")
    monkeypatch.setenv("ALLOWLIST", "192.168.1.1, 10.20.0.0/16, pas-une-ip")
    monkeypatch.setenv("AUTOBLOCK_NO_STARTUP", "true")
    monkeypatch.setenv("MAX_BLOCKS_PER_HOUR", "3")
    spec = importlib.util.spec_from_file_location("autoblock_under_test", os.path.join(ROOT, "autoblock", "autoblock.py"))
    mod = importlib.util.module_from_spec(spec)
    sys.modules["autoblock_under_test"] = mod
    spec.loader.exec_module(mod)
    monkeypatch.setattr(mod, "log_event", lambda event: None)   # pas d'appel Elasticsearch
    yield mod
    sys.modules.pop("autoblock_under_test", None)


def _alert(labels=None, annotations=None):
    return {"alerts": [{"labels": labels or {}, "annotations": annotations or {}}]}


def test_ip_in_free_text_is_never_extracted(ab):
    payload = _alert({"alertname": "Pic", "severity": "critical"},
                     {"summary": "Trafic de 203.0.113.9 vers 192.168.10.5", "description": "passerelle 192.168.10.254"})
    assert ab.extract_ips_from_alert(payload) == []


def test_explicit_fields_are_extracted_and_deduplicated(ab):
    payload = _alert({"src_ip": "203.0.113.9", "severity": "critical"}, {"ip": "203.0.113.9", "summary": "scan"})
    assert ab.extract_ips_from_alert(payload) == [("203.0.113.9", "scan", "critical")]


@pytest.mark.parametrize("payload", [
    {"alerts": "x"}, {"alerts": [None, 3, "a"]}, {"alerts": [{"labels": None, "annotations": []}]},
    {"alerts": [{"labels": {"src_ip": 12}}]}, {},
])
def test_malformed_payload_does_not_raise(ab, payload):
    assert ab.extract_ips_from_alert(payload) == []


@pytest.mark.parametrize("ip,ok", [
    ("203.0.113.9", True), ("192.168.10.5", True),
    ("0.0.0.0", False), ("255.255.255.255", False), ("224.0.0.1", False), ("127.0.0.1", False),
    ("169.254.1.1", False), ("010.1.1.1", False), ("1.2.3.4/32", False), ("1.2.3", False),
    ("999.1.1.1", False), ("", False), ("::1", False), ("1.2.3.4; reboot", False),
])
def test_is_valid_ip(ab, ip, ok):
    assert ab.is_valid_ip(ip) is ok


def test_allowlist_accepts_addresses_and_networks(ab):
    assert ab.is_allowlisted("192.168.1.1")
    assert ab.is_allowlisted("10.20.33.44")       # réseau CIDR
    assert ab.is_allowlisted("8.8.8.8")           # défaut
    assert not ab.is_allowlisted("203.0.113.9")
    assert ab._ALLOWLIST_INVALID == ["pas-une-ip"]
    assert ab.block_ip("10.20.33.44", "test", "critical")["reason"] == "allowlist"


def test_block_rate_limit_and_unblock(ab):
    client = ab.app.test_client()
    hdr = {"X-Webhook-Token": "s3cret"}
    for i in range(3):
        assert client.post("/block", json={"ip": f"203.0.113.{i + 1}"}, headers=hdr).get_json()["status"] == "blocked"
    assert client.post("/block", json={"ip": "203.0.113.1"}, headers=hdr).get_json()["status"] == "already_blocked"
    assert client.post("/block", json={"ip": "203.0.113.50"}, headers=hdr).get_json()["status"] == "rate_limited"
    assert client.post("/unblock", json={"ip": "203.0.113.1"}, headers=hdr).get_json()["status"] == "unblocked"
    assert client.post("/block", json={"ip": ["203.0.113.2"]}, headers=hdr).get_json()["reason"] == "invalid_ip"


def test_token_required_but_healthz_is_open_and_hides_ips(ab):
    client = ab.app.test_client()
    assert client.get("/health").status_code == 401
    assert client.post("/webhook/alert", json=_alert({"src_ip": "203.0.113.9"})).status_code == 401
    assert client.get("/health", headers={"X-Webhook-Token": "é"}).status_code == 401   # jeton non ASCII : 401, pas 500
    client.post("/webhook/alert", json=_alert({"src_ip": "203.0.113.9"}), headers={"X-Webhook-Token": "s3cret"})
    body = client.get("/healthz").get_json()
    assert body == {"status": "ok", "dry_run": True, "blocked_count": 1}
    assert "203.0.113.9" in str(client.get("/health", headers={"X-Webhook-Token": "s3cret"}).get_json())


def test_expired_block_is_lifted(ab):
    from datetime import datetime, timedelta, timezone
    ab.block_ip("203.0.113.9", "test", "critical")
    ab.blocked_ips["203.0.113.9"] = datetime.now(timezone.utc) - timedelta(seconds=1)
    with ab.state_lock:
        ab.expire_blocks()
    assert ab.blocked_ips == {}


def test_live_mode_uses_dedicated_chain(ab, monkeypatch):
    calls = []
    monkeypatch.setattr(ab, "DRY_RUN", False)
    monkeypatch.setattr(ab, "_iptables", lambda *a: calls.append(a) or (a[0] != "-C"))
    assert ab.iptables_init() is True
    assert calls == [("-N", ab.IPTABLES_CHAIN), ("-F", ab.IPTABLES_CHAIN),
                     ("-C", "INPUT", "-j", ab.IPTABLES_CHAIN), ("-I", "INPUT", "-j", ab.IPTABLES_CHAIN)]
    calls.clear()
    assert ab.block_ip("203.0.113.9", "test", "critical")["status"] == "blocked"
    assert calls == [("-A", ab.IPTABLES_CHAIN, "-s", "203.0.113.9", "-j", "DROP")]
