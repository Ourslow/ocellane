# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Nicolas Malok
"""
Serveur MCP (docs/mcp.md) : outils en lecture seule, compaction des réponses,
pseudonymisation, limite de débit, et transport HTTP protégé par jeton.
Elasticsearch est simulé (monkeypatch des fonctions d'es_client).
"""
import json

import pytest

from ocellane import es_client, mcp_tools


@pytest.fixture(autouse=True)
def _isolate(monkeypatch, tmp_path):
    monkeypatch.setattr(mcp_tools, "LOG_PATH", str(tmp_path / "mcp.log"))
    monkeypatch.setattr(mcp_tools, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(mcp_tools, "LIMITER", mcp_tools.RateLimiter(0))
    monkeypatch.setattr(mcp_tools, "REDACTOR", mcp_tools.Redactor(False, "k"))
    es_client.cache_clear()


def _alert(sig, sev=2, engine="suricata", src="10.0.0.5", dst="203.0.113.7", ts="2026-12-08T08:00:00Z", cid=None):
    return {"engine": engine, "timestamp": ts, "src_ip": src, "dest_ip": dst, "signature": sig,
            "category": "Attempted Recon", "severity": sev, "mitre_tactic": None, "mitre_tech": None,
            "community_id": cid}


# ------------------------------------------------------------------ #
# Compaction                                                           #
# ------------------------------------------------------------------ #

def test_compact_fits_budget_and_flags_truncation():
    big = {"summary": "s", "items": [{"ip": f"10.0.{i // 256}.{i % 256}", "bytes": i, "note": "x" * 40} for i in range(500)]}
    out = mcp_tools.compact(big, max_bytes=2048)
    assert mcp_tools._size(out) <= 2048
    assert out["truncated"] is True
    assert out["summary"] == "s" and 1 <= len(out["items"]) < 500


def test_compact_prunes_empty_values_and_long_strings():
    out = mcp_tools.compact({"summary": "s", "a": None, "b": "", "c": [], "d": "—", "e": 0, "f": False,
                             "g": "y" * 500, "h": 1.23456})
    assert set(out) == {"summary", "e", "f", "g", "h"}
    assert len(out["g"]) == 158 and out["h"] == 1.23
    assert "truncated" not in out


# ------------------------------------------------------------------ #
# Pseudonymisation                                                     #
# ------------------------------------------------------------------ #

def test_redactor_aliases_private_ips_and_hostnames_only():
    r = mcp_tools.Redactor(True, "secret")
    out = r.redact({"pair": "10.1.2.3 → 8.8.8.8", "netbox": {"dns_name": "srv-paie.lan", "site": "Siège"}})
    alias = out["pair"].split(" ")[0]
    assert alias.startswith("int-") and "10.1.2.3" not in json.dumps(out)
    assert out["pair"].endswith("8.8.8.8")                       # IP publique conservée
    assert out["netbox"]["dns_name"].startswith("hote-") and out["netbox"]["site"] == "Siège"
    assert r.redact({"x": "10.1.2.3"})["x"] == alias              # alias stable
    assert r.unredact(f"voir {alias}") == "voir 10.1.2.3"         # réutilisable en entrée


def test_redaction_applies_to_tool_output_and_input(monkeypatch):
    monkeypatch.setattr(mcp_tools, "REDACTOR", mcp_tools.Redactor(True, "secret"))
    seen = {}

    def fake_ip_events(ip, size=200):
        seen["ip"] = ip
        return [_alert("ET SCAN", src=ip)], {"conns": 12}, None

    monkeypatch.setattr(es_client, "get_ip_events", fake_ip_events)
    alias = mcp_tools.REDACTOR.redact({"v": "192.168.1.20"})["v"]
    out = mcp_tools.investigate_ip(ip=alias)
    assert seen["ip"] == "192.168.1.20"
    assert "192.168.1.20" not in json.dumps(out, ensure_ascii=False)
    assert out["ip"] == alias and out["scope"] == "interne"


# ------------------------------------------------------------------ #
# Limite de débit et journal                                           #
# ------------------------------------------------------------------ #

def test_rate_limit(monkeypatch):
    monkeypatch.setattr(mcp_tools, "LIMITER", mcp_tools.RateLimiter(2))
    monkeypatch.setattr(es_client, "get_alert_timeseries", lambda hours=24, interval="1h": ([], None))
    mcp_tools.alert_timeline(hours=1)
    mcp_tools.alert_timeline(hours=1)
    with pytest.raises(mcp_tools.ToolError, match="limite"):
        mcp_tools.alert_timeline(hours=1)


def test_every_call_is_logged(monkeypatch, tmp_path):
    monkeypatch.setattr(es_client, "get_alert_timeseries", lambda hours=24, interval="1h": ([], None))
    mcp_tools.alert_timeline(hours=3)
    with pytest.raises(mcp_tools.ToolError):
        mcp_tools.investigate_ip(ip="pas-une-ip")
    lines = [json.loads(line) for line in (tmp_path / "mcp.log").read_text().splitlines()]
    assert [(e["tool"], e["ok"]) for e in lines] == [("alert_timeline", True), ("investigate_ip", False)]
    assert lines[0]["args"] == {"hours": 3} and "ms" in lines[0]


# ------------------------------------------------------------------ #
# Outils                                                               #
# ------------------------------------------------------------------ #

def test_search_alerts_groups_by_signature(monkeypatch):
    alerts = ([_alert("ET SCAN Nmap", sev=2, ts=f"2026-12-08T08:{m:02d}:00Z") for m in range(30)]
              + [_alert("ET MALWARE C2", sev=1, engine="snort", src="10.0.0.9")]
              + [_alert("ET MALWARE C2", sev=1, engine="suricata", src="10.0.0.9")])
    captured = {}

    def fake_recent(**kw):
        captured.update(kw)
        return alerts, None

    monkeypatch.setattr(es_client, "get_recent_alerts", fake_recent)
    out = mcp_tools.search_alerts(hours=9999, limit=500, query="MALWARE")
    assert captured["hours"] == mcp_tools.MAX_HOURS and captured["search"] == "MALWARE"
    first, second = out["signatures"]
    assert first["signature"] == "ET MALWARE C2" and first["severity"] == 1
    assert first["engines"] == ["snort", "suricata"] and first["count"] == 2
    assert second["count"] == 30
    assert second["first_seen"] == "2026-12-08T08:00:00Z" and second["last_seen"] == "2026-12-08T08:29:00Z"
    assert out["summary"].startswith("32 alertes")


def test_search_alerts_rejects_unknown_engine():
    with pytest.raises(mcp_tools.ToolError):
        mcp_tools.search_alerts(engine="zeek")


def test_dns_activity_flags_high_entropy_domains(monkeypatch):
    data = {"total": 1000, "rcodes": {"NOERROR": 900, "NXDOMAIN": 100}, "hours": 24,
            "domains": [{"domain": "www.google.com", "count": 400, "nxdomain": 0, "clients": 30},
                        {"domain": "xk2j9qzv7wpl3m.biz", "count": 40, "nxdomain": 38, "clients": 1},
                        {"domain": "microsoft.com", "count": 300, "nxdomain": 0, "clients": 25}],
            "nx_clients": [{"ip": "10.0.0.66", "nxdomain": 80}]}
    monkeypatch.setattr(es_client, "get_dns_activity", lambda hours=24, domain=None: (data, None))
    out = mcp_tools.dns_activity()
    assert [d["domain"] for d in out["high_entropy_domains"]] == ["xk2j9qzv7wpl3m.biz"]
    assert out["high_entropy_domains"][0]["entropy"] > mcp_tools.DGA_ENTROPY
    assert "10 % de NXDOMAIN" in out["summary"]


def test_network_overview_summary(monkeypatch):
    flows = {"source": "netflow", "prev_bytes": 1000, "timeline": [{"t": "a", "bytes": 1500}, {"t": "b", "bytes": 500}],
             "top_src": [{"ip": "10.0.0.1", "bytes": 1500}], "top_dst": [], "top_ports": []}
    stats = {"window": 12, "prev_window": 6, "critical": 2, "medium": 4, "low": 6, "mitre": [["Discovery", 3]]}
    monkeypatch.setattr(es_client, "get_flows_stats", lambda hours=24: (flows, None))
    monkeypatch.setattr(es_client, "get_alert_stats", lambda days=7, hours=24: (stats, None))
    out = mcp_tools.network_overview(hours=6)
    assert "+100 % vs période précédente" in out["summary"] and "12 alertes" in out["summary"]
    assert out["bytes_total"] == 2000 and out["alerts"]["by_severity"]["critical"] == 2


def test_tls_certificates_keeps_only_problems(monkeypatch):
    certs = [
        {"cn": "ok.example", "not_after": "2099-01-01", "self_signed": False, "issuer": "CA"},
        {"cn": "old.example", "not_after": "2020-01-01", "self_signed": False, "issuer": "CA"},
        {"cn": "old.example", "not_after": "2020-01-01", "self_signed": False, "issuer": "CA"},   # doublon
        {"cn": "lab.local", "not_after": "2099-01-01", "self_signed": True, "issuer": "lab.local"},
    ]
    monkeypatch.setattr(es_client, "get_tls_certs", lambda size=50: (certs, None))
    out = mcp_tools.tls_certificates()
    assert [c["cn"] for c in out["certificates"]] == ["old.example", "lab.local"]
    assert out["certificates"][0]["problems"] == ["expiré"]


def test_top_talkers_unknown_hostgroup(monkeypatch):
    monkeypatch.setattr(mcp_tools.nw_hostgroups, "load", lambda: {"Serveurs": {"ranges": []}})
    with pytest.raises(mcp_tools.ToolError, match="Serveurs"):
        mcp_tools.top_talkers(hostgroup="Inconnu")


def test_tools_degrade_gracefully_when_es_is_down():
    """conftest pointe ES sur un port fermé : chaque outil répond quand même,
    avec un champ error, au lieu de lever une exception."""
    for fn, kw in [(mcp_tools.network_overview, {}), (mcp_tools.search_alerts, {}), (mcp_tools.alert_timeline, {}),
                   (mcp_tools.dns_activity, {}), (mcp_tools.tls_certificates, {}), (mcp_tools.list_incidents, {}),
                   (mcp_tools.correlate_flow, {"community_id": "1:abc="}), (mcp_tools.investigate_ip, {"ip": "10.0.0.1"})]:
        out = fn(**kw)
        assert out["summary"] and out.get("error"), fn.__name__
        assert mcp_tools._size(out) <= mcp_tools.MAX_BYTES


def test_sonde_health_reports_down_services():
    out = mcp_tools.sonde_health()
    assert out["status"] == "down" and "Elasticsearch" in out["summary"]


# ------------------------------------------------------------------ #
# Serveur (SDK MCP)                                                    #
# ------------------------------------------------------------------ #

TOKEN = "t" * 40
HEADERS = {"Authorization": f"Bearer {TOKEN}", "Accept": "application/json, text/event-stream",
           "Content-Type": "application/json", "mcp-protocol-version": "2025-11-25"}


@pytest.fixture
def http_client():
    pytest.importorskip("mcp")
    from starlette.testclient import TestClient

    import mcp_server
    app = mcp_server.build_http_app(mcp_server.build_server(), TOKEN)
    with TestClient(app, base_url="http://127.0.0.1:5060") as c:
        yield c


def _rpc(client, method, params=None, rid=1):
    body = {"jsonrpc": "2.0", "id": rid, "method": method}
    if params is not None:
        body["params"] = params
    r = client.post("/mcp", headers=HEADERS, json=body)
    assert r.status_code == 200, r.text
    return r.json()["result"]


def test_http_requires_token(http_client):
    assert http_client.get("/health").json()["tools"] == len(mcp_tools.TOOLS)
    assert http_client.post("/mcp", json={}).status_code == 401
    bad = {**HEADERS, "Authorization": "Bearer nope"}
    assert http_client.post("/mcp", headers=bad, json={}).status_code == 401


def test_http_lists_read_only_tools_and_resources(http_client):
    _rpc(http_client, "initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                                     "clientInfo": {"name": "pytest", "version": "1"}})
    tools = _rpc(http_client, "tools/list", rid=2)["tools"]
    assert {t["name"] for t in tools} == {fn.__name__ for fn in mcp_tools.TOOLS}
    assert all(t["annotations"]["readOnlyHint"] for t in tools)
    hours = next(t for t in tools if t["name"] == "network_overview")["inputSchema"]["properties"]["hours"]
    assert hours["default"] == 24
    uris = {r["uri"] for r in _rpc(http_client, "resources/list", rid=3)["resources"]}
    assert uris == {"ocellane://schema", "ocellane://hostgroups", "ocellane://thresholds"}


def test_http_tool_call_returns_compact_json(http_client, monkeypatch):
    monkeypatch.setattr(es_client, "get_alert_timeseries",
                        lambda hours=24, interval="1h": ([{"t": "08:00", "total": 5, "critical": 1}], None))
    res = _rpc(http_client, "tools/call", {"name": "alert_timeline", "arguments": {"hours": 2}}, rid=4)
    text = res["content"][0]["text"]
    assert not res.get("isError") and "\n" not in text
    assert json.loads(text)["peak"]["total"] == 5
    err = _rpc(http_client, "tools/call", {"name": "investigate_ip", "arguments": {"ip": "x"}}, rid=5)
    assert err["isError"] and "adresse IP invalide" in err["content"][0]["text"]


def test_attack_coverage_tool(monkeypatch):
    from ocellane import attack
    monkeypatch.setattr(attack, "observed", lambda hours=24: ({"T1021.002": 4, "T1046": 1}, None))
    out = mcp_tools.attack_coverage(hours=9999)
    assert out["hours"] == mcp_tools.MAX_HOURS and not out.get("error")
    assert "T1021.002" in out["summary"] and "5 alertes" in out["summary"]
    lateral = next(t for t in out["tactics"] if t["tactic"] == "Lateral Movement")
    assert lateral["alerts"] == 4
    assert mcp_tools._size(out) <= mcp_tools.MAX_BYTES
