# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Nicolas Malok
"""
Preuves d'une alerte : tout ce qui permet de la vérifier, rassemblé en une requête.

À partir d'une alerte (Community ID si le moteur le fournit, sinon la paire
d'adresses et l'heure), on renvoie :
  - le flux Zeek correspondant (conn.log) ;
  - les autres journaux Zeek de la même connexion (DNS, HTTP, TLS, fichiers,
    notices), retrouvés par l'uid Zeek ;
  - les alertes des autres moteurs sur le même flux ;
  - l'activité de la même paire d'hôtes sur ± WINDOW_MIN minutes ;
  - les liens vers les paquets capturés (vue des sessions et PCAP à
    télécharger), si la capture complète est active.
"""

import ipaddress
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode

import config
from ocellane import es_client

WINDOW_MIN = 5
MAX_LOGS = 20
MAX_PAIR_FLOWS = 10

# Champs utiles par type de journal Zeek (le reste reste dans Kibana / Elasticsearch).
_LOG_FIELDS = {
    "dns":    ["query", "qtype_name", "rcode_name", "answers"],
    "http":   ["method", "host", "uri", "status_code", "user_agent"],
    "ssl":    ["server_name", "version", "cipher", "validation_status", "ja3"],
    "files":  ["mime_type", "filename", "total_bytes", "md5", "sha1"],
    "notice": ["note", "msg", "sub"],
    "weird":  ["name", "addl"],
    "smtp":   ["mailfrom", "rcptto", "subject"],
    "ssh":    ["auth_success", "client", "server"],
}


def valid_ip(value):
    try:
        ipaddress.ip_address((value or "").strip())
        return True
    except ValueError:
        return False


def parse_ts(value):
    """Horodatage ISO 8601 (avec ou sans Z) → datetime UTC ; None si illisible."""
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def window(ts, minutes=WINDOW_MIN):
    center = ts or datetime.now(timezone.utc)
    return center - timedelta(minutes=minutes), center + timedelta(minutes=minutes)


def _iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _log_type(src):
    if src.get("log_source"):
        return src["log_source"]
    path = ((src.get("log") or {}).get("file") or {}).get("path") or ""
    name = path.rsplit("/", 1)[-1]
    return name[:-4] if name.endswith(".log") else (name or "zeek")


def _search(index, body):
    r = es_client._es(f"/{index}/_search", body)
    r.raise_for_status()
    return r.json().get("hits", {}).get("hits", [])


def zeek_logs_by_uid(uid):
    """Journaux Zeek (hors conn) de la même connexion. Retourne (logs, erreur)."""
    if not uid:
        return [], None
    body = {
        "size": MAX_LOGS,
        "sort": [{"@timestamp": {"order": "asc"}}],
        "query": {"bool": {
            "should": [{"term": {"uid.keyword": uid}}, {"term": {"uid": uid}}],
            "minimum_should_match": 1,
        }},
    }
    try:
        hits = _search("zeek-*", body)
    except Exception as e:
        return [], str(e)[:120]
    logs = []
    for h in hits:
        src = h.get("_source", {})
        kind = _log_type(src)
        if kind == "conn":
            continue
        fields = {k: src[k] for k in _LOG_FIELDS.get(kind, []) if src.get(k) not in (None, "", [])}
        logs.append({"type": kind, "timestamp": src.get("@timestamp", src.get("ts", "")), "fields": fields})
    return logs, None


def _pair_query(a, b, fields_a, fields_b, since, until):
    """Flux ou alertes entre a et b, dans les deux sens, sur [since, until]."""
    def side(x, y):
        return {"bool": {"filter": [{"term": {fields_a: x}}, {"term": {fields_b: y}}]}}
    return {"bool": {
        "filter": [{"range": {"@timestamp": {"gte": _iso(since), "lte": _iso(until)}}}],
        "should": [side(a, b), side(b, a)],
        "minimum_should_match": 1,
    }}


def pair_activity(a, b, ts):
    """Flux Zeek et alertes entre deux hôtes sur ± WINDOW_MIN minutes autour de ts.
    Retourne (dict, erreur)."""
    since, until = window(ts)
    out = {"since": _iso(since), "until": _iso(until), "flows": [], "flow_count": 0,
           "bytes": 0, "alerts": []}
    try:
        conn = {
            "size": MAX_PAIR_FLOWS,
            "track_total_hits": True,
            "sort": [{"@timestamp": {"order": "asc"}}],
            "query": {"bool": {"filter": [
                es_client._log_src("conn"),
                _pair_query(a, b, "id.orig_h", "id.resp_h", since, until),
            ]}},
            "aggs": {"orig": {"sum": {"field": "orig_bytes"}}, "resp": {"sum": {"field": "resp_bytes"}}},
            "_source": ["@timestamp", "uid", "id", "id.*", "proto", "service", "duration",
                        "orig_bytes", "resp_bytes", "conn_state"],
        }
        r = es_client._es("/zeek-*/_search", conn)
        r.raise_for_status()
        data = r.json()
        hits = data.get("hits", {})
        total = hits.get("total", 0)
        out["flow_count"] = total.get("value", 0) if isinstance(total, dict) else int(total or 0)
        aggs = data.get("aggregations", {}) or {}
        out["bytes"] = int(sum((aggs.get(k, {}) or {}).get("value") or 0 for k in ("orig", "resp")))
        for h in hits.get("hits", []):
            s = h.get("_source", {})
            id_ = es_client.zeek_id(s)
            out["flows"].append({
                "timestamp": s.get("@timestamp", ""), "uid": s.get("uid"),
                "src_ip": id_.get("orig_h"), "src_port": id_.get("orig_p"),
                "dst_ip": id_.get("resp_h"), "dst_port": id_.get("resp_p"),
                "proto": s.get("proto"), "service": s.get("service") or "",
                "bytes": (s.get("orig_bytes") or 0) + (s.get("resp_bytes") or 0),
                "conn_state": s.get("conn_state") or "",
            })

        suri = _pair_query(a, b, "src_ip", "dest_ip", since, until)
        snort = _pair_query(a, b, "src_addr", "dst_addr", since, until)
        alerts_body = {
            "size": 20,
            "sort": [{"@timestamp": {"order": "asc"}}],
            "query": {"bool": {
                "filter": [{"bool": {"should": [{"term": {"event_type": "alert"}},
                                                {"exists": {"field": "rule"}}],
                                     "minimum_should_match": 1}}],
                "should": [suri, snort],
                "minimum_should_match": 1,
            }},
            "_source": ["@timestamp", "timestamp", "src_ip", "dest_ip", "src_addr", "dst_addr",
                        "alert", "msg", "class", "priority", "event_type", "community_id", "file", "yara"],
        }
        out["alerts"] = [es_client._normalize(h) for h in _search(es_client.ALERT_INDICES, alerts_body)]
    except Exception as e:
        return out, str(e)[:120]
    return out, None


def pcap_links(a, b, ts):
    """Liens vers les paquets capturés entre a et b sur ± WINDOW_MIN minutes.
    None si la capture complète n'est pas configurée (profil sans Arkime)."""
    base = (config.OCELLANE_ARKIME_URL or "").rstrip("/")
    if not base or not (valid_ip(a) and valid_ip(b)):
        return None
    since, until = window(ts)
    params = {
        "expression": f"ip == {a} && ip == {b}",
        "startTime": int(since.timestamp()),
        "stopTime": int(until.timestamp()),
        "bounding": "either",
    }
    q = urlencode(params)
    name = f"ocellane-{since.strftime('%Y%m%dT%H%M%S')}.pcap"
    return {"sessions": f"{base}/sessions?{q}", "download": f"{base}/api/sessions/pcap/{name}?{q}",
            "since": _iso(since), "until": _iso(until)}


def incident_pcap_links(src_ips, dst_ips, start, end):
    """Liens vers les paquets d'un incident : sources vers destinations de l'incident,
    de WINDOW_MIN minutes avant la première alerte à WINDOW_MIN minutes après la dernière."""
    base = (config.OCELLANE_ARKIME_URL or "").rstrip("/")
    srcs = [ip for ip in src_ips or [] if valid_ip(ip)]
    dsts = [ip for ip in dst_ips or [] if valid_ip(ip)]
    t0, t1 = parse_ts(start), parse_ts(end)
    if not base or not srcs or not dsts or not t0 or not t1:
        return None
    t0, t1 = min(t0, t1), max(t0, t1)
    since, until = t0 - timedelta(minutes=WINDOW_MIN), t1 + timedelta(minutes=WINDOW_MIN)
    ips = sorted(set(srcs) | set(dsts))
    params = {
        "expression": f"ip == [{','.join(ips)}] && ip.src == [{','.join(srcs)}] && ip.dst == [{','.join(dsts)}]",
        "startTime": int(since.timestamp()),
        "stopTime": int(until.timestamp()),
        "bounding": "either",
    }
    q = urlencode(params)
    name = f"ocellane-incident-{since.strftime('%Y%m%dT%H%M%S')}.pcap"
    return {"sessions": f"{base}/sessions?{q}", "download": f"{base}/api/sessions/pcap/{name}?{q}"}


def gather(community_id=None, src=None, dst=None, ts=None):
    """Toutes les preuves d'une alerte. Seuls les paramètres valides sont utilisés."""
    cid = (community_id or "").strip()[:64] or None
    src = src if valid_ip(src) else None
    dst = dst if valid_ip(dst) else None
    when = parse_ts(ts)
    errors = []

    flow, logs, alerts = None, [], []
    if cid:
        flow, err = es_client.get_zeek_flow_by_community_id(cid)
        errors.append(err)
        alerts, err = es_client.get_alerts_by_community_id(cid)
        errors.append(err)
        if flow:
            logs, err = zeek_logs_by_uid(flow.get("uid"))
            errors.append(err)
            src = src or (flow.get("src_ip") if valid_ip(flow.get("src_ip")) else None)
            dst = dst or (flow.get("dst_ip") if valid_ip(flow.get("dst_ip")) else None)
            when = when or parse_ts(flow.get("timestamp"))

    pair = None
    if src and dst:
        pair, err = pair_activity(src, dst, when)
        errors.append(err)

    return {
        "community_id": cid,
        "src_ip": src,
        "dst_ip": dst,
        "window_min": WINDOW_MIN,
        "zeek_flow": flow,
        "zeek_logs": logs,
        "alerts": alerts,
        "pair": pair,
        "pcap": pcap_links(src, dst, when) if src and dst else None,
        "error": next((e for e in errors if e), None),
    }
