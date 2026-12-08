# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Nicolas Malok
"""
Inventaire passif des équipements et score par hôte.

Sans agent ni scan : on liste les adresses internes vues dans le trafic (conn.log
Zeek), avec ce que la sonde sait de chacune :
  - premier et dernier vu, nombre de connexions, volume ;
  - services qu'elle rend (ports sur lesquels elle répond, connexion établie) ;
  - nom et adresse MAC annoncés en DHCP (dhcp.log) ;
  - logiciels identifiés (software.log : User-Agent HTTP, bannières).

Le score (0 à 100, plus haut = plus préoccupant) résume ce qui pose problème,
avec ses raisons en clair : alertes dont l'hôte est la source ou la cible,
beacons détectés, services à risque exposés, logiciels obsolètes.
"""

import ipaddress
from collections import defaultdict
from datetime import datetime, timedelta, timezone

from ocellane import audit, es_client

MAX_HOSTS = 500
NEW_HOURS = 24

# Pondérations du score, plafonnées par famille pour qu'une seule cause ne
# l'emporte pas sur tout le reste.
WEIGHTS = {
    "alert_src": {1: 25, 2: 8, 3: 2},
    "alert_dst": {1: 10, 2: 3, 3: 1},
    "alerts_cap": 50,
    "beacon": 30,
    "risky_service": 10,
    "risky_cap": 20,
    "obsolete_sw": 10,
}
LEVELS = [(50, "critique", "danger"), (20, "à surveiller", "warning"), (0, "sain", "success")]


def is_internal(ip):
    try:
        a = ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        return False
    return a.is_private and not (a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified)


def _agg(index, body):
    r = es_client._es(f"/{index}/_search", body)
    r.raise_for_status()
    return r.json()


def _since(hours):
    return {"range": {"@timestamp": {"gte": f"now-{int(hours)}h"}}}


def _conn_hosts(hours):
    """Hôtes vus côté client et côté serveur dans conn.log."""
    stats = {"min": {"min": {"field": "@timestamp"}}, "max": {"max": {"field": "@timestamp"}},
             "ob": {"sum": {"field": "orig_bytes"}}, "rb": {"sum": {"field": "resp_bytes"}}}
    body = {
        "size": 0,
        "query": {"bool": {"filter": [es_client._log_src("conn"), _since(hours)]}},
        "aggs": {
            "orig": {"terms": {"field": "id.orig_h.keyword", "size": MAX_HOSTS * 2}, "aggs": stats},
            "resp": {"terms": {"field": "id.resp_h.keyword", "size": MAX_HOSTS * 2}, "aggs": {
                **stats,
                "served": {"filter": {"terms": {"conn_state.keyword": ["SF", "S1", "S2", "S3", "RSTO", "RSTR"]}},
                           "aggs": {"ports": {"terms": {"field": "id.resp_p", "size": 8}}}},
            }},
        },
    }
    data = _agg("zeek-*", body).get("aggregations", {})
    hosts = {}
    for side in ("orig", "resp"):
        for b in data.get(side, {}).get("buckets", []):
            ip = b["key"]
            if not is_internal(ip):
                continue
            h = hosts.setdefault(ip, {"ip": ip, "first_seen": None, "last_seen": None, "connections": 0,
                                      "bytes": 0, "services": [], "names": set(), "macs": set(), "software": set()})
            h["connections"] += b.get("doc_count", 0)
            h["bytes"] += int((b.get("ob", {}).get("value") or 0) + (b.get("rb", {}).get("value") or 0))
            for key, pick in (("first_seen", min), ("last_seen", max)):
                v = (b.get("min" if key == "first_seen" else "max") or {}).get("value_as_string")
                if v:
                    h[key] = v if h[key] is None else pick(h[key], v)
            if side == "resp":
                h["services"] = [int(p["key"]) for p in b.get("served", {}).get("ports", {}).get("buckets", [])
                                 if int(p["key"]) > 0]   # 0 = ICMP, pas un service
    return hosts


def _dhcp(hours):
    """Dernier nom et dernière MAC annoncés en DHCP, par adresse attribuée."""
    body = {"size": 1000, "sort": [{"@timestamp": {"order": "desc"}}],
            "query": {"bool": {"filter": [es_client._log_src("dhcp"), _since(hours)]}},
            "_source": ["assigned_addr", "client_addr", "host_name", "client_fqdn", "mac"]}
    out = {}
    for h in _agg("zeek-*", body).get("hits", {}).get("hits", []):
        s = h.get("_source", {})
        ip = s.get("assigned_addr") or s.get("client_addr")
        if ip and ip not in out:
            out[ip] = {"name": s.get("host_name") or s.get("client_fqdn"), "mac": s.get("mac")}
    return out


def _software(hours):
    body = {"size": 1000, "query": {"bool": {"filter": [es_client._log_src("software"), _since(hours)]}},
            "_source": ["host", "name", "unparsed_version"]}
    out = defaultdict(dict)
    for h in _agg("zeek-*", body).get("hits", {}).get("hits", []):
        s = h.get("_source", {})
        if s.get("host") and s.get("name"):
            out[s["host"]][s["name"]] = s.get("unparsed_version") or ""
    return out


def _beacons(hours):
    body = {"size": 0, "query": {"bool": {"filter": [_since(hours)]}},
            "aggs": {"src": {"terms": {"field": "src_ip.keyword", "size": MAX_HOSTS}}}}
    data = _agg("ocellane-beacons-*", body).get("aggregations", {})
    return {b["key"]: b["doc_count"] for b in data.get("src", {}).get("buckets", [])}


def _is_obsolete(name, version):
    ref = audit.SOFTWARE_CURRENT_VERSIONS.get(name)
    mm = audit._parse_major_minor(version or "")
    return bool(ref and mm and mm < ref)


def score(host, alerts_src, alerts_dst, beacons):
    """(score 0-100, raisons) pour un hôte. alerts_* : {sévérité: nombre}."""
    reasons, total = [], 0
    pts = sum(WEIGHTS["alert_src"].get(s, 0) * n for s, n in alerts_src.items())
    pts += sum(WEIGHTS["alert_dst"].get(s, 0) * n for s, n in alerts_dst.items())
    if pts:
        total += min(pts, WEIGHTS["alerts_cap"])
        crit = alerts_src.get(1, 0) + alerts_dst.get(1, 0)
        n = sum(alerts_src.values()) + sum(alerts_dst.values())
        reasons.append(f"{n} alerte(s)" + (f" dont {crit} critique(s)" if crit else "")
                       + (f", source de {sum(alerts_src.values())}" if alerts_src else ""))
    if beacons:
        total += WEIGHTS["beacon"]
        reasons.append(f"{beacons} détection(s) de beacon (communication régulière vers l'extérieur)")
    risky = [f"{audit.RISKY_PORTS[p]} ({p})" for p in host["services"] if p in audit.RISKY_PORTS]
    if risky:
        total += min(len(risky) * WEIGHTS["risky_service"], WEIGHTS["risky_cap"])
        reasons.append("service à risque exposé : " + ", ".join(risky))
    old = [f"{n} {v}".strip() for n, v in host["software_versions"].items() if _is_obsolete(n, v)]
    if old:
        total += WEIGHTS["obsolete_sw"]
        reasons.append("logiciel obsolète : " + ", ".join(old[:3]))
    return min(total, 100), reasons


def level(value):
    for floor, label, color in LEVELS:
        if value >= floor:
            return label, color
    return LEVELS[-1][1], LEVELS[-1][2]


@es_client._ttl_cache(60)
def build(hours=168):
    """Retourne (hôtes triés par score puis volume, erreur|None)."""
    try:
        hosts = _conn_hosts(hours)
    except Exception as e:
        return [], str(e)[:120]
    errors = []
    extras = {}
    for name, fn in (("dhcp", _dhcp), ("software", _software), ("beacons", _beacons)):
        try:
            extras[name] = fn(hours)
        except Exception:
            extras[name] = {}   # journal absent (DHCP non vu, pas de beacons) : pas une erreur
    alerts, err = es_client.get_recent_alerts(size=2000, hours=hours)
    if err:
        errors.append(err)
    a_src, a_dst = defaultdict(lambda: defaultdict(int)), defaultdict(lambda: defaultdict(int))
    for a in alerts:
        sev = a.get("severity", 3)
        a_src[a.get("src_ip")][sev] += 1
        a_dst[a.get("dest_ip")][sev] += 1

    new_since = (datetime.now(timezone.utc) - timedelta(hours=NEW_HOURS)).strftime("%Y-%m-%dT%H:%M:%S")
    out = []
    for ip, h in hosts.items():
        dhcp = extras["dhcp"].get(ip) or {}
        h["name"] = dhcp.get("name")
        h["mac"] = dhcp.get("mac")
        h["software_versions"] = extras["software"].get(ip, {})
        h["software"] = [f"{n} {v}".strip() for n, v in sorted(h["software_versions"].items())]
        h["service_labels"] = [audit.RISKY_PORTS.get(p) or str(p) for p in h["services"]]
        s, reasons = score(h, dict(a_src.get(ip, {})), dict(a_dst.get(ip, {})), extras["beacons"].get(ip, 0))
        h["score"], h["reasons"] = s, reasons
        h["level"], h["level_color"] = level(s)
        h["new"] = bool(hours > NEW_HOURS and h["first_seen"] and h["first_seen"][:19] >= new_since)
        for k in ("names", "macs"):
            h.pop(k, None)
        out.append(h)
    out.sort(key=lambda h: (-h["score"], -h["bytes"]))
    return out[:MAX_HOSTS], (errors[0] if errors else None)


def summary(hosts):
    return {
        "total": len(hosts),
        "critical": sum(1 for h in hosts if h["level"] == "critique"),
        "watch": sum(1 for h in hosts if h["level"] == "à surveiller"),
        "new": sum(1 for h in hosts if h["new"]),
        "named": sum(1 for h in hosts if h["name"]),
    }
