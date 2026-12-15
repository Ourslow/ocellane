# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Nicolas Malok
"""
Outils MCP de Ocellane (édition Community, lecture seule).

Ce module ne dépend pas du SDK MCP : il contient la logique des outils
(requêtes via es_client, agrégats compacts) et les garde-fous communs
(plafond de taille, pseudonymisation, limite de débit, journal). Le serveur
(`portal/mcp_server.py`) ne fait que les exposer sur stdio ou HTTP.

Principe : un modèle ne voit jamais de logs bruts. Chaque outil renvoie un
dict qui commence par `summary` (une phrase chiffrée), puis des agrégats
bornés ; la réponse sérialisée tient sous MCP_MAX_BYTES (4 Ko par défaut).
"""

import functools
import hashlib
import hmac
import ipaddress
import json
import math
import os
import re
import threading
import time
from collections import Counter, deque
from datetime import datetime, timezone

import config
from ocellane import attack as nw_attack
from ocellane import es_client
from ocellane import health as nw_health
from ocellane import hostgroups as nw_hostgroups
from ocellane import incidents as nw_incidents
from ocellane import netbox as nw_netbox
from ocellane import thresholds as nw_thresholds

# ------------------------------------------------------------------ #
# Réglages (.env)                                                      #
# ------------------------------------------------------------------ #

MAX_BYTES  = int(os.getenv("MCP_MAX_BYTES", "4096"))
RATE_LIMIT = int(os.getenv("MCP_RATE_LIMIT", "120"))          # appels par minute
REDACT     = os.getenv("MCP_REDACT", "off").strip().lower()   # off | internal
MAX_HOURS  = 168                                              # 7 jours
MAX_LIMIT  = 50

DATA_DIR     = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")
LOG_PATH     = os.path.join(DATA_DIR, "mcp.log")
DGA_ENTROPY  = 3.5   # même seuil que l'alerte « DNS suspect » des dashboards


class ToolError(Exception):
    """Erreur présentée telle quelle au modèle (paramètre invalide, limite atteinte)."""


def _clamp(value, lo, hi, default):
    try:
        v = int(value)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, v))


def _fmt_bytes(n):
    n = float(n or 0)
    for unit in ("o", "Ko", "Mo", "Go", "To"):
        if n < 1024 or unit == "To":
            return f"{n:.0f} {unit}" if unit == "o" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} To"


def _trend(cur, prev):
    if not prev:
        return None
    return round((cur - prev) * 100.0 / prev)


# ------------------------------------------------------------------ #
# Compaction : réponse ≤ MAX_BYTES                                     #
# ------------------------------------------------------------------ #

_EMPTY = (None, "", "—", "-", [], {})


def _prune(obj):
    """Retire les valeurs vides, arrondit les flottants, tronque les longues chaînes."""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            v = _prune(v)
            if not isinstance(v, bool) and v in _EMPTY:
                continue
            out[k] = v
        return out
    if isinstance(obj, (list, tuple)):
        return [_prune(v) for v in obj]
    if isinstance(obj, float):
        return None if math.isnan(obj) else round(obj, 2)
    if isinstance(obj, str) and len(obj) > 160:
        return obj[:157] + "…"
    return obj


def _size(obj):
    return len(json.dumps(obj, ensure_ascii=False, separators=(",", ":"), default=str).encode())


def _largest_list(obj, path=()):
    """(taille, chemin) de la plus grosse liste réductible (≥ 2 éléments)."""
    best = (0, None)
    items = obj.items() if isinstance(obj, dict) else enumerate(obj) if isinstance(obj, list) else ()
    for k, v in items:
        if isinstance(v, list) and len(v) >= 2:
            s = _size(v)
            if s > best[0]:
                best = (s, path + (k,))
        if isinstance(v, (dict, list)):
            sub = _largest_list(v, path + (k,))
            if sub[0] > best[0]:
                best = sub
    return best


def compact(result, max_bytes=None):
    """Élague puis réduit de moitié la plus grosse liste jusqu'à tenir dans max_bytes."""
    max_bytes = max_bytes or MAX_BYTES
    out = _prune(result)
    truncated = False
    while _size(out) > max_bytes:
        _, path = _largest_list(out)
        if path is None:
            return {"summary": out.get("summary", ""), "truncated": True,
                    "note": "réponse trop volumineuse : préciser les filtres (fenêtre, IP, limite)"}
        parent = out
        for k in path[:-1]:
            parent = parent[k]
        lst = parent[path[-1]]
        parent[path[-1]] = lst[: max(1, len(lst) // 2)]
        truncated = True
    if truncated:
        out["truncated"] = True
    return out


# ------------------------------------------------------------------ #
# Pseudonymisation (MCP_REDACT=internal)                               #
# ------------------------------------------------------------------ #

_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_ALIAS = re.compile(r"\b(?:int|hote)-[0-9a-f]{6}\b")
_HOST_KEYS = {"dns_name", "device", "hostname", "interface", "host"}


class Redactor:
    """Remplace les IP internes et les noms d'hôtes par des alias stables
    (HMAC du secret de l'installation) ; garde la table inverse en mémoire pour
    que le modèle puisse rappeler un outil avec un alias (« investigate_ip int-3fa2c1 »)."""

    def __init__(self, enabled, secret):
        self.enabled = enabled
        self._key = (secret or "ocellane").encode()
        self._reverse = {}
        self._lock = threading.Lock()

    def _alias(self, prefix, value):
        digest = hmac.new(self._key, value.encode(), hashlib.sha256).hexdigest()[:6]
        alias = f"{prefix}-{digest}"
        with self._lock:
            self._reverse[alias] = value
        return alias

    def _ip(self, m):
        raw = m.group(0)
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            return raw
        return self._alias("int", raw) if ip.is_private else raw

    def _walk(self, obj, key=None):
        if isinstance(obj, dict):
            return {k: self._walk(v, k) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self._walk(v, key) for v in obj]
        if isinstance(obj, str):
            if key in _HOST_KEYS and obj:
                return self._alias("hote", obj)
            return _IPV4.sub(self._ip, obj)
        return obj

    def redact(self, obj):
        return self._walk(obj) if self.enabled else obj

    def unredact(self, value):
        if not (self.enabled and isinstance(value, str)):
            return value
        return _ALIAS.sub(lambda m: self._reverse.get(m.group(0), m.group(0)), value)


REDACTOR = Redactor(REDACT == "internal", os.getenv("MCP_TOKEN") or config.FLASK_SECRET_KEY)


# ------------------------------------------------------------------ #
# Limite de débit + journal                                            #
# ------------------------------------------------------------------ #

class RateLimiter:
    def __init__(self, per_minute):
        self.per_minute = per_minute
        self._calls = deque()
        self._lock = threading.Lock()

    def check(self):
        if self.per_minute <= 0:
            return
        now = time.monotonic()
        with self._lock:
            while self._calls and now - self._calls[0] > 60:
                self._calls.popleft()
            if len(self._calls) >= self.per_minute:
                raise ToolError(f"limite de {self.per_minute} appels par minute atteinte (MCP_RATE_LIMIT) : réessayer dans une minute")
            self._calls.append(now)


LIMITER = RateLimiter(RATE_LIMIT)
_LOG_LOCK = threading.Lock()


def _log(entry):
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        line = json.dumps(entry, ensure_ascii=False, default=str)
        with _LOG_LOCK, open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass


def guarded(fn):
    """Enveloppe commune des outils : limite de débit, alias → valeurs réelles en
    entrée, pseudonymisation + compaction en sortie, une ligne de journal par appel."""
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        t0 = time.monotonic()
        entry = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                 "tool": fn.__name__, "args": kwargs}
        try:
            LIMITER.check()
            kwargs = {k: REDACTOR.unredact(v) for k, v in kwargs.items()}
            out = compact(REDACTOR.redact(fn(*args, **kwargs)))
            entry.update(ok=True, bytes=_size(out))
            return out
        except ToolError as e:
            entry.update(ok=False, error=str(e))
            raise
        except Exception as e:
            entry.update(ok=False, error=str(e)[:200])
            raise ToolError(f"erreur interne de l'outil {fn.__name__} : {str(e)[:120]}") from e
        finally:
            entry["ms"] = round((time.monotonic() - t0) * 1000)
            _log(entry)
    return wrapper


# ------------------------------------------------------------------ #
# Aides                                                                #
# ------------------------------------------------------------------ #

def _group_alerts(alerts, limit):
    """Regroupe des alertes normalisées par signature : nombre, moteurs,
    sévérité max, première/dernière vue, couples d'IP les plus fréquents."""
    groups = {}
    for a in alerts:
        sig = a.get("signature") or "—"
        g = groups.setdefault(sig, {"signature": sig, "count": 0, "severity": 3, "engines": set(),
                                    "category": a.get("category"),
                                    "mitre": " · ".join(x for x in (a.get("mitre_tactic"), a.get("mitre_tech")) if x) or None,
                                    "first_seen": a.get("timestamp"), "last_seen": a.get("timestamp"),
                                    "_pairs": Counter(), "community_id": a.get("community_id")})
        g["count"] += 1
        g["severity"] = min(g["severity"], int(a.get("severity") or 3))
        g["engines"].add(a.get("engine"))
        ts = a.get("timestamp") or ""
        if ts and (not g["first_seen"] or ts < g["first_seen"]):
            g["first_seen"] = ts
        if ts and (not g["last_seen"] or ts > g["last_seen"]):
            g["last_seen"] = ts
        g["_pairs"][f"{a.get('src_ip')} → {a.get('dest_ip')}"] += 1
        g["community_id"] = g["community_id"] or a.get("community_id")
    out = []
    for g in groups.values():
        g["engines"] = sorted(e for e in g["engines"] if e)
        g["top_pairs"] = [p for p, _ in g.pop("_pairs").most_common(3)]
        out.append(g)
    out.sort(key=lambda g: (g["severity"], -g["count"]))
    return out[:limit]


def _check_ip(ip):
    try:
        return str(ipaddress.ip_address((ip or "").strip()))
    except ValueError:
        raise ToolError(f"adresse IP invalide : {ip!r}")


def _entropy(label):
    if not label:
        return 0.0
    counts = Counter(label)
    n = len(label)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def _dga_label(domain):
    """Label le plus long hors TLD : c'est là qu'un DGA met son aléa."""
    parts = [p for p in domain.lower().strip(".").split(".") if p]
    if len(parts) > 1:
        parts = parts[:-1]
    return max(parts, key=len) if parts else ""


# ------------------------------------------------------------------ #
# Outils                                                               #
# ------------------------------------------------------------------ #

@guarded
def network_overview(hours: int = 24) -> dict:
    """Vue d'ensemble du réseau sur les dernières heures : volume et tendance,
    principaux émetteurs, destinations et ports, alertes IDS par sévérité.
    Point de départ conseillé de toute investigation."""
    hours = _clamp(hours, 1, MAX_HOURS, 24)
    flows, err_f = es_client.get_flows_stats(hours=hours)
    stats, err_a = es_client.get_alert_stats(days=1, hours=hours)
    total = sum(p.get("bytes", 0) for p in flows.get("timeline", []))
    trend = _trend(total, flows.get("prev_bytes", 0))
    window, prev = stats.get("window", 0), stats.get("prev_window", 0)
    summary = (f"{hours} h : {_fmt_bytes(total)} échangés"
               + (f" ({trend:+d} % vs période précédente)" if trend is not None else "")
               + f", {window} alertes IDS"
               + (f" ({_trend(window, prev):+d} %)" if prev else "")
               + f", dont {stats.get('critical', 0)} critiques sur la fenêtre étendue.")
    return {
        "summary": summary,
        "hours": hours,
        "flow_source": flows.get("source"),
        "bytes_total": total,
        "bytes_trend_pct": trend,
        "top_sources": flows.get("top_src", [])[:5],
        "top_destinations": flows.get("top_dst", [])[:5],
        "top_ports": flows.get("top_ports", [])[:5],
        "alerts": {"window": window, "previous_window": prev,
                   "by_severity": {"critical": stats.get("critical", 0), "medium": stats.get("medium", 0),
                                   "low": stats.get("low", 0)},
                   "top_mitre_tactics": stats.get("mitre", [])},
        "error": err_f or err_a,
    }


@guarded
def top_talkers(hours: int = 24, limit: int = 10, hostgroup: str | None = None) -> dict:
    """Équipements qui échangent le plus d'octets (Zeek conn.log), éventuellement
    restreints à un groupe d'hôtes (voir la ressource ocellane://hostgroups)."""
    hours = _clamp(hours, 1, MAX_HOURS, 24)
    limit = _clamp(limit, 1, MAX_LIMIT, 10)
    ranges = None
    if hostgroup:
        groups = nw_hostgroups.load()
        if hostgroup not in groups:
            raise ToolError(f"groupe d'hôtes inconnu : {hostgroup!r} ; groupes : {', '.join(sorted(groups)) or 'aucun'}")
        ranges = nw_hostgroups.resolve_ranges(hostgroup, groups)
    talkers, err = es_client.get_top_talkers(size=limit, ip_ranges=ranges, hours=hours)
    talkers = talkers[:limit]
    top = talkers[0] if talkers else None
    summary = (f"{len(talkers)} équipements sur {hours} h"
               + (f" dans le groupe {hostgroup}" if hostgroup else "")
               + (f" ; le premier, {top.get('ip')}, a échangé {_fmt_bytes(top.get('bytes'))}." if top else "."))
    return {"summary": summary, "hours": hours, "hostgroup": hostgroup, "talkers": talkers, "error": err}


@guarded
def search_alerts(hours: int = 24, severity: int | None = None, engine: str | None = None,
                  query: str | None = None, limit: int = 20) -> dict:
    """Alertes IDS (Suricata + Snort) regroupées par signature : nombre, moteurs,
    sévérité (1 critique, 2 moyenne, 3 faible), première et dernière occurrence,
    couples d'IP les plus fréquents. `query` filtre sur signature, catégorie,
    IP ou technique MITRE ; `engine` vaut suricata ou snort."""
    hours = _clamp(hours, 1, MAX_HOURS, 24)
    limit = _clamp(limit, 1, MAX_LIMIT, 20)
    if severity is not None:
        severity = _clamp(severity, 1, 3, None)
    if engine not in (None, "suricata", "snort"):
        raise ToolError("engine doit valoir suricata, snort ou être omis")
    alerts, err = es_client.get_recent_alerts(size=500, engine=engine, severity=severity, search=query, hours=hours)
    groups = _group_alerts(alerts, limit)
    crit = sum(1 for a in alerts if a.get("severity") == 1)
    summary = (f"{len(alerts)} alertes sur {hours} h ({crit} critiques), "
               f"{len(groups)} signatures affichées sur {len(set(a.get('signature') for a in alerts))}.")
    if len(alerts) >= 500:
        summary += " Échantillon limité aux 500 plus récentes : affiner la fenêtre ou le filtre."
    return {"summary": summary, "hours": hours, "alert_count": len(alerts), "signatures": groups, "error": err}


@guarded
def alert_timeline(hours: int = 24) -> dict:
    """Évolution du nombre d'alertes (total et critiques) dans le temps, pour
    repérer un pic et son heure. Au plus une trentaine de points."""
    hours = _clamp(hours, 1, MAX_HOURS, 24)
    interval = "1h" if hours <= 24 else "3h" if hours <= 72 else "6h"
    series, err = es_client.get_alert_timeseries(hours=hours, interval=interval)
    peak = max(series, key=lambda p: p.get("total", 0), default=None)
    total = sum(p.get("total", 0) for p in series)
    summary = f"{total} alertes sur {hours} h par tranches de {interval}"
    if peak and peak.get("total"):
        summary += f" ; pic de {peak['total']} à {peak.get('t')}."
    else:
        summary += "."
    return {"summary": summary, "interval": interval, "series": series, "peak": peak, "error": err}


@guarded
def investigate_ip(ip: str) -> dict:
    """Fiche d'une adresse IP : alertes qui la concernent (regroupées), activité
    Zeek, groupes d'hôtes auxquels elle appartient et contexte NetBox (si
    configuré). Accepte un alias int-xxxxxx quand la pseudonymisation est active."""
    ip = _check_ip(ip)
    alerts, conn_stats, err = es_client.get_ip_events(ip, size=200)
    groups = nw_hostgroups.load()
    member_of = [name for name in groups
                 if nw_hostgroups.ip_in_ranges(ip, nw_hostgroups.resolve_ranges(name, groups))]
    netbox_ctx, nb_err = nw_netbox.lookup_ip(ip) if nw_netbox.configured() else (None, None)
    sigs = _group_alerts(alerts, 10)
    crit = sum(1 for a in alerts if a.get("severity") == 1)
    summary = (f"{ip} : {len(alerts)} alertes ({crit} critiques, {len(sigs)} signatures)"
               + (f", membre de {', '.join(member_of)}" if member_of else ", dans aucun groupe d'hôtes")
               + ".")
    return {
        "summary": summary,
        "ip": ip,
        "scope": "interne" if ipaddress.ip_address(ip).is_private else "externe",
        "hostgroups": member_of,
        "netbox": netbox_ctx,
        "alerts": sigs,
        "zeek": conn_stats,
        "error": err or nb_err,
    }


@guarded
def correlate_flow(community_id: str) -> dict:
    """Croise un flux par son Community ID : ce qu'en a vu Zeek (volumes, état,
    service) et les alertes Suricata / Snort sur ce même flux."""
    cid = (community_id or "").strip()
    if not cid or len(cid) > 64:
        raise ToolError("community_id manquant ou invalide (format 1:xxxx…)")
    flow, err_f = es_client.get_zeek_flow_by_community_id(cid)
    alerts, err_a = es_client.get_alerts_by_community_id(cid)
    engines = sorted({a.get("engine") for a in alerts if a.get("engine")})
    if flow:
        summary = (f"Flux {flow.get('src_ip')}:{flow.get('src_port')} → {flow.get('dst_ip')}:{flow.get('dst_port')} "
                   f"({flow.get('proto')}/{flow.get('service')}, état {flow.get('conn_state')}), "
                   f"{len(alerts)} alertes" + (f" ({', '.join(engines)})" if engines else "") + ".")
    else:
        summary = f"Aucun flux Zeek pour ce Community ID ; {len(alerts)} alertes IDS."
    return {"summary": summary, "community_id": cid, "zeek_flow": flow,
            "alerts": _group_alerts(alerts, 10), "engines": engines, "error": err_f or err_a}


@guarded
def dns_activity(hours: int = 24, domain: str | None = None, limit: int = 15) -> dict:
    """Activité DNS : domaines les plus demandés, taux de NXDOMAIN, clients qui
    accumulent les NXDOMAIN et domaines à forte entropie (indice de DGA,
    seuil 3,5). `domain` filtre sur une partie du nom."""
    hours = _clamp(hours, 1, MAX_HOURS, 24)
    limit = _clamp(limit, 1, MAX_LIMIT, 15)
    data, err = es_client.get_dns_activity(hours=hours, domain=(domain or "").strip() or None)
    domains = data.get("domains", [])
    suspicious = []
    for d in domains:
        label = _dga_label(d["domain"])
        ent = _entropy(label)
        if len(label) >= 8 and ent > DGA_ENTROPY:
            suspicious.append({**d, "entropy": round(ent, 2)})
    suspicious.sort(key=lambda d: (-d["entropy"], -d["count"]))
    total = data.get("total", 0)
    nx = data.get("rcodes", {}).get("NXDOMAIN", 0)
    summary = (f"{total} requêtes DNS sur {hours} h, {round(nx * 100 / total) if total else 0} % de NXDOMAIN, "
               f"{len(suspicious)} domaines à forte entropie parmi les {len(domains)} plus demandés.")
    return {"summary": summary, "hours": hours, "rcodes": data.get("rcodes"),
            "top_domains": domains[:limit], "high_entropy_domains": suspicious[:10],
            "top_nxdomain_clients": data.get("nx_clients"), "error": err}


@guarded
def tls_certificates(expiring_days: int = 30, limit: int = 20) -> dict:
    """Certificats TLS vus sur le réseau (Zeek x509.log) qui posent problème :
    expirés, expirant sous `expiring_days` jours, ou auto-signés."""
    expiring_days = _clamp(expiring_days, 1, 365, 30)
    limit = _clamp(limit, 1, MAX_LIMIT, 20)
    certs, err = es_client.get_tls_certs(size=200)
    today = datetime.now(timezone.utc).date()
    seen, issues = set(), []
    for c in certs:
        key = (c.get("cn"), c.get("not_after"))
        if key in seen:
            continue
        seen.add(key)
        days_left = None
        if c.get("not_after"):
            try:
                days_left = (datetime.strptime(c["not_after"], "%Y-%m-%d").date() - today).days
            except ValueError:
                pass
        problems = []
        if days_left is not None and days_left < 0:
            problems.append("expiré")
        elif days_left is not None and days_left <= expiring_days:
            problems.append(f"expire dans {days_left} j")
        if c.get("self_signed"):
            problems.append("auto-signé")
        if problems:
            issues.append({"cn": c.get("cn"), "issuer": c.get("issuer"), "not_after": c.get("not_after"),
                           "days_left": days_left, "key": f"{c.get('key_type')} {c.get('key_length') or ''}".strip(),
                           "problems": problems})
    issues.sort(key=lambda c: (c["days_left"] if c["days_left"] is not None else 10**6))
    expired = sum(1 for c in issues if "expiré" in c["problems"])
    summary = (f"{len(seen)} certificats distincts vus, {len(issues)} à traiter "
               f"({expired} expirés, seuil d'expiration {expiring_days} j).")
    return {"summary": summary, "certificates": issues[:limit], "error": err}


@guarded
def app_performance(ip: str | None = None, hours: int = 24) -> dict:
    """Performance applicative : temps de réponse HTTP / DNS / TLS (p50, p95,
    p99 en ms) et santé TCP (RTT, retransmissions, fenêtres nulles), pour tout
    le réseau ou un équipement. Aide à trancher entre lenteur réseau et serveur."""
    hours = _clamp(hours, 1, MAX_HOURS, 24)
    ip = _check_ip(ip) if ip else None
    art, err_a = es_client.get_art_stats(ip=ip, hours=hours)
    tcp, err_t = es_client.get_tcp_perf(ip=ip, hours=hours)
    parts = []
    for svc in ("http", "dns", "tls"):
        p95 = (art.get(svc) or {}).get("p95")
        if p95 is not None:
            parts.append(f"{svc.upper()} p95 {p95} ms")
    if tcp.get("avg_rtt_ms") is not None:
        parts.append(f"RTT TCP moyen {tcp['avg_rtt_ms']} ms")
    if tcp.get("zero_window_pct"):
        parts.append(f"{tcp['zero_window_pct']} % de fenêtres nulles")
    summary = (f"{ip or 'Réseau'} sur {hours} h : " + (", ".join(parts) if parts else "aucune mesure disponible") + ".")
    return {"summary": summary, "ip": ip, "hours": hours, "response_times_ms": art, "tcp": tcp,
            "error": err_a or err_t}


@guarded
def sla_status(days: int = 7) -> dict:
    """Respect des SLA (temps de réponse HTTP, RTT DNS, RTT TCP) sur `days`
    jours, en heures ouvrées et hors heures ouvrées, avec les cibles configurées."""
    days = _clamp(days, 1, 30, 7)
    data, err = es_client.get_sla_stats(days=days)

    def _by_name(key):
        return {e["name"]: e.get("compliance_pct") for e in (data.get(key) or {}).get("slas", [])}

    biz, off = _by_name("business_hours"), _by_name("off_hours")
    slas = [{"name": e["name"], "target_ms": e.get("target_ms"), "target_pct": e.get("target_pct"),
             "compliance_pct": e.get("compliance_pct"), "status": e.get("status"),
             "business_hours_pct": biz.get(e["name"]), "off_hours_pct": off.get(e["name"]),
             "measured_hours": e.get("buckets_total")}
            for e in data.get("slas", [])]
    breached = [f"{s['name']} ({s['compliance_pct']} % < {s['target_pct']} %)"
                for s in slas if s["status"] in ("warn", "crit") and s.get("measured_hours")]
    summary = (f"SLA sur {days} j : {len(slas)} indicateurs"
               + (f", hors cible : {', '.join(breached)}." if breached else ", tous dans la cible ou sans données."))
    return {"summary": summary, "days": days, "slas": slas, "error": err}


@guarded
def list_incidents(hours: int = 24, limit: int = 10) -> dict:
    """Incidents (alertes regroupées par rafales de 5 min) : sévérité, moteurs,
    IP impliquées, signature principale, statut et étapes de kill chain."""
    hours = _clamp(hours, 1, MAX_HOURS, 24)
    limit = _clamp(limit, 1, MAX_LIMIT, 10)
    alerts, err = es_client.get_recent_alerts(size=500, hours=hours)
    incidents = nw_incidents.build_incidents(alerts, window_minutes=5)
    keep = ("start", "end", "count", "critical", "medium", "low", "max_severity", "engines",
            "src_ips", "dest_ips", "top_signature", "status", "kill_chain")
    slim = [{k: inc.get(k) for k in keep} for inc in incidents]
    slim.sort(key=lambda i: i["max_severity"])   # stable : à sévérité égale, le plus récent d'abord
    open_ = sum(1 for i in incidents if i.get("status") != "clôturé")
    summary = f"{len(incidents)} incidents sur {hours} h, {open_} nouveaux ou en cours."
    return {"summary": summary, "hours": hours, "incidents": slim[:limit], "error": err}


@guarded
def sonde_health() -> dict:
    """État de la sonde elle-même : Elasticsearch, Grafana, Prometheus,
    AutoBlock, Ollama et services complémentaires configurés."""
    services, global_status = nw_health.check_all(
        es_url=config.OCELLANE_ES_URL,
        grafana_url=config.OCELLANE_GRAFANA_URL,
        prometheus_url=config.OCELLANE_PROMETHEUS_URL,
        autoblock_url=config.OCELLANE_AUTOBLOCK_URL,
        ollama_url=config.OLLAMA_URL,
        extra=nw_health.extra_checks(
            blackbox_url=config.OCELLANE_BLACKBOX_URL,
            kibana_url=config.OCELLANE_KIBANA_URL,
            ntopng_url=config.OCELLANE_NTOPNG_URL,
            arkime_url=config.OCELLANE_ARKIME_URL,
            netbox_url=config.OCELLANE_NETBOX_URL,
            netbox_auth=nw_netbox.auth_header(),
        ),
    )
    down = [s["name"] for s in services if s.get("status") != "up"]
    summary = f"Sonde {global_status} : {len(services) - len(down)}/{len(services)} services OK" + (
        f", en défaut : {', '.join(down)}." if down else ".")
    return {"summary": summary, "status": global_status,
            "services": [{"name": s["name"], "status": s["status"], "latency_ms": s.get("latency"),
                          "detail": s.get("detail"), "optional": s.get("optional")} for s in services]}


@guarded
def attack_coverage(hours: int = 24) -> dict:
    """Couverture MITRE ATT&CK de la sonde : par tactique, les techniques qu'Ocellane
    sait détecter et le nombre d'alertes observées sur la fenêtre (toutes sources :
    Suricata, Snort, notices Zeek, beacon-detect)."""
    hours = _clamp(hours, 1, MAX_HOURS, 24)
    observed, err = nw_attack.observed(hours)
    m = nw_attack.coverage(observed)
    s = m["summary"]
    tactics = [{"tactic": t["name"], "id": t["id"], "alerts": t["observed"],
                "techniques": [{"id": x["id"], "name": x["name"], "alerts": x["observed"],
                                "detections": len(x["detections"])} for x in t["techniques"]]}
               for t in m["tactics"] if t["techniques"]]
    seen = sorted(((x["id"], x["name"], x["alerts"]) for t in tactics for x in t["techniques"] if x["alerts"]),
                  key=lambda v: -v[2])
    summary = (f"{s['tactics_covered']}/{s['tactics_total']} tactiques et {s['techniques']} techniques couvertes ; "
               f"{s['observed_alerts']} alertes rattachées sur {hours} h, {s['observed_techniques']} techniques vues")
    summary += (" (la plus fréquente : " + f"{seen[0][0]} {seen[0][1]}, {seen[0][2]})." if seen else ".")
    return {"summary": summary, "hours": hours, "tactics": tactics, "error": err}


TOOLS = [network_overview, top_talkers, search_alerts, alert_timeline, investigate_ip, correlate_flow,
         dns_activity, tls_certificates, app_performance, sla_status, list_incidents, sonde_health,
         attack_coverage]


# ------------------------------------------------------------------ #
# Ressources                                                           #
# ------------------------------------------------------------------ #

SCHEMA = """\
# Données de la sonde Ocellane

Toutes les réponses des outils sont des agrégats calculés dans Elasticsearch ;
aucun outil ne renvoie de logs bruts. Chaque réponse commence par `summary`.
`truncated: true` signale une liste raccourcie pour tenir dans la limite de taille.

## Index
- zeek-YYYY.MM.DD      logs Zeek en JSON, type dans log.file.path (/zeek/logs/<type>.log)
                       ou log_source : conn, dns, http, ssl, x509, files, notice, weird
- suricata-YYYY.MM.DD  EVE JSON Suricata 7 (event_type=alert pour les alertes)
- snort-YYYY.MM.DD     alert_json Snort 3 (msg, class, priority, src_addr, dst_addr)
- netflow-YYYY.MM.DD   NetFlow / IPFIX (GoFlow2) : src_addr, dst_addr, in_bytes, dst_port

## Champs utiles
- conn : id.orig_h, id.resp_h, id.resp_p, proto, service, duration, orig_bytes,
         resp_bytes, conn_state, history (retransmissions, fenêtres nulles), rtt
- dns  : query, qtype_name, rcode_name (NXDOMAIN = domaine inexistant), rtt
- x509 : certificate.subject, certificate.issuer, certificate.not_valid_after
- alertes normalisées : engine, timestamp, src_ip, dest_ip, signature, category,
  severity (1 critique, 2 moyenne, 3 faible), mitre_tactic (nom ATT&CK anglais),
  mitre_tech (T1021.002), mitre_source (règle, catalogue ou déduit), community_id

## Corrélation
Le Community ID relie un même flux entre Zeek, Suricata et Snort (outil correlate_flow).

## Conventions
- Fenêtres en heures, 168 h (7 jours) au plus ; listes limitées à 50 éléments.
- Règles maison : Snort SID 1000001-1000999, Suricata SID 2000001-2000999.
- Pseudonymisation (si activée) : IP internes → int-xxxxxx, noms d'hôtes → hote-xxxxxx,
  alias stables, acceptés en entrée des outils.
"""


def hostgroups_resource() -> str:
    groups = nw_hostgroups.list_groups()
    return json.dumps(REDACTOR.redact([{k: g[k] for k in ("name", "description", "host_count", "member_groups")}
                                       for g in groups]), ensure_ascii=False)


def thresholds_resource() -> str:
    return json.dumps(REDACTOR.redact(nw_thresholds.list_rules()), ensure_ascii=False, default=str)


INSTRUCTIONS = (
    "Serveur MCP de la sonde réseau Ocellane (lecture seule). Commencer par network_overview, "
    "puis approfondir avec search_alerts, investigate_ip, correlate_flow, dns_activity ou app_performance. "
    "Les réponses sont des agrégats : citer les chiffres de `summary`, ne pas extrapoler au-delà. "
    "La ressource ocellane://schema décrit les données."
)
