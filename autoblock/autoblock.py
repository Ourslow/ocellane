#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Nicolas Malok
"""
Ocellane — AutoBlock Webhook
Recoit les alertes Grafana via webhook et bloque automatiquement les IPs suspectes
via iptables (necessite NET_ADMIN + network_mode: host).

Securites :
  - Allowlist : les IPs de l'allowlist ne sont JAMAIS bloquees
  - Rate limit : max 20 blocs par heure
  - Expiration : les blocs expirent apres BLOCK_DURATION_MIN minutes
  - Audit log  : tous les blocs sont loggues dans ES et dans le fichier local
  - Seules les IP portees par un champ explicite de l'alerte (labels / annotations
    src_ip, source_ip, ip, attacker_ip) sont bloquees : le texte libre n'est jamais analyse
  - Chaine iptables dediee (OCELLANE-AUTOBLOCK), videe au demarrage : aucun blocage
    orphelin apres un redemarrage du conteneur
"""

import os
import hmac
import ipaddress
import json
import logging
import subprocess
import threading
from functools import wraps
from datetime import datetime, timezone, timedelta
from collections import deque

from flask import Flask, request, jsonify

try:
    from elasticsearch import Elasticsearch
    ES_AVAILABLE = True
except ImportError:
    ES_AVAILABLE = False

# ─── Config ───────────────────────────────────────────────────────────────────
WEBHOOK_PORT       = int(os.environ.get("WEBHOOK_PORT", "5001"))
WEBHOOK_SECRET     = os.environ.get("WEBHOOK_SECRET", "")
ES_URL             = os.environ.get("ES_URL", "http://elasticsearch:9200")
BLOCK_DURATION_MIN = int(os.environ.get("BLOCK_DURATION_MIN", "60"))
MAX_BLOCKS_PER_HOUR = int(os.environ.get("MAX_BLOCKS_PER_HOUR", "20"))
DRY_RUN            = os.environ.get("DRY_RUN", "false").lower() == "true"

IPTABLES_CHAIN     = "OCELLANE-AUTOBLOCK"
EXPIRE_CHECK_SECONDS = 30

# IPs qui ne seront JAMAIS bloquees (gateway, DNS, infra Ocellane).
# ALLOWLIST accepte des adresses et des reseaux CIDR (ex. 192.168.1.1,10.0.0.0/8).
_ALLOWLIST_RAW = {e.strip() for e in os.environ.get("ALLOWLIST", "").split(",") if e.strip()} | {
    "127.0.0.0/8",
    "10.0.0.1", "10.0.0.2",        # Gateways RFC1918 communes
    "172.17.0.1",                   # Docker bridge gateway
    "8.8.8.8", "8.8.4.4",          # Google DNS
    "1.1.1.1", "1.0.0.1",          # Cloudflare DNS
}


def _parse_allowlist(entries):
    """Adresses et reseaux IPv4 valides ; une entree illisible est ignoree (et signalee)."""
    nets, bad = [], []
    for entry in sorted(entries):
        try:
            net = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            bad.append(entry)
            continue
        if net.version == 4:
            nets.append(net)
    return nets, bad


ALLOWLIST, _ALLOWLIST_INVALID = _parse_allowlist(_ALLOWLIST_RAW)


def is_allowlisted(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in ALLOWLIST)

# ─── State ────────────────────────────────────────────────────────────────────
blocked_ips = {}             # ip -> datetime d'expiration
block_timestamps = deque()   # timestamps des blocs recents (rate limit)
state_lock = threading.Lock()

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s"
)
log = logging.getLogger("autoblock")

app = Flask(__name__)


# ─── Authentification ───────────────────────────────────────────────────────────
def require_token(f):
    """
    Protège les endpoints qui modifient l'état (block/unblock).
    - Si WEBHOOK_SECRET est défini : exige un token valide
      (header 'X-Webhook-Token' ou query param '?token=').
    - Si WEBHOOK_SECRET est vide :
        * mode DRY_RUN  -> autorisé (démo/dev)
        * mode LIVE     -> refusé (fail-safe : pas de blocage iptables sans secret)
    """
    @wraps(f)
    def wrapper(*args, **kwargs):
        if WEBHOOK_SECRET:
            token = (request.headers.get("X-Webhook-Token", "")
                     or request.args.get("token", ""))
            if not hmac.compare_digest(token.encode("utf-8"), WEBHOOK_SECRET.encode("utf-8")):
                log.warning("Requête rejetée (token invalide) depuis %s",
                            request.remote_addr)
                return jsonify({"status": "error",
                                "message": "Token invalide ou manquant"}), 401
        elif not DRY_RUN:
            log.error("WEBHOOK_SECRET non défini en mode LIVE — requête refusée (fail-safe)")
            return jsonify({"status": "error",
                            "message": "WEBHOOK_SECRET requis en mode LIVE"}), 503
        return f(*args, **kwargs)
    return wrapper


# ─── iptables ─────────────────────────────────────────────────────────────────
def _iptables(*args) -> bool:
    """Lance iptables ; False (journalise) en cas d'echec, de delai depasse ou de binaire absent."""
    try:
        subprocess.run(["iptables", *args], check=True, capture_output=True, timeout=5)
        return True
    except subprocess.CalledProcessError as e:
        log.debug("iptables %s: %s", " ".join(args), (e.stderr or b"").decode(errors="replace").strip())
        return False
    except subprocess.TimeoutExpired:
        log.error("iptables %s : delai depasse", " ".join(args))
        return False
    except FileNotFoundError:
        log.error("iptables non disponible. Verifiez NET_ADMIN et network_mode:host.")
        return False


def iptables_init() -> bool:
    """Cree la chaine dediee, la vide (blocages laisses par un arret precedent : leur
    expiration n'est plus suivie en memoire) et la raccorde une seule fois a INPUT."""
    if DRY_RUN:
        return True
    _iptables("-N", IPTABLES_CHAIN)            # echoue si elle existe deja : sans consequence
    if not _iptables("-F", IPTABLES_CHAIN):
        log.error("Chaine %s inutilisable — aucun blocage ne sera applique", IPTABLES_CHAIN)
        return False
    if not _iptables("-C", "INPUT", "-j", IPTABLES_CHAIN):
        return _iptables("-I", "INPUT", "-j", IPTABLES_CHAIN)
    return True


def iptables_block(ip: str) -> bool:
    """Ajoute une regle DROP pour l'IP dans la chaine dediee."""
    if DRY_RUN:
        log.info("[DRY-RUN] Blocage simule : %s", ip)
        return True
    ok = _iptables("-A", IPTABLES_CHAIN, "-s", ip, "-j", "DROP")
    if not ok:
        log.error("iptables : blocage de %s en echec", ip)
    return ok


def iptables_unblock(ip: str) -> bool:
    """Supprime la regle DROP pour l'IP."""
    if DRY_RUN:
        log.info("[DRY-RUN] Deblocage simule : %s", ip)
        return True
    return _iptables("-D", IPTABLES_CHAIN, "-s", ip, "-j", "DROP")


# ─── Logique de blocage ───────────────────────────────────────────────────────
def is_valid_ip(ip: str) -> bool:
    """Adresse IPv4 unicast bloquable (ni 0.0.0.0, ni multicast, ni diffusion, ni reservee).
    Forme canonique exigee : « 010.1.1.1 » ou « 1.2.3.4/32 » sont refuses, ce qui garantit
    que la valeur passee a iptables est exactement celle qui a ete controlee."""
    try:
        addr = ipaddress.IPv4Address(ip)
    except (ValueError, TypeError):
        return False
    if str(addr) != ip:
        return False
    return not (addr.is_unspecified or addr.is_multicast or addr.is_reserved
                or addr.is_loopback or addr.is_link_local)


def rate_limit_ok() -> bool:
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(hours=1)
    while block_timestamps and block_timestamps[0] < cutoff:
        block_timestamps.popleft()
    return len(block_timestamps) < MAX_BLOCKS_PER_HOUR


def expire_blocks():
    """Supprime les blocs expires (appelant : sous state_lock)."""
    now = datetime.now(timezone.utc)
    expired = [ip for ip, exp in blocked_ips.items() if exp < now]
    for ip in expired:
        iptables_unblock(ip)
        del blocked_ips[ip]
        log.info("Bloc expire pour %s", ip)


def _expire_loop(stop: threading.Event):
    """Expiration periodique : sans elle, un bloc n'etait leve qu'a l'arrivee de la requete suivante."""
    while not stop.wait(EXPIRE_CHECK_SECONDS):
        try:
            with state_lock:
                expire_blocks()
        except Exception:
            log.exception("Expiration des blocs en echec")


def block_ip(ip: str, reason: str, severity: str) -> dict:
    """Tente de bloquer une IP. Retourne le resultat de l'operation."""
    event_to_log = None
    with state_lock:
        expire_blocks()

        if not isinstance(ip, str) or not is_valid_ip(ip):
            return {"status": "skipped", "reason": "invalid_ip", "ip": str(ip)[:64]}

        if is_allowlisted(ip):
            return {"status": "skipped", "reason": "allowlist", "ip": ip}

        if ip in blocked_ips:
            return {"status": "already_blocked", "ip": ip,
                    "expires": blocked_ips[ip].isoformat()}

        if not rate_limit_ok():
            return {"status": "rate_limited", "ip": ip,
                    "message": f"Max {MAX_BLOCKS_PER_HOUR} blocs/heure atteint"}

        expires_at = datetime.now(timezone.utc) + timedelta(minutes=BLOCK_DURATION_MIN)
        success = iptables_block(ip)

        if success:
            blocked_ips[ip] = expires_at
            block_timestamps.append(datetime.now(timezone.utc))
            event_to_log = {
                "@timestamp": datetime.now(timezone.utc).isoformat(),
                "event_type":  "autoblock",
                "action":      "block",
                "ip":          ip,
                "reason":      reason,
                "severity":    severity,
                "expires_at":  expires_at.isoformat(),
                "duration_min": BLOCK_DURATION_MIN,
                "dry_run":     DRY_RUN
            }
            result = {"status": "blocked", "ip": ip,
                      "expires": expires_at.isoformat(), "dry_run": DRY_RUN}
        else:
            result = {"status": "error", "ip": ip, "reason": "iptables_failed"}

    # log_event hors du lock — appel ES (timeout=5s) sans bloquer les webhooks concurrents
    if event_to_log:
        log_event(event_to_log)
        log.warning("BLOQUE %s | expire=%s", ip, result["expires"][:19])

    return result


def log_event(event: dict):
    """Log dans Elasticsearch et dans stdout."""
    log.info("EVENT: %s", json.dumps(event))
    if ES_AVAILABLE:
        try:
            es = Elasticsearch(ES_URL, request_timeout=5)
            today = datetime.now(timezone.utc).strftime("%Y.%m.%d")
            es.index(index=f"ocellane-autoblock-{today}", document=event)
        except Exception as e:
            log.error("Impossible d'indexer dans ES : %s", e)


# ─── Parsing alerte Grafana ───────────────────────────────────────────────────
def extract_ips_from_alert(payload: dict) -> list[tuple[str, str, str]]:
    """
    Extrait les IPs des alertes Grafana.
    Retourne une liste de (ip, reason, severity).

    Seuls les champs explicites sont lus : labels src_ip / source_ip / ip /
    attacker_ip, annotations src_ip / source_ip / ip. Le texte libre (summary,
    description…) n'est jamais analyse : une adresse citee dans un message
    (destination, serveur interne, passerelle) ne doit pas etre bloquee.
    """
    results = []

    severity = "warning"
    reason   = "Alerte Grafana"

    alerts = payload.get("alerts", [])
    if not isinstance(alerts, list):
        return []

    for alert in alerts:
        if not isinstance(alert, dict):
            continue
        labels      = alert.get("labels") or {}
        annotations = alert.get("annotations") or {}
        if not isinstance(labels, dict) or not isinstance(annotations, dict):
            continue

        # Severity depuis les labels
        sev = labels.get("severity", "warning")
        if sev in ("critical", "high", "warning", "medium"):
            severity = sev

        reason = str(annotations.get("summary", labels.get("alertname", "Alerte Grafana")))[:300]

        # Chercher une IP explicite dans les labels connus
        for field in ("src_ip", "source_ip", "ip", "attacker_ip"):
            if field in labels:
                ip = str(labels[field]).strip()
                if is_valid_ip(ip):
                    results.append((ip, reason, severity))

        for field in ("src_ip", "source_ip", "ip"):
            if field in annotations:
                ip = str(annotations[field]).strip()
                if is_valid_ip(ip):
                    results.append((ip, reason, severity))

    # Deduplication
    seen = set()
    unique = []
    for item in results:
        if item[0] not in seen:
            seen.add(item[0])
            unique.append(item)
    return unique


# ─── Routes Flask ─────────────────────────────────────────────────────────────
@app.route("/healthz", methods=["GET"])
def healthz():
    """Sonde de vie sans jeton (portail, make health) : etat et compteur seulement,
    jamais la liste des IP bloquees (celle-ci reste sous jeton, sur /health)."""
    with state_lock:
        return jsonify({"status": "ok", "dry_run": DRY_RUN, "blocked_count": len(blocked_ips)})


@app.route("/health", methods=["GET"])
@require_token
def health():
    with state_lock:
        expire_blocks()
        return jsonify({
            "status": "ok",
            "blocked_count": len(blocked_ips),
            "dry_run": DRY_RUN,
            "blocked_ips": [
                {"ip": ip, "expires": exp.isoformat()}
                for ip, exp in blocked_ips.items()
            ]
        })


@app.route("/webhook/alert", methods=["POST"])
@require_token
def webhook_alert():
    """Point d'entree pour les alertes Grafana (contact point Webhook)."""
    payload = request.get_json(silent=True)
    if not payload or not isinstance(payload, dict):
        return jsonify({"status": "error", "message": "JSON invalide"}), 400

    log.info("Alerte recue : %s", str(payload.get("title", "?"))[:200])

    ips = extract_ips_from_alert(payload)
    if not ips:
        return jsonify({"status": "no_ip_found", "message": "Aucune IP a bloquer trouvee dans l'alerte"})

    results = []
    for ip, reason, severity in ips:
        result = block_ip(ip, reason, severity)
        results.append(result)

    return jsonify({"status": "processed", "results": results})


@app.route("/block", methods=["POST"])
@require_token
def manual_block():
    """Blocage manuel via API REST."""
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify({"status": "error", "message": "JSON invalide"}), 400
    ip       = data.get("ip", "")
    reason   = str(data.get("reason", "Blocage manuel"))[:300]
    severity = str(data.get("severity", "manual"))[:32]

    if not ip:
        return jsonify({"status": "error", "message": "Champ 'ip' requis"}), 400

    result = block_ip(ip, reason, severity)
    return jsonify(result)


@app.route("/unblock", methods=["POST"])
@require_token
def manual_unblock():
    """Deblocage manuel."""
    data = request.get_json(silent=True) or {}
    ip = data.get("ip", "") if isinstance(data, dict) else ""
    if not ip or not isinstance(ip, str):
        return jsonify({"status": "error", "message": "Champ 'ip' requis"}), 400

    with state_lock:
        if ip in blocked_ips:
            iptables_unblock(ip)
            del blocked_ips[ip]
            log.info("DEBLOQUE manuellement : %s", ip)
            return jsonify({"status": "unblocked", "ip": ip})

    return jsonify({"status": "not_blocked", "ip": ip})


# ─── Demarrage ────────────────────────────────────────────────────────────────
_started = False
_stop_event = threading.Event()


def startup():
    """Initialisation unique : chaine iptables et thread d'expiration. Appelee a l'import
    par le serveur WSGI (gunicorn, un seul worker : l'etat des blocs est en memoire)."""
    global _started
    if _started:
        return
    _started = True
    mode = "DRY-RUN" if DRY_RUN else "LIVE (iptables actif)"
    log.info("Ocellane AutoBlock demarre — mode=%s port=%d", mode, WEBHOOK_PORT)
    if WEBHOOK_SECRET:
        log.info("Authentification : ACTIVE (token requis sur block/unblock/webhook)")
    elif DRY_RUN:
        log.warning("Authentification : DESACTIVEE (WEBHOOK_SECRET vide, toleree en DRY-RUN)")
    else:
        log.error("WEBHOOK_SECRET vide en mode LIVE — les endpoints de blocage seront refuses (fail-safe)")
    if _ALLOWLIST_INVALID:
        log.warning("Allowlist : entrees ignorees (ni adresse ni reseau) : %s", _ALLOWLIST_INVALID)
    log.info("Allowlist : %s", [str(n) for n in ALLOWLIST])
    log.info("Rate limit : %d blocs/heure, expiration : %dmin",
             MAX_BLOCKS_PER_HOUR, BLOCK_DURATION_MIN)
    iptables_init()
    threading.Thread(target=_expire_loop, args=(_stop_event,), name="autoblock-expire", daemon=True).start()


if os.environ.get("AUTOBLOCK_NO_STARTUP", "").lower() != "true":   # tests : pas d'effet de bord a l'import
    startup()


# ─── Main ─────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    # Lancement direct (developpement). En conteneur : gunicorn, voir Dockerfile.
    app.run(host="0.0.0.0", port=WEBHOOK_PORT, debug=False)
