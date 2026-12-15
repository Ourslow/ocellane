#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Nicolas Malok
"""
Ocellane — analyse Yara des fichiers extraits par Zeek (docs/yara.md).

Zeek extrait les fichiers transférés (HTTP, SMB, FTP, SMTP…) dans EXTRACT_DIR
(zeek/scripts/file-extract.zeek). Un fichier est complet quand sa ligne apparaît dans
files.log avec le champ `extracted` : ce service suit files.log, analyse le fichier
avec les règles de RULES_DIR (et les membres d'une archive ZIP), puis l'efface.

Une correspondance devient une alerte au format EVE (event_type « alert », objet
`alert` comme Suricata) écrite dans ALERT_LOG ; Filebeat l'envoie dans l'index
yara-AAAA.MM.JJ, que le portail lit avec les alertes Suricata et Snort (page Alertes,
rattachement MITRE, preuves, chaînes d'attaque et export SIEM de l'édition Pro).

Bornes : taille extraite par fichier (côté Zeek), taille du répertoire d'extraction
(YARA_SPOOL_MAX_MB, les plus anciens sont effacés), fichiers orphelins effacés après
YARA_ORPHAN_MINUTES, quarantaine compressée des seuls fichiers reconnus
(YARA_QUARANTINE_MAX_MB, YARA_QUARANTINE_DAYS ; YARA_KEEP_MATCHES=false la coupe).

Usage :
  python3 yara_scan.py              boucle de service
  python3 yara_scan.py --check      compile les règles, affiche le résumé (code 1 si aucune règle ;
                                    avec --strict, aussi si un fichier est écarté)
  python3 yara_scan.py --scan F…    analyse des fichiers et affiche les correspondances (JSON)
"""

import argparse
import base64
import gzip
import hashlib
import ipaddress
import json
import logging
import os
import shutil
import sys
import time
import zipfile
import zlib
from datetime import datetime, timezone

log = logging.getLogger("yara-scan")

# ─── Configuration ────────────────────────────────────────────────────────────


def _env_int(name, default):
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


def _env_bool(name, default):
    v = os.environ.get(name)
    return default if v in (None, "") else v.strip().lower() in ("1", "true", "yes", "on")


ZEEK_LOG_DIR      = os.environ.get("ZEEK_LOG_DIR", "/zeek/logs")
EXTRACT_DIR       = os.environ.get("EXTRACT_DIR", "/zeek/extract")
RULES_DIR         = os.environ.get("RULES_DIR", "/rules")
STATE_DIR         = os.environ.get("STATE_DIR", "/var/lib/ocellane-yara")
ALERT_LOG         = os.environ.get("ALERT_LOG", "/var/log/ocellane-yara/alerts.json")
POLL_SECONDS      = _env_int("YARA_POLL_SECONDS", 5)
SCAN_TIMEOUT      = _env_int("YARA_SCAN_TIMEOUT", 30)
SPOOL_MAX_MB      = _env_int("YARA_SPOOL_MAX_MB", 2048)
ORPHAN_MINUTES    = _env_int("YARA_ORPHAN_MINUTES", 60)
KEEP_MATCHES      = _env_bool("YARA_KEEP_MATCHES", True)
QUARANTINE_MAX_MB = _env_int("YARA_QUARANTINE_MAX_MB", 1024)
QUARANTINE_DAYS   = _env_int("YARA_QUARANTINE_DAYS", 14)
ALERT_LOG_MAX_MB  = _env_int("YARA_ALERT_LOG_MAX_MB", 100)
DEDUP_MINUTES     = _env_int("YARA_DEDUP_MINUTES", 60)

# Archives ZIP (et documents OOXML, qui en sont) : membres analysés un par un.
ZIP_MAX_MEMBERS   = _env_int("YARA_ZIP_MAX_MEMBERS", 50)
ZIP_MEMBER_MAX_MB = _env_int("YARA_ZIP_MEMBER_MAX_MB", 20)
ZIP_TOTAL_MAX_MB  = _env_int("YARA_ZIP_TOTAL_MAX_MB", 50)
ZIP_MIMES = {
    "application/zip", "application/java-archive",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation",
}

# Règles maison : SID 3000001-3000999 (meta `sid`). Règles tierces sans SID :
# identifiant stable dérivé du nom, dans 3100000-3999999.
DERIVED_SID_BASE  = 3100000
DERIVED_SID_SPAN  = 900000

# Variables externes offertes aux règles (ex. double extension dans le nom du fichier).
EXTERNALS = {"filename": "", "mime_type": "", "source": ""}

RULE_EXTS = (".yar", ".yara")
MAX_STRINGS = 10


# ─── Community ID v1 (corrélation avec conn.log et les alertes IDS) ───────────

_PROTO = {"tcp": 6, "udp": 17, "icmp": 1}


def community_id(saddr, daddr, sport, dport, proto="tcp", seed=0):
    """Community ID v1 d'un flux (format « 1:base64 »), ou None si une adresse est invalide."""
    try:
        s, d = ipaddress.ip_address(saddr), ipaddress.ip_address(daddr)
        sport, dport = int(sport), int(dport)
    except (TypeError, ValueError):
        return None
    if s.version != d.version:
        return None
    pnum = _PROTO.get(str(proto).lower(), 6)
    sb, db = s.packed, d.packed
    if (sb, sport) > (db, dport):
        sb, db, sport, dport = db, sb, dport, sport
    data = (seed.to_bytes(2, "big") + sb + db + bytes([pnum, 0])
            + sport.to_bytes(2, "big") + dport.to_bytes(2, "big"))
    return "1:" + base64.b64encode(hashlib.sha1(data).digest()).decode()


# ─── Règles ───────────────────────────────────────────────────────────────────


def rule_files(rules_dir=None):
    rules_dir = rules_dir or RULES_DIR
    out = []
    for root, dirs, files in os.walk(rules_dir):
        dirs[:] = sorted(d for d in dirs if not d.startswith("."))
        for f in sorted(files):
            if f.endswith(RULE_EXTS) and not f.startswith("."):
                out.append(os.path.join(root, f))
    return out


def fingerprint(paths):
    h = hashlib.sha256()
    for p in paths:
        try:
            st = os.stat(p)
        except OSError:
            continue
        h.update(f"{p}|{st.st_mtime_ns}|{st.st_size}\n".encode())
    return h.hexdigest()


def namespace_of(path, rules_dir=None):
    rel = os.path.relpath(path, rules_dir or RULES_DIR)
    return os.path.splitext(rel)[0].replace(os.sep, "/")


def load_rules(rules_dir=None):
    """Compile les règles. Un fichier invalide est écarté (et signalé), pas l'ensemble.
    Retourne (règles compilées | None, résumé)."""
    import yara  # import tardif : les tests de la logique pure n'en ont pas besoin

    rules_dir = rules_dir or RULES_DIR
    good, errors = {}, []
    for p in rule_files(rules_dir):
        ns = namespace_of(p, rules_dir)
        try:
            yara.compile(filepath=p, externals=EXTERNALS)
            good[ns] = p
        except yara.Error as e:  # SyntaxError, module absent…
            errors.append({"file": os.path.relpath(p, rules_dir), "error": str(e)[:300]})
    summary = {"files": len(good), "errors": errors, "rules": 0, "dir": rules_dir}
    if not good:
        return None, summary
    compiled = yara.compile(filepaths=good, externals=EXTERNALS)
    summary["rules"] = sum(1 for _ in compiled)
    return compiled, summary


def _meta_int(meta, key, lo, hi):
    try:
        v = int(meta.get(key))
    except (TypeError, ValueError):
        return None
    return v if lo <= v <= hi else None


def rule_sid(rule, namespace, meta):
    sid = _meta_int(meta, "sid", 1, 9_999_999)
    if sid:
        return sid
    return DERIVED_SID_BASE + zlib.crc32(f"{namespace}:{rule}".encode()) % DERIVED_SID_SPAN


def describe_match(m):
    """Champs d'alerte d'une correspondance Yara (objet `yara.Match`)."""
    meta = dict(m.meta or {})
    sev = _meta_int(meta, "severity", 1, 3) or 1      # règle tierce sans gravité : haute
    tech = str(meta.get("mitre_technique") or meta.get("mitre_technique_id") or "").strip()
    tactic = str(meta.get("mitre_tactic") or "").strip()
    desc = str(meta.get("description") or "").strip()
    strings = []
    for s in (m.strings or [])[:MAX_STRINGS]:
        # yara-python ≥ 4.3 : StringMatch (identifier, instances) ; avant : tuple (offset, id, data)
        if hasattr(s, "identifier"):
            inst = list(getattr(s, "instances", []) or [])
            strings.append({"id": s.identifier, "offset": inst[0].offset if inst else None,
                            "count": len(inst)})
        else:
            strings.append({"id": s[1], "offset": s[0], "count": 1})
    return {
        "rule": m.rule, "namespace": m.namespace, "tags": list(m.tags or []),
        "sid": rule_sid(m.rule, m.namespace, meta), "severity": sev,
        "signature": f"YARA {m.rule}" + (f" — {desc}" if desc else ""),
        "category": str(meta.get("category") or "Fichier malveillant ou suspect"),
        "mitre_technique": tech or None, "mitre_tactic": tactic or None,
        "reference": str(meta.get("reference") or "") or None,
        "strings": strings,
    }


# ─── Analyse ──────────────────────────────────────────────────────────────────


def hashes(path):
    h = {"md5": hashlib.md5(), "sha1": hashlib.sha1(), "sha256": hashlib.sha256()}  # noqa: S324 — empreintes, pas de sécurité
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            for x in h.values():
                x.update(chunk)
    return {k: v.hexdigest() for k, v in h.items()}


def _match(rules, data=None, path=None, externals=None):
    kw = {"timeout": SCAN_TIMEOUT, "externals": {**EXTERNALS, **(externals or {})}}
    return rules.match(path, **kw) if path else rules.match(data=data, **kw)


def scan_file(rules, path, externals=None, mime=None):
    """Correspondances d'un fichier, et des membres s'il s'agit d'une archive ZIP.
    Retourne [(membre | None, describe_match)…] et la liste des erreurs."""
    found, errors = [], []
    try:
        for m in _match(rules, path=path, externals=externals):
            found.append((None, describe_match(m)))
    except Exception as e:  # noqa: BLE001 — délai dépassé, fichier illisible : on continue
        errors.append(str(e)[:200])
    if mime in ZIP_MIMES or (mime is None and zipfile.is_zipfile(path)):
        f, e = scan_zip(rules, path, externals)
        # Archive non compressée : la règle reconnue dans un membre l'est aussi dans
        # l'archive entière ; on garde la correspondance du membre, plus précise.
        in_members = {(m["namespace"], m["rule"]) for _, m in f}
        found = [x for x in found if (x[1]["namespace"], x[1]["rule"]) not in in_members] + f
        errors += e
    return found, errors


def scan_zip(rules, path, externals=None):
    found, errors = [], []
    total = 0
    try:
        with zipfile.ZipFile(path) as z:
            for i, info in enumerate(z.infolist()):
                if i >= ZIP_MAX_MEMBERS:
                    errors.append(f"archive : plus de {ZIP_MAX_MEMBERS} membres, suite ignorée")
                    break
                if info.is_dir() or info.flag_bits & 0x1:      # répertoire ou membre chiffré
                    continue
                if info.file_size > ZIP_MEMBER_MAX_MB << 20:
                    continue
                total += info.file_size
                if total > ZIP_TOTAL_MAX_MB << 20:
                    errors.append("archive : taille décompressée maximale atteinte")
                    break
                try:
                    with z.open(info) as fh:
                        data = fh.read((ZIP_MEMBER_MAX_MB << 20) + 1)
                except Exception as e:  # noqa: BLE001 — membre corrompu
                    errors.append(f"{info.filename[:80]} : {str(e)[:120]}")
                    continue
                if len(data) > ZIP_MEMBER_MAX_MB << 20:       # taille annoncée mensongère
                    continue
                ext = {**(externals or {}), "filename": os.path.basename(info.filename)[:255]}
                try:
                    for m in _match(rules, data=data, externals=ext):
                        found.append((info.filename[:255], describe_match(m)))
                except Exception as e:  # noqa: BLE001
                    errors.append(f"{info.filename[:80]} : {str(e)[:120]}")
    except (zipfile.BadZipFile, OSError, RuntimeError, NotImplementedError) as e:
        errors.append(f"archive illisible : {str(e)[:120]}")
    return found, errors


# ─── Lignes de files.log ──────────────────────────────────────────────────────


def _first(v):
    if isinstance(v, list):
        return v[0] if v else None
    return v


def flow_of(rec):
    """(émetteur, port, destinataire, port) d'un fichier : Zeek ≥ 6 (uid, id.*, is_orig),
    sinon tx_hosts / rx_hosts des versions antérieures."""
    idd = rec.get("id") if isinstance(rec.get("id"), dict) else {}
    oh = idd.get("orig_h", rec.get("id.orig_h"))
    op = idd.get("orig_p", rec.get("id.orig_p"))
    rh = idd.get("resp_h", rec.get("id.resp_h"))
    rp = idd.get("resp_p", rec.get("id.resp_p"))
    if oh and rh:
        if rec.get("is_orig"):
            return oh, op, rh, rp
        return rh, rp, oh, op
    return _first(rec.get("tx_hosts")), None, _first(rec.get("rx_hosts")), None


def build_alerts(rec, results, file_hashes, size, quarantined, now=None):
    """Alertes EVE d'un fichier de files.log et de ses correspondances."""
    now = now or datetime.now(timezone.utc)
    src, sport, dst, dport = flow_of(rec)
    idd = rec.get("id") if isinstance(rec.get("id"), dict) else {}
    cid = None
    oh, rh = idd.get("orig_h", rec.get("id.orig_h")), idd.get("resp_h", rec.get("id.resp_h"))
    op, rp = idd.get("orig_p", rec.get("id.orig_p")), idd.get("resp_p", rec.get("id.resp_p"))
    if oh and rh and op is not None and rp is not None:
        cid = community_id(oh, rh, op, rp, "tcp")
    alerts = []
    for member, m in results:
        meta = {}
        if m["mitre_technique"]:
            meta["mitre_technique_id"] = [m["mitre_technique"]]
        if m["mitre_tactic"]:
            meta["mitre_tactic_name"] = [m["mitre_tactic"]]
        alerts.append({
            "timestamp": now.isoformat(timespec="microseconds"),
            "event_type": "alert",
            "src_ip": src or "—", "src_port": sport,
            "dest_ip": dst or "—", "dest_port": dport,
            "proto": "TCP",
            "community_id": cid,
            "app_proto": str(rec.get("source") or "").lower() or None,
            "alert": {
                "signature": m["signature"], "signature_id": m["sid"], "rev": 1,
                "category": m["category"], "severity": m["severity"],
                "metadata": meta,
            },
            "file": {
                "name": rec.get("filename"), "member": member,
                "mime_type": rec.get("mime_type"), "source": rec.get("source"),
                "size": size, "total_bytes": rec.get("total_bytes"),
                "truncated": bool(rec.get("extracted_cutoff")),
                "md5": file_hashes.get("md5"), "sha1": file_hashes.get("sha1"),
                "sha256": file_hashes.get("sha256"),
                "fuid": rec.get("fuid"), "uid": rec.get("uid") or _first(rec.get("conn_uids")),
                "quarantined": bool(quarantined),
            },
            "yara": {"rule": m["rule"], "namespace": m["namespace"], "tags": m["tags"],
                     "reference": m["reference"], "strings": m["strings"]},
        })
    return alerts


# ─── Service ──────────────────────────────────────────────────────────────────


class Scanner:
    def __init__(self):
        self.rules = None
        self.rules_fp = None
        self.summary = {}
        self.state_file = os.path.join(STATE_DIR, "state.json")
        self.quarantine = os.path.join(STATE_DIR, "quarantine")
        self.state = self._load_state()
        self.recent = {}          # (sha256, sid, destinataire) → dernier envoi (dédoublonnage)
        self.stats = {"scanned": 0, "matched": 0, "alerts": 0, "dropped": 0, "orphans": 0,
                      "errors": 0, "started": datetime.now(timezone.utc).isoformat(timespec="seconds")}

    # État : position de lecture de files.log.
    def _load_state(self):
        try:
            with open(self.state_file) as f:
                return json.load(f)
        except (OSError, ValueError):
            return {"inode": None, "offset": 0}

    def _save(self, name, data):
        os.makedirs(STATE_DIR, exist_ok=True)
        tmp = os.path.join(STATE_DIR, f".{name}.tmp")
        with open(tmp, "w") as f:
            json.dump(data, f, indent=1)
        os.replace(tmp, os.path.join(STATE_DIR, name))

    def reload_rules(self, force=False):
        paths = rule_files()
        fp = fingerprint(paths)
        if not force and fp == self.rules_fp:
            return
        try:
            rules, summary = load_rules()
        except Exception as e:  # noqa: BLE001 — garde le jeu précédent
            log.error("Compilation des règles impossible, jeu précédent conservé : %s", e)
            self.rules_fp = fp
            return
        for err in summary["errors"]:
            log.warning("Règle écartée : %s — %s", err["file"], err["error"])
        if rules is None:
            log.warning("Aucune règle Yara valide dans %s : les fichiers sont effacés sans analyse", RULES_DIR)
        else:
            log.info("%d règles chargées depuis %d fichiers", summary["rules"], summary["files"])
        self.rules, self.summary, self.rules_fp = rules, summary, fp

    def new_records(self):
        """Lignes ajoutées à files.log depuis la dernière lecture (rotation gérée)."""
        path = os.path.join(ZEEK_LOG_DIR, "files.log")
        try:
            st = os.stat(path)
        except OSError:
            return []
        if self.state.get("inode") != st.st_ino or st.st_size < self.state.get("offset", 0):
            self.state = {"inode": st.st_ino, "offset": 0}
        out = []
        with open(path, "rb") as f:
            f.seek(self.state["offset"])
            data = f.read(8 << 20)
        end = data.rfind(b"\n")
        if end < 0:
            return []
        for line in data[:end].splitlines():
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if isinstance(rec, dict) and rec.get("extracted"):
                out.append(rec)
        self.state["offset"] += end + 1
        return out

    def handle(self, rec):
        name = os.path.basename(str(rec["extracted"]))
        path = os.path.join(EXTRACT_DIR, name)
        if not os.path.isfile(path):
            return []
        try:
            if self.rules is None:
                return []
            size = os.path.getsize(path)
            ext = {"filename": str(rec.get("filename") or "")[:255],
                   "mime_type": str(rec.get("mime_type") or ""), "source": str(rec.get("source") or "")}
            results, errors = scan_file(self.rules, path, ext, rec.get("mime_type"))
            self.stats["scanned"] += 1
            if errors:
                self.stats["errors"] += len(errors)
                log.info("%s : %s", name, "; ".join(errors[:3]))
            if not results:
                return []
            self.stats["matched"] += 1
            fh = hashes(path)
            q = self.keep(path, fh["sha256"], rec, results) if KEEP_MATCHES else False
            alerts = [a for a in build_alerts(rec, results, fh, size, q) if self.fresh(a)]
            self.write_alerts(alerts)
            for a in alerts:
                log.warning("Correspondance %s : %s → %s (%s)", a["yara"]["rule"], a["src_ip"],
                            a["dest_ip"], a["file"]["name"] or a["file"]["fuid"])
            return alerts
        finally:
            try:
                os.remove(path)
            except OSError:
                pass

    def fresh(self, alert):
        """Une même correspondance (fichier, règle, destinataire) au plus une fois par période."""
        now = time.monotonic()
        key = (alert["file"]["sha256"], alert["alert"]["signature_id"], alert["file"]["member"], alert["dest_ip"])
        last = self.recent.get(key)
        if last is not None and now - last < DEDUP_MINUTES * 60:
            return False
        self.recent[key] = now
        if len(self.recent) > 10000:
            limit = now - DEDUP_MINUTES * 60
            self.recent = {k: v for k, v in self.recent.items() if v >= limit}
        return True

    def keep(self, path, sha256, rec, results):
        """Copie compressée (gzip, droits 0600) d'un fichier reconnu, pour l'enquête."""
        try:
            os.makedirs(self.quarantine, mode=0o700, exist_ok=True)
            dest = os.path.join(self.quarantine, f"{sha256}.bin.gz")
            if not os.path.exists(dest):
                tmp = dest + ".tmp"
                with open(path, "rb") as src, gzip.open(tmp, "wb") as out:
                    shutil.copyfileobj(src, out)
                os.chmod(tmp, 0o600)
                os.replace(tmp, dest)
            meta = {"sha256": sha256, "filename": rec.get("filename"), "mime_type": rec.get("mime_type"),
                    "source": rec.get("source"), "fuid": rec.get("fuid"),
                    "rules": sorted({m["rule"] for _, m in results}),
                    "seen": datetime.now(timezone.utc).isoformat(timespec="seconds")}
            with open(os.path.join(self.quarantine, f"{sha256}.json"), "w") as f:
                json.dump(meta, f, indent=1)
            return True
        except OSError as e:
            log.error("Quarantaine impossible : %s", e)
            return False

    def write_alerts(self, alerts):
        if not alerts:
            return
        os.makedirs(os.path.dirname(ALERT_LOG), exist_ok=True)
        try:
            if os.path.getsize(ALERT_LOG) > ALERT_LOG_MAX_MB << 20:
                os.replace(ALERT_LOG, ALERT_LOG + ".1")      # Filebeat suit le fichier renommé
        except OSError:
            pass
        with open(ALERT_LOG, "a") as f:
            for a in alerts:
                f.write(json.dumps(a, ensure_ascii=False, separators=(",", ":")) + "\n")
        self.stats["alerts"] += len(alerts)

    def housekeeping(self):
        """Bornes du disque : répertoire d'extraction, orphelins, quarantaine."""
        files = []
        now = time.time()
        try:
            with os.scandir(EXTRACT_DIR) as it:
                for e in it:
                    if e.is_file(follow_symlinks=False):
                        st = e.stat()
                        files.append((st.st_mtime, st.st_size, e.path))
        except OSError:
            files = []
        files.sort()
        total = sum(f[1] for f in files)
        for mtime, size, path in files:
            orphan = now - mtime > ORPHAN_MINUTES * 60
            over = total > SPOOL_MAX_MB << 20
            if not (orphan or over):
                continue
            try:
                os.remove(path)
                total -= size
                self.stats["orphans" if orphan else "dropped"] += 1
            except OSError:
                pass
        if self.stats["dropped"]:
            log.debug("%d fichiers effacés sans analyse (YARA_SPOOL_MAX_MB)", self.stats["dropped"])
        prune_quarantine(self.quarantine)

    def write_status(self):
        self._save("state.json", self.state)
        self._save("status.json", {
            **self.stats, "rules": self.summary.get("rules", 0),
            "rule_files": self.summary.get("files", 0),
            "rule_errors": self.summary.get("errors", []),
            "updated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        })

    def run_once(self):
        self.reload_rules()
        alerts = []
        for rec in self.new_records():
            alerts += self.handle(rec)
        self.housekeeping()
        self.write_status()
        return alerts


def prune_quarantine(qdir, max_mb=None, days=None):
    max_mb = QUARANTINE_MAX_MB if max_mb is None else max_mb
    days = QUARANTINE_DAYS if days is None else days
    try:
        entries = sorted((e.stat().st_mtime, e.stat().st_size, e.path)
                         for e in os.scandir(qdir) if e.name.endswith(".bin.gz"))
    except OSError:
        return 0
    limit = time.time() - days * 86400
    total = sum(e[1] for e in entries)
    removed = 0
    for mtime, size, path in entries:
        if mtime >= limit and total <= max_mb << 20:
            continue
        for p in (path, path[:-len(".bin.gz")] + ".json"):
            try:
                os.remove(p)
            except OSError:
                pass
        total -= size
        removed += 1
    return removed


def main(argv=None):
    ap = argparse.ArgumentParser(description="Analyse Yara des fichiers extraits par Zeek")
    ap.add_argument("--check", action="store_true", help="compiler les règles et afficher le résumé")
    ap.add_argument("--scan", nargs="+", metavar="FICHIER", help="analyser des fichiers")
    ap.add_argument("--strict", action="store_true", help="avec --check : échec si un fichier est écarté")
    ap.add_argument("--rules", help="répertoire des règles (défaut : RULES_DIR)")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")

    global RULES_DIR
    if args.rules:
        RULES_DIR = args.rules

    if args.check or args.scan:
        rules, summary = load_rules()
        if args.check:
            print(json.dumps(summary, ensure_ascii=False, indent=1))
        if args.scan and rules is not None:
            for p in args.scan:
                found, errors = scan_file(rules, p, {"filename": os.path.basename(p)})
                print(json.dumps({"file": p, "matches": [{"member": mb, **m} for mb, m in found],
                                  "errors": errors}, ensure_ascii=False))
        if rules is None or (args.strict and summary["errors"]):
            return 1
        return 0

    scanner = Scanner()
    log.info("Analyse Yara : %s → %s (extraction %s)", os.path.join(ZEEK_LOG_DIR, "files.log"),
             ALERT_LOG, EXTRACT_DIR)
    scanner.reload_rules(force=True)
    while True:
        try:
            scanner.run_once()
        except Exception as e:  # noqa: BLE001 — le service ne s'arrête pas sur une erreur
            log.exception("Passage en échec : %s", e)
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    sys.exit(main())
