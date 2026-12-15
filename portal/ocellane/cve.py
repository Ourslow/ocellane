# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Nicolas Malok
"""
Références CVE des alertes.

Une alerte d'exploit porte souvent l'identifiant de la vulnérabilité visée. On le
retrouve à trois endroits, du plus sûr au moins sûr :

  « règle »     les métadonnées de la règle, recopiées dans l'EVE Suricata
                (`alert.metadata.cve`, écrit `CVE_2021_41773`) ;
  « index »     l'index des règles installées, construit par
                `scripts/cve-rules-index.py` (`reference:cve,…` et `metadata: cve …`
                de chaque règle, par SID) : seule source pour Snort, dont le JSON
                d'alerte ne recopie pas les références ;
  « signature » l'identifiant écrit dans le nom de la signature (« … (CVE-2021-44228) »).

`enrich(alert, source)` complète l'alerte normalisée avec `cves` (liste triée, sans
doublon, au format `CVE-AAAA-NNNN`) et `cve_source`. Fonctions pures : l'index est un
simple fichier JSON {sid: [cve, …]} lu une fois puis gardé en mémoire tant que le
fichier ne change pas.

Ce module ne dit pas si l'équipement visé est vulnérable : il ne fait que lire la
référence. Le croisement avec les versions vues sur le réseau relève de l'extension
(édition Pro, `docs/exposition-cve.md`).
"""

import json
import os
import re

NVD_URL = "https://nvd.nist.gov/vuln/detail/"
CVE_RE = re.compile(r"(?<![A-Za-z0-9])CVE[-_ ]?(\d{4})[-_ ](\d{4,7})(?!\d)", re.IGNORECASE)

DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")
INDEX_PATH = os.getenv("CVE_RULES_INDEX", os.path.join(DATA_DIR, "cve", "rules-index.json"))

_index_cache = {"path": None, "mtime": None, "data": {}}


def normalize(value):
    """'cve_2021_41773', 'CVE-2021-41773', '2021-41773' → 'CVE-2021-41773' ; None sinon."""
    if value is None:
        return None
    text = str(value).strip()
    m = CVE_RE.search(text) or re.fullmatch(r"(\d{4})[-_](\d{4,7})", text)
    return f"CVE-{m.group(1)}-{m.group(2)}" if m else None


def find_all(text):
    """Tous les identifiants CVE écrits dans un texte, normalisés, dans l'ordre d'apparition."""
    out = []
    for m in CVE_RE.finditer(str(text or "")):
        cve = f"CVE-{m.group(1)}-{m.group(2)}"
        if cve not in out:
            out.append(cve)
    return out


def from_metadata(meta):
    """Liste CVE des métadonnées EVE (`{"cve": ["CVE_2021_41773"]}`, liste ou chaîne)."""
    if not isinstance(meta, dict):
        return []
    raw = meta.get("cve") or meta.get("CVE") or []
    if isinstance(raw, str):
        raw = re.split(r"[\s,]+", raw)
    out = []
    for item in raw:
        cve = normalize(item)
        if cve and cve not in out:
            out.append(cve)
    return out


def load_index(path=None):
    """Index {sid (str): [cve, …]} des règles installées ; {} s'il est absent ou illisible."""
    path = path or INDEX_PATH
    try:
        mtime = os.path.getmtime(path)
    except OSError:
        return {}
    if _index_cache["path"] == path and _index_cache["mtime"] == mtime:
        return _index_cache["data"]
    try:
        with open(path, encoding="utf-8") as f:
            raw = json.load(f)
        rules = raw.get("rules", raw) if isinstance(raw, dict) else {}
        data = {str(sid): [c for c in (normalize(x) for x in cves) if c]
                for sid, cves in rules.items() if isinstance(cves, list)}
    except (OSError, ValueError, AttributeError):
        data = {}
    _index_cache.update({"path": path, "mtime": mtime, "data": data})
    return data


def lookup(alert, meta=None, index=None):
    """(cves, source) pour une alerte normalisée ; ([], None) si aucune référence."""
    found = from_metadata(meta)
    if found:
        return sorted(found), "règle"
    sid = alert.get("sid")
    if sid:
        idx = load_index() if index is None else index
        found = idx.get(str(sid)) or []
        if found:
            return sorted(set(found)), "index"
    found = find_all(alert.get("signature"))
    if found:
        return sorted(found), "signature"
    return [], None


def enrich(alert, meta=None, index=None):
    """Complète l'alerte sur place (`cves`, `cve_source`) et la renvoie. Idempotente."""
    if "cves" in alert:
        return alert
    alert["cves"], alert["cve_source"] = lookup(alert, meta, index)
    return alert


# ------------------------------------------------------------------ #
# Index des règles (scripts/cve-rules-index.py)                        #
# ------------------------------------------------------------------ #

_SID_RE = re.compile(r"\bsid\s*:\s*(\d+)\s*;")
_REF_RE = re.compile(r"\breference\s*:\s*cve\s*,\s*([^;]+);", re.IGNORECASE)
_META_RE = re.compile(r"\bmetadata\s*:\s*([^;]+);", re.IGNORECASE)


def parse_rules(lines):
    """{sid: [cve, …]} à partir de lignes de règles Snort/Suricata (les règles commentées comptent :
    elles peuvent être activées plus tard et leurs alertes resteraient sinon sans référence)."""
    out = {}
    for line in lines:
        text = line.strip().lstrip("#").strip()
        if not text or "sid" not in text:
            continue
        m = _SID_RE.search(text)
        if not m:
            continue
        cves = []
        for ref in _REF_RE.findall(text):
            cve = normalize(ref) or normalize(f"CVE-{ref.strip()}")
            if cve and cve not in cves:
                cves.append(cve)
        for meta in _META_RE.findall(text):
            for cve in find_all(meta):
                if cve not in cves:
                    cves.append(cve)
        if cves:
            out.setdefault(m.group(1), [])
            out[m.group(1)] = sorted(set(out[m.group(1)]) | set(cves))
    return out
