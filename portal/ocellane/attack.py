# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Nicolas Malok
"""
Rattachement des alertes au référentiel MITRE ATT&CK (Enterprise).

Chaque alerte d'Ocellane reçoit une tactique et une technique, quelle que soit sa source :
règles Snort et Suricata (maison ou tierces), notices Zeek, détections beacon-detect,
règles Yara appliquées aux fichiers extraits, règles d'alerte Grafana. Trois niveaux, du plus sûr au moins sûr :

  « règle »      la règle porte elle-même les métadonnées ATT&CK (EVE Suricata, meta Yara) ;
  « catalogue »  la détection est connue d'Ocellane (SID maison, notice Zeek, balise,
                 règle Grafana) et rattachée ici ;
  « déduit »     règle tierce sans métadonnées : rattachement par sa classe (classtype)
                 ou le préfixe de sa signature ; règle Yara tierce : fichier malveillant
                 transféré (T1105). Approximatif, affiché comme tel.

Fonctions pures, sans Elasticsearch (sauf `observed`) : `classify(alert)` renvoie
(tactique, technique), `enrich(alert)` complète l'alerte normalisée. Les noms de tactique
sont les noms anglais officiels (« Lateral Movement »), les techniques des ID « T1021.002 ».
"""

import re

# ------------------------------------------------------------------ #
# Référentiel                                                          #
# ------------------------------------------------------------------ #

ATTACK_URL = "https://attack.mitre.org"

# Ordre de la matrice Enterprise.
TACTICS = [
    ("TA0043", "Reconnaissance",       "Reconnaissance"),
    ("TA0042", "Resource Development", "Préparation des ressources"),
    ("TA0001", "Initial Access",       "Accès initial"),
    ("TA0002", "Execution",            "Exécution"),
    ("TA0003", "Persistence",          "Persistance"),
    ("TA0004", "Privilege Escalation", "Élévation de privilèges"),
    ("TA0005", "Defense Evasion",      "Contournement des défenses"),
    ("TA0006", "Credential Access",    "Accès aux identifiants"),
    ("TA0007", "Discovery",            "Découverte"),
    ("TA0008", "Lateral Movement",     "Mouvement latéral"),
    ("TA0009", "Collection",           "Collecte"),
    ("TA0011", "Command and Control",  "Commande et contrôle"),
    ("TA0010", "Exfiltration",         "Exfiltration"),
    ("TA0040", "Impact",               "Impact"),
]
TACTIC_BY_ID   = {t[0]: t for t in TACTICS}
TACTIC_BY_NAME = {t[1]: t for t in TACTICS}
# Clé de recherche tolérante : « Command_And_Control », « CommandAndControl », « command and control ».
_TACTIC_KEY = {re.sub(r"[^a-z]", "", t[1].lower()): t for t in TACTICS}

# Techniques utilisées par les détections d'Ocellane et par les rattachements déduits.
# id → (nom anglais, libellé français, tactique principale)
TECHNIQUES = {
    "T1595":     ("Active Scanning",                                  "Balayage actif",                         "Reconnaissance"),
    "T1595.001": ("Active Scanning: Scanning IP Blocks",              "Balayage de plages d'adresses",          "Reconnaissance"),
    "T1595.002": ("Active Scanning: Vulnerability Scanning",           "Recherche de vulnérabilités",            "Reconnaissance"),
    "T1190":     ("Exploit Public-Facing Application",                "Exploitation d'un service exposé",       "Initial Access"),
    "T1189":     ("Drive-by Compromise",                              "Compromission par navigation",           "Initial Access"),
    "T1566.001": ("Phishing: Spearphishing Attachment",               "Pièce jointe piégée",                    "Initial Access"),
    "T1059.001": ("Command and Scripting Interpreter: PowerShell",    "Commandes PowerShell",                   "Execution"),
    "T1059.004": ("Command and Scripting Interpreter: Unix Shell",    "Commandes shell Unix",                   "Execution"),
    "T1204.002": ("User Execution: Malicious File",                   "Ouverture d'un fichier piégé",           "Execution"),
    "T1505.003": ("Server Software Component: Web Shell",             "Webshell",                               "Persistence"),
    "T1036.007": ("Masquerading: Double File Extension",              "Double extension de fichier",            "Defense Evasion"),
    "T1218.005": ("System Binary Proxy Execution: Mshta",             "Exécution par mshta (HTA)",              "Defense Evasion"),
    "T1110":     ("Brute Force",                                      "Force brute",                            "Credential Access"),
    "T1110.001": ("Brute Force: Password Guessing",                   "Devinette de mots de passe",             "Credential Access"),
    "T1040":     ("Network Sniffing",                                 "Écoute du réseau",                       "Credential Access"),
    "T1018":     ("Remote System Discovery",                          "Découverte des hôtes distants",          "Discovery"),
    "T1046":     ("Network Service Discovery",                        "Découverte des services réseau",         "Discovery"),
    "T1016.001": ("System Network Configuration Discovery: Internet Connection Discovery",
                  "Découverte de la connexion Internet",                                                      "Discovery"),
    "T1021":     ("Remote Services",                                  "Services distants",                      "Lateral Movement"),
    "T1021.001": ("Remote Services: Remote Desktop Protocol",         "Bureau à distance (RDP)",                "Lateral Movement"),
    "T1021.002": ("Remote Services: SMB/Windows Admin Shares",        "Partages SMB d'administration",          "Lateral Movement"),
    "T1021.003": ("Remote Services: Distributed Component Object Model", "DCOM / DCE-RPC",                    "Lateral Movement"),
    "T1021.006": ("Remote Services: Windows Remote Management",       "Administration WinRM",                   "Lateral Movement"),
    "T1071":     ("Application Layer Protocol",                       "Protocole applicatif",                   "Command and Control"),
    "T1071.001": ("Application Layer Protocol: Web Protocols",        "Canal sur HTTP(S)",                      "Command and Control"),
    "T1071.004": ("Application Layer Protocol: DNS",                  "Canal sur DNS",                          "Command and Control"),
    "T1105":     ("Ingress Tool Transfer",                            "Transfert d'outil malveillant",          "Command and Control"),
    "T1090.003": ("Proxy: Multi-hop Proxy",                           "Relais en cascade (Tor…)",               "Command and Control"),
    "T1568.002": ("Dynamic Resolution: Domain Generation Algorithms", "Domaines générés (DGA)",                 "Command and Control"),
    "T1571":     ("Non-Standard Port",                                "Port non standard",                      "Command and Control"),
    "T1573":     ("Encrypted Channel",                                "Canal chiffré",                          "Command and Control"),
    "T1048":     ("Exfiltration Over Alternative Protocol",           "Exfiltration par un autre protocole",    "Exfiltration"),
    "T1496":     ("Resource Hijacking",                               "Détournement de ressources (minage)",    "Impact"),
    "T1498":     ("Network Denial of Service",                        "Déni de service réseau",                 "Impact"),
    "T1499":     ("Endpoint Denial of Service",                       "Déni de service d'un hôte",              "Impact"),
    "T1499.001": ("Endpoint Denial of Service: OS Exhaustion Flood",  "Saturation du système (SYN flood)",      "Impact"),
}


def technique_url(tech):
    """Lien vers la fiche ATT&CK d'une technique (T1021.002 → /techniques/T1021/002/)."""
    return f"{ATTACK_URL}/techniques/{tech.replace('.', '/')}/" if tech else None


def tactic_name(value):
    """Nom officiel d'une tactique depuis un nom approché ou un ID ; None si inconnue."""
    if not value:
        return None
    value = str(value).strip()
    if value.upper() in TACTIC_BY_ID:
        return TACTIC_BY_ID[value.upper()][1]
    t = _TACTIC_KEY.get(re.sub(r"[^a-z]", "", value.lower()))
    return t[1] if t else None


def _tech_id(value):
    m = re.match(r"^\s*(T\d{4}(?:\.\d{3})?)\b", str(value or ""), re.I)
    return m.group(1).upper() if m else None


# ------------------------------------------------------------------ #
# Catalogue des détections d'Ocellane                                  #
# ------------------------------------------------------------------ #
# (source, clé, libellé, technique ou None, tactique si la technique en a plusieurs)
# Technique None : détection d'hygiène ou de conformité, hors ATT&CK (affichée à part).

DETECTIONS = [
    # Snort 3 — snort/local.rules (SID 1000001-1000999 ; alert_json ne restitue pas les métadonnées)
    ("snort", "1000001", "Balayage ICMP interne",                    "T1018", None),
    ("snort", "1000002", "Force brute SSH",                          "T1110.001", None),
    ("snort", "1000003", "Requêtes DNS vers un TLD suspect (.xyz)",  "T1071.004", None),
    ("snort", "1000004", "Requêtes DNS vers un TLD suspect (.info)", "T1071.004", None),
    ("snort", "1000005", "Requêtes DNS vers un TLD suspect (.top)",  "T1071.004", None),
    ("snort", "1000006", "Requêtes DNS vers un TLD suspect (.biz)",  "T1071.004", None),
    ("snort", "1000007", "Identifiants en clair sur HTTP",           "T1040", None),
    ("snort", "1000008", "Gros envoi sortant (exfiltration possible)", "T1048", None),
    ("snort", "1000009", "Connexions vers des ports non standard",   "T1571", None),
    ("snort", "1000010", "User-Agent d'outil en ligne de commande",  "T1071.001", None),
    ("snort", "1000011", "Balayage ICMP depuis l'extérieur",         "T1595.001", None),
    ("snort", "1000012", "Réponses ICMP sortantes en volume",        "T1595.001", None),
    ("snort", "1000013", "Nouveaux flux TCP vers le serveur surveillé", "T1595", None),
    ("snort", "1000014", "Requêtes HTTP en volume vers le serveur surveillé", "T1595", None),
    ("snort", "1000015", "Tentatives SSH vers le serveur surveillé", "T1110.001", None),
    ("snort", "1000016", "Balayage de ports du serveur surveillé",   "T1595", None),
    ("snort", "1000017", "SYN flood vers HTTP",                      "T1499.001", None),
    # Suricata 7 — suricata/local.rules (SID 2000001-2000999 ; métadonnées aussi dans la règle)
    ("suricata", "2000001", "Balayage ICMP depuis l'extérieur",      "T1595.001", None),
    ("suricata", "2000002", "Force brute SSH",                       "T1110.001", None),
    ("suricata", "2000003", "Tunnel DNS possible (requêtes longues)", "T1071.004", None),
    ("suricata", "2000004", "TLS 1.0 obsolète",                      None, None),
    ("suricata", "2000005", "TLS 1.1 obsolète",                      None, None),
    ("suricata", "2000006", "Mot de passe en clair dans un POST HTTP", "T1040", None),
    ("suricata", "2000007", "Gros envoi sortant (exfiltration possible)", "T1048", None),
    # Zeek — notices (zeek/scripts/, frameworks chargés par zeek/local.zeek)
    ("zeek", "PortScan::Port_Scan_Detected",               "Balayage de ports",                   "T1046", None),
    ("zeek", "DNSEntropy::High_Entropy_DNS",               "Domaines à forte entropie (DGA)",     "T1568.002", None),
    ("zeek", "LateralMovement::Lateral_SMB_Access",        "Mouvement latéral SMB",               "T1021.002", None),
    ("zeek", "LateralMovement::Lateral_RDP_Access",        "Mouvement latéral RDP",               "T1021.001", None),
    ("zeek", "LateralMovement::Lateral_DCE_RPC_Access",    "Mouvement latéral DCE/RPC",           "T1021.003", None),
    ("zeek", "LateralMovement::Lateral_WinRM_Access",      "Mouvement latéral WinRM",             "T1021.006", None),
    ("zeek", "SSL::Certificate_Expired",                   "Certificat TLS expiré",               None, None),
    ("zeek", "SSL::Certificate_Expires_Soon",              "Certificat TLS proche de l'expiration", None, None),
    ("zeek", "SSL::Certificate_Not_Valid_Yet",             "Certificat TLS pas encore valide",    None, None),
    ("zeek", "SSL::Invalid_Server_Cert",                   "Certificat TLS invalide",             None, None),
    # beacon-detect — index ocellane-beacons-* (champ detection_type)
    ("beacon", "beaconing",       "Communication périodique (balise)",  "T1071", None),
    ("beacon", "long_connection", "Connexion anormalement longue",      "T1571", None),
    ("beacon", "dns_tunneling",   "Tunnel DNS (requêtes encodées)",     "T1071.004", None),
    # Yara — yara/rules/ocellane/ocellane.yar (SID 3000001-3000999, meta mitre_* aussi dans la règle)
    ("yara", "3000001", "Fichier de test antivirus EICAR",              None, None),
    ("yara", "3000002", "Commande PowerShell encodée",                  "T1059.001", None),
    ("yara", "3000003", "Document Office à macro automatique",          "T1566.001", None),
    ("yara", "3000004", "PDF à contenu actif (JavaScript, lancement)",  "T1204.002", None),
    ("yara", "3000005", "Webshell PHP",                                 "T1505.003", None),
    ("yara", "3000006", "Application HTA qui lance des commandes",      "T1218.005", None),
    ("yara", "3000007", "Exécutable à double extension",                "T1036.007", None),
    ("yara", "3000008", "Logiciel de minage",                           "T1496", None),
    ("yara", "3000009", "Script de shell inversé",                      "T1059.004", None),
    # Grafana — grafana/provisioning/alerting/rules.yaml (labels mitre_*)
    ("grafana", "ocellane-zeek-portscan",      "Alerte « Scan de ports »",             "T1046", None),
    ("grafana", "ocellane-zeek-dga",           "Alerte « Domaines à forte entropie »", "T1568.002", None),
    ("grafana", "ocellane-zeek-lateral",       "Alerte « Mouvement latéral »",         "T1021", None),
    ("grafana", "ocellane-zeek-volume-anomaly", "Alerte « Anomalie de volume »",       None, None),
    ("grafana", "ocellane-suricata-spike",     "Alerte « Pic d'alertes Suricata »",    None, None),
    ("grafana", "ocellane-zeek-cert",          "Alerte « Certificat TLS »",            None, None),
]

SOURCE_LABELS = {
    "snort": "Snort", "suricata": "Suricata", "zeek": "Zeek",
    "beacon": "beacon-detect", "yara": "Yara", "grafana": "Grafana",
}

_CATALOG = {(d[0], d[1]): d for d in DETECTIONS}

# Rattachements déduits pour les règles tierces sans métadonnées : classtype (nom court
# ou description, telle que Snort et Suricata l'écrivent), puis préfixe de signature.
_CLASSTYPES = {
    "network-scan":            "T1046",
    "detection of a network scan": "T1046",
    "web-application-attack":  "T1190",
    "web application attack":  "T1190",
    "attempted-dos":           "T1499",
    "attempted denial of service": "T1499",
    "successful-dos":          "T1499",
    "denial of service":       "T1499",
    "denial-of-service":       "T1499",
    "trojan-activity":         "T1071",
    "a network trojan was detected": "T1071",
    "command-and-control":     "T1071",
    "malware command and control activity detected": "T1071",
    "domain-c2":               "T1071.004",
    "domain observed used for c2 detected": "T1071.004",
    "coin-mining":             "T1496",
    "crypto currency mining activity detected": "T1496",
    "exploit-kit":             "T1189",
    "exploit kit activity detected": "T1189",
    "external-ip-check":       "T1016.001",
    "device retrieving external ip address detected": "T1016.001",
}
_SIGNATURE_PREFIXES = [
    ("ET SCAN ",       "T1046"),
    ("GPL SCAN ",      "T1046"),
    ("ET DOS ",        "T1498"),
    ("GPL DOS ",       "T1498"),
    ("ET TOR ",        "T1090.003"),
    ("ET COINMINER ",  "T1496"),
    ("ET WEB_SERVER ", "T1190"),
    ("ET WEB_SPECIFIC_APPS ", "T1190"),
]


def _sid(alert):
    sid = alert.get("sid")
    if sid in (None, ""):
        m = re.match(r"^\d+:(\d+)", str(alert.get("rule") or ""))
        sid = m.group(1) if m else None
    try:
        return str(int(sid)) if sid not in (None, "") else None
    except (TypeError, ValueError):
        return None


def _resolve(alert):
    """(tactique, technique, source) ou (None, None, None)."""
    engine = (alert.get("engine") or "").lower()

    # 1. Métadonnées de la règle (EVE Suricata) : la règle fait foi si la technique est valide.
    tech = _tech_id(alert.get("mitre_tech"))
    tactic = tactic_name(alert.get("mitre_tactic"))
    if tech:
        known = TECHNIQUES.get(tech)
        return tactic or (known[2] if known else None), tech, "règle"

    # 2. Catalogue d'Ocellane : SID maison, notice Zeek, type de balise, règle Grafana.
    if engine in ("snort", "suricata", "yara"):
        key = _sid(alert)
    else:
        key = str(alert.get("signature") or alert.get("note") or alert.get("detection_type")
                  or alert.get("rule_uid") or "").strip()
    entry = _CATALOG.get((engine, key)) if key else None
    if entry:
        if not entry[3]:
            return None, None, None
        return entry[4] or TECHNIQUES[entry[3]][2], entry[3], "catalogue"

    # 3. Règles tierces : classtype, puis préfixe de signature.
    if engine in ("snort", "suricata"):
        tech = _CLASSTYPES.get(str(alert.get("category") or "").strip().lower())
        if not tech:
            sig = str(alert.get("signature") or "")
            tech = next((t for p, t in _SIGNATURE_PREFIXES if sig.startswith(p)), None)
        if tech:
            return TECHNIQUES[tech][2], tech, "déduit"

    # Règle Yara tierce sans métadonnées : un fichier malveillant a traversé le réseau.
    if engine == "yara" and not tactic:
        return TECHNIQUES["T1105"][2], "T1105", "déduit"

    # Tactique seule dans la règle, sans technique.
    if tactic:
        return tactic, None, "règle"
    return None, None, None


def classify(alert):
    """(tactique, technique) d'une alerte normalisée : nom anglais de la tactique
    (« Lateral Movement ») et ID de technique (« T1021.002 »), ou (None, None).

    `alert` est une alerte de es_client (engine snort/suricata, sid ou rule, signature,
    category, mitre_tactic, mitre_tech), ou {"engine": "zeek", "signature": note Zeek},
    {"engine": "beacon", "signature": detection_type}, {"engine": "grafana", "signature": uid},
    ou une correspondance Yara {"engine": "yara", "sid", "mitre_tech", "mitre_tactic"}."""
    tactic, tech, _ = _resolve(alert)
    return tactic, tech


def enrich(alert):
    """Complète l'alerte sur place et la renvoie : mitre_tactic, mitre_tech,
    mitre_tactic_id, mitre_tech_name, mitre_source (« règle », « catalogue », « déduit »).
    Idempotente : une alerte déjà complétée (mitre_source présent) est renvoyée telle quelle."""
    if "mitre_source" in alert:
        return alert
    tactic, tech, source = _resolve(alert)
    alert["mitre_tactic"]    = tactic
    alert["mitre_tech"]      = tech
    alert["mitre_tactic_id"] = TACTIC_BY_NAME[tactic][0] if tactic in TACTIC_BY_NAME else None
    alert["mitre_tech_name"] = TECHNIQUES[tech][0] if tech in TECHNIQUES else None
    alert["mitre_source"]    = source
    return alert


# ------------------------------------------------------------------ #
# Matrice de couverture                                                #
# ------------------------------------------------------------------ #

def coverage(observed=None):
    """Matrice : une colonne par tactique, avec ses techniques couvertes par Ocellane.

    `observed` : {technique: nombre d'alertes sur la période} (voir `observed`).
    Retourne {"tactics": [...], "hygiene": [...], "summary": {...}}."""
    observed = observed or {}
    by_tech = {}
    hygiene = []
    for source, key, label, tech, tactic in DETECTIONS:
        det = {"source": source, "source_label": SOURCE_LABELS[source], "key": key, "label": label}
        if not tech:
            hygiene.append(det)
            continue
        t = tactic or TECHNIQUES[tech][2]
        by_tech.setdefault((t, tech), []).append(det)

    # Techniques vues dans les alertes (règles tierces) sans détection maison : affichées aussi.
    for tech, n in observed.items():
        if n and tech in TECHNIQUES and not any(k[1] == tech for k in by_tech):
            by_tech[(TECHNIQUES[tech][2], tech)] = []

    columns = []
    for tid, name, label in TACTICS:
        techs = []
        for (t, tech), dets in sorted(by_tech.items(), key=lambda kv: kv[0][1]):
            if t != name:
                continue
            en, fr, _ = TECHNIQUES[tech]
            techs.append({
                "id": tech, "name": en, "label": fr, "url": technique_url(tech),
                "detections": dets, "observed": int(observed.get(tech, 0)),
            })
        columns.append({"id": tid, "name": name, "label": label,
                        "url": f"{ATTACK_URL}/tactics/{tid}/", "techniques": techs,
                        "observed": sum(x["observed"] for x in techs)})
    all_techs = [x for c in columns for x in c["techniques"]]
    return {
        "tactics": columns,
        "hygiene": hygiene,
        "summary": {
            "tactics_covered": sum(1 for c in columns if any(x["detections"] for x in c["techniques"])),
            "tactics_total":   len(TACTICS),
            "techniques":      sum(1 for x in all_techs if x["detections"]),
            "detections":      sum(len(x["detections"]) for x in all_techs),
            "observed_techniques": sum(1 for x in all_techs if x["observed"]),
            "observed_alerts": sum(x["observed"] for x in all_techs),
        },
    }


def observed(hours=24):
    """Nombre d'alertes par technique sur la période, toutes sources confondues.
    Retourne ({technique: n}, erreur | None). Une source injoignable n'annule pas les autres."""
    from ocellane import es_client   # import tardif : module pur pour les autres appelants

    since = {"range": {"@timestamp": {"gte": f"now-{int(hours)}h"}}}
    counts, errors = {}, []

    def add(tech, n):
        if tech and n:
            counts[tech] = counts.get(tech, 0) + int(n)

    def terms(index, query, field, size=200):
        body = {"size": 0, "query": query,
                "aggs": {"k": {"terms": {"field": field, "size": size}}}}
        try:
            r = es_client._es(f"/{index}/_search?ignore_unavailable=true&allow_no_indices=true", body)
            r.raise_for_status()
            return [(b["key"], b["doc_count"]) for b in
                    r.json().get("aggregations", {}).get("k", {}).get("buckets", [])]
        except Exception as e:  # noqa: BLE001 — une source en échec ne bloque pas la matrice
            errors.append(f"{index} : {str(e)[:80]}")
            return []

    # Suricata : par SID, classtype et signature pour retrouver le rattachement complet de chaque règle.
    sur_q = {"bool": {"filter": [{"term": {"event_type": "alert"}}, since]}}
    body = {"size": 0, "query": sur_q, "aggs": {"k": {"multi_terms": {"size": 500, "terms": [
        {"field": "alert.signature_id"},
        {"field": "alert.category.keyword", "missing": ""},
        {"field": "alert.signature.keyword", "missing": ""},
        {"field": "alert.metadata.mitre_technique_id.keyword", "missing": ""},
    ]}}}}
    try:
        r = es_client._es("/suricata-*/_search?ignore_unavailable=true&allow_no_indices=true", body)
        r.raise_for_status()
        for b in r.json().get("aggregations", {}).get("k", {}).get("buckets", []):
            sid, cat, sig, tech = (list(b["key"]) + ["", "", "", ""])[:4]
            add(classify({"engine": "suricata", "sid": sid, "category": cat,
                          "signature": sig, "mitre_tech": tech or None})[1], b["doc_count"])
    except Exception as e:  # noqa: BLE001
        errors.append(f"suricata-* : {str(e)[:80]}")

    # Snort : par règle (gid:sid:rev), classe et message.
    body = {"size": 0, "query": {"bool": {"filter": [{"exists": {"field": "rule"}}, since]}},
            "aggs": {"k": {"multi_terms": {"size": 500, "terms": [
                {"field": "rule.keyword"},
                {"field": "class.keyword", "missing": ""},
                {"field": "msg.keyword", "missing": ""},
            ]}}}}
    try:
        r = es_client._es("/snort-*/_search?ignore_unavailable=true&allow_no_indices=true", body)
        r.raise_for_status()
        for b in r.json().get("aggregations", {}).get("k", {}).get("buckets", []):
            rule, cat, sig = (list(b["key"]) + ["", "", ""])[:3]
            add(classify({"engine": "snort", "rule": rule, "category": cat, "signature": sig})[1],
                b["doc_count"])
    except Exception as e:  # noqa: BLE001
        errors.append(f"snort-* : {str(e)[:80]}")

    # Zeek : notices.
    zq = {"bool": {"filter": [{"exists": {"field": "note"}}, since]}}
    for note, n in terms("zeek-*", zq, "note.keyword"):
        add(classify({"engine": "zeek", "signature": note})[1], n)

    # beacon-detect.
    for kind, n in terms("ocellane-beacons-*", {"bool": {"filter": [since]}}, "detection_type.keyword"):
        add(classify({"engine": "beacon", "signature": kind})[1], n)

    # Yara (yara-scan) : par SID et technique portée par la règle.
    body = {"size": 0, "query": sur_q, "aggs": {"k": {"multi_terms": {"size": 500, "terms": [
        {"field": "alert.signature_id"},
        {"field": "alert.metadata.mitre_technique_id.keyword", "missing": ""},
    ]}}}}
    try:
        r = es_client._es("/yara-*/_search?ignore_unavailable=true&allow_no_indices=true", body)
        r.raise_for_status()
        for b in r.json().get("aggregations", {}).get("k", {}).get("buckets", []):
            sid, tech = (list(b["key"]) + ["", ""])[:2]
            add(classify({"engine": "yara", "sid": sid, "mitre_tech": tech or None})[1], b["doc_count"])
    except Exception as e:  # noqa: BLE001
        errors.append(f"yara-* : {str(e)[:80]}")

    return counts, ("; ".join(errors) if errors else None)
