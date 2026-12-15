# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Nicolas Malok
"""
Tests de cohérence des fichiers de configuration du stack (pas de Docker
requis) : JSON/YAML valides et conventions du projet.
"""
import json
import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent

COMPOSE_FILES = sorted(ROOT.glob("docker-compose*.yml"))
DASHBOARDS = sorted((ROOT / "grafana" / "dashboards").glob("*.json"))
YAML_FILES = sorted(
    list((ROOT / "grafana" / "provisioning").rglob("*.y*ml"))
    + list((ROOT / "prometheus").rglob("*.yml"))
    + list((ROOT / "filebeat").glob("*.yml"))
    + [ROOT / "suricata" / "suricata.yaml"]
)


@pytest.mark.parametrize("path", DASHBOARDS, ids=lambda p: p.name)
def test_grafana_dashboard_is_valid(path):
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data.get("title"), f"{path.name} : titre manquant"
    assert data.get("uid"), f"{path.name} : uid manquant"
    assert isinstance(data.get("panels"), list)


def test_grafana_dashboard_uids_are_unique():
    uids = [json.loads(p.read_text(encoding="utf-8"))["uid"] for p in DASHBOARDS]
    assert len(uids) == len(set(uids)), "uid de dashboard dupliqué"


@pytest.mark.parametrize("path", YAML_FILES, ids=lambda p: str(p.relative_to(ROOT)))
def test_yaml_is_valid(path):
    with path.open(encoding="utf-8") as f:
        assert yaml.safe_load(f) is not None


@pytest.mark.parametrize("path", COMPOSE_FILES, ids=lambda p: p.name)
def test_compose_containers_are_prefixed(path):
    with path.open(encoding="utf-8") as f:
        compose = yaml.safe_load(f)
    services = compose.get("services") or {}
    assert services, f"{path.name} : aucun service"
    for name, svc in services.items():
        cname = (svc or {}).get("container_name")
        assert cname, f"{path.name} : service {name} sans container_name"
        assert cname.startswith("ocellane-"), f"{path.name} : {name} → {cname} (préfixe ocellane- attendu)"


def test_compose_files_do_not_hardcode_secrets():
    """Les mots de passe passent par ${VAR} depuis .env, jamais en clair."""
    suspicious = re.compile(r"(PASSWORD|SECRET|TOKEN)\s*[=:]\s*['\"]?[A-Za-z0-9]{8,}", re.I)
    for path in COMPOSE_FILES:
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if suspicious.search(line) and "${" not in line and not line.lstrip().startswith("#"):
                pytest.fail(f"{path.name}:{lineno} ressemble à un secret en clair : {line.strip()}")


def test_env_example_has_no_real_secrets():
    text = (ROOT / ".env.example").read_text(encoding="utf-8")
    assert "DRY_RUN=true" in text
    for lineno, line in enumerate(text.splitlines(), 1):
        if re.match(r"^\s*[A-Z_]*(PASSWORD|SECRET|TOKEN)[A-Z_]*=(.+)$", line):
            value = line.split("=", 1)[1].strip()
            assert value in ("", "changeme") or "change" in value.lower() or "votre" in value.lower(), \
                f".env.example:{lineno} contient une valeur qui ressemble à un vrai secret"


def _sids(path):
    return [int(s) for s in re.findall(r"\bsid\s*:\s*(\d+)", path.read_text(encoding="utf-8"))]


def test_snort_custom_sids_in_range():
    sids = _sids(ROOT / "snort" / "local.rules")
    assert sids, "aucune règle Snort custom"
    assert all(1000001 <= s <= 1000999 for s in sids), sorted(s for s in sids if not 1000001 <= s <= 1000999)
    assert len(sids) == len(set(sids)), "SID Snort dupliqué"


def test_suricata_custom_sids_in_range():
    sids = _sids(ROOT / "suricata" / "local.rules")
    assert sids, "aucune règle Suricata custom"
    assert all(2000001 <= s <= 2000999 for s in sids), sorted(s for s in sids if not 2000001 <= s <= 2000999)
    assert len(sids) == len(set(sids)), "SID Suricata dupliqué"


def _compose(path):
    with path.open(encoding="utf-8") as f:
        return yaml.safe_load(f)


@pytest.mark.parametrize("name", ["docker-compose.yml", "docker-compose.data.yml"], ids=str)
def test_caddy_is_opt_in_and_gets_every_caddyfile_variable(name):
    """Chaque {$VAR} du Caddyfile doit être fourni par le service caddy, et le
    proxy ne doit jamais démarrer sans le profil « proxy » (labo inchangé)."""
    caddyfile = (ROOT / "caddy" / "Caddyfile").read_text(encoding="utf-8")
    wanted = set(re.findall(r"\{\$([A-Z_]+)", caddyfile))
    assert wanted, "aucune variable dans le Caddyfile ?"
    caddy = _compose(ROOT / name)["services"]["caddy"]
    assert caddy.get("profiles") == ["proxy"]
    assert caddy.get("network_mode") == "host"
    provided = {e.split("=", 1)[0] for e in caddy["environment"]}
    assert wanted <= provided, f"{name} : variables manquantes pour Caddy : {sorted(wanted - provided)}"


@pytest.mark.parametrize("name,expected", [
    ("docker-compose.yml", ["${OCELLANE_PUBLIC_URL:+/grafana/}", "GF_AUTH_PROXY_ENABLED=${OCELLANE_PUBLIC_URL:+true}",
                            "SERVER_BASEPATH=${OCELLANE_PUBLIC_URL:+/kibana}", "--http-prefix=${OCELLANE_PUBLIC_URL:+/ntopng}",
                            "BASE_PATH=${OCELLANE_PUBLIC_URL:+netbox/}", "ARKIME__webBasePath=${ARKIME_WEB_BASE_PATH:-/}"]),
    ("docker-compose.data.yml", ["${OCELLANE_PUBLIC_URL:+/grafana/}", "GF_AUTH_PROXY_ENABLED=${OCELLANE_PUBLIC_URL:+true}",
                                 "SERVER_BASEPATH=${OCELLANE_PUBLIC_URL:+/kibana}", "BASE_PATH=${OCELLANE_PUBLIC_URL:+netbox/}"]),
    ("docker-compose.sensors.yml", ["--http-prefix=${OCELLANE_PUBLIC_URL:+/ntopng}", "ARKIME__webBasePath=${ARKIME_WEB_BASE_PATH:-/}"]),
], ids=lambda v: v if isinstance(v, str) else "")
def test_proxy_settings_are_conditional(name, expected):
    """Les sous-chemins et l'auth proxy n'existent que si OCELLANE_PUBLIC_URL
    est renseignée (${VAR:+…}) : le labo (variable vide) reste strictement inchangé."""
    text = (ROOT / name).read_text(encoding="utf-8")
    for token in expected:
        assert token in text, f"{name} : {token} absent"


def test_version_is_semver_and_in_changelog():
    version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
    assert re.fullmatch(r"\d+\.\d+\.\d+", version), version
    assert f"## {version}" in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")


def test_install_generates_every_required_compose_secret():
    """Chaque variable exigée par compose (${VAR:?}) et chaque secret du portail
    doit être généré par install.sh — sinon l'installation en une commande casse."""
    required = set()
    for path in COMPOSE_FILES:
        required |= set(re.findall(r"\$\{([A-Z_]+):\?", path.read_text(encoding="utf-8")))
    required |= {"FLASK_SECRET_KEY", "PORTAL_PASSWORD", "AUTOBLOCK_WEBHOOK_SECRET", "KIBANA_ENCRYPTION_KEY"}
    install = (ROOT / "install.sh").read_text(encoding="utf-8")
    generated = set(re.findall(r"env_set (?:\.env|portal/\.env)\s+([A-Z_]+)\s+\"\$\(gen_", install))
    assert required <= generated, f"non générés par install.sh : {sorted(required - generated)}"


def test_es_snapshot_repository_is_wired():
    """backup.sh/restore.sh utilisent un dépôt fs : le chemin doit être déclaré
    en path.repo et monté sur le volume es-snapshots dans les deux compose ES."""
    backup = (ROOT / "scripts" / "backup.sh").read_text(encoding="utf-8")
    restore = (ROOT / "scripts" / "restore.sh").read_text(encoding="utf-8")
    (repo_path,) = set(re.findall(r'ES_REPO_PATH="([^"]+)"', backup)) | set(re.findall(r'ES_REPO_PATH="([^"]+)"', restore))
    for name in ("docker-compose.yml", "docker-compose.data.yml"):
        es = _compose(ROOT / name)["services"]["elasticsearch"]
        assert f"path.repo={repo_path}" in es["environment"], name
        assert f"es-snapshots:{repo_path}" in es["volumes"], name
        assert "es-snapshots" in _compose(ROOT / name)["volumes"], name


def test_zeek_logs_are_json():
    zeek_scripts = list((ROOT / "zeek").rglob("*.zeek"))
    assert any("LogAscii::use_json" in p.read_text(encoding="utf-8") and "= T" in p.read_text(encoding="utf-8")
               for p in zeek_scripts), "LogAscii::use_json = T introuvable dans zeek/"


# ── Règles de détection et alertes ───────────────────────────────────────────

ALERT_RULES = ROOT / "grafana" / "provisioning" / "alerting" / "rules.yaml"


def _grafana_rules():
    data = yaml.safe_load(ALERT_RULES.read_text(encoding="utf-8"))
    return [r for g in data["groups"] for r in g["rules"]]


def test_grafana_alert_rules_are_evaluable():
    """Chaque expression référence une entrée existante : sans champ `expression`, Grafana
    rejette la règle (« no variable specified to reference ») et elle n'évalue jamais."""
    rules = _grafana_rules()
    uids = [r["uid"] for r in rules]
    assert len(uids) == len(set(uids)), "uid de règle dupliqué"
    for rule in rules:
        refs = [d["refId"] for d in rule["data"]]
        assert rule["condition"] in refs, f"{rule['uid']} : condition inconnue"
        for d in rule["data"]:
            model = d["model"]
            if d["datasourceUid"] != "__expr__":
                continue
            expression = model.get("expression")
            assert expression, f"{rule['uid']}/{d['refId']} : champ expression manquant"
            used = re.findall(r"\$(\w+)", expression) if model["type"] == "math" else [expression]
            for ref in used:
                assert ref in refs and ref != d["refId"], f"{rule['uid']}/{d['refId']} : référence {ref} inconnue"
            if model["type"] == "threshold":
                src = next(x for x in rule["data"] if x["refId"] == expression)
                assert src["datasourceUid"] == "__expr__", (
                    f"{rule['uid']} : le seuil doit porter sur une valeur réduite, pas sur une série brute")


def test_grafana_alert_rules_datasources_exist():
    ds = yaml.safe_load((ROOT / "grafana" / "provisioning" / "datasources" / "elasticsearch.yml").read_text(encoding="utf-8"))
    known = {d["uid"] for d in ds["datasources"]} | {"__expr__"}
    for rule in _grafana_rules():
        for d in rule["data"]:
            assert d["datasourceUid"] in known, f"{rule['uid']} : datasource {d['datasourceUid']} inconnue"


def test_autoblock_route_is_opt_in():
    """AutoBlock n'est joint que par une règle portant autoblock="true" ; aucune règle fournie ne le porte."""
    policies = yaml.safe_load((ROOT / "grafana" / "provisioning" / "alerting" / "notification_policies.yaml").read_text(encoding="utf-8"))
    routes = [r for p in policies["policies"] for r in p.get("routes", []) if r["receiver"] == "AutoBlock"]
    assert routes and all(r.get("matchers") == ['autoblock = "true"'] for r in routes)
    assert all("autoblock" not in (r.get("labels") or {}) for r in _grafana_rules())


def _ids_rules(path):
    return [line for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")]


@pytest.mark.parametrize("engine,low,high", [("snort", 1000001, 1000999), ("suricata", 2000001, 2000999)])
def test_ids_custom_rules_conventions(engine, low, high):
    rules = _ids_rules(ROOT / engine / "local.rules")
    assert rules
    sids = []
    for rule in rules:
        assert rule.startswith("alert ") and rule.rstrip().endswith(")"), f"{engine} : règle mal formée : {rule[:60]}"
        assert rule.count("(") >= 1 and rule.count('"') % 2 == 0, f"{engine} : guillemets non appariés : {rule[:60]}"
        sid = re.search(r"\bsid:(\d+);", rule)
        assert sid and re.search(r"\brev:\d+;", rule) and "msg:" in rule and "classtype:" in rule, rule[:60]
        sids.append(int(sid.group(1)))
    assert len(sids) == len(set(sids)), f"{engine} : SID dupliqué"
    assert all(low <= s <= high for s in sids), f"{engine} : SID hors plage {low}-{high}"


def test_snort_dns_tld_rules_anchor_the_end_of_name():
    for rule in _ids_rules(ROOT / "snort" / "local.rules"):
        if "suspicious TLD" in rule:
            assert re.search(r'content:"\|0\d\|\w+\|00\|"', rule), rule[:80]


def test_snort_rules_do_not_count_packets_of_established_flows():
    """flow:established + detection_filter sans autre condition compte des paquets, pas des événements."""
    for rule in _ids_rules(ROOT / "snort" / "local.rules"):
        if "detection_filter" in rule and "established" in rule:
            assert "content:" in rule or "dsize:" in rule, rule[:90]


def test_every_zeek_script_is_loaded_or_explicitly_disabled():
    local = (ROOT / "zeek" / "local.zeek").read_text(encoding="utf-8")
    for script in sorted((ROOT / "zeek" / "scripts").glob("*.zeek")):
        stem = script.stem
        loaded = re.search(rf"^@load \./scripts/{re.escape(stem)}(\.zeek)?\s*$", local, re.M)
        disabled = re.search(rf"^# @load \./scripts/{re.escape(stem)}(\.zeek)?\s*$", local, re.M)
        assert loaded or disabled, f"{script.name} : ni chargé ni désactivé explicitement dans local.zeek"


def test_zeek_notices_used_by_grafana_exist_in_scripts():
    declared = set()
    for script in (ROOT / "zeek" / "scripts").glob("*.zeek"):
        text = script.read_text(encoding="utf-8")
        module = re.search(r"^module (\w+);", text, re.M)
        for block in re.findall(r"redef enum Notice::Type \+= \{([^}]*)\}", text):
            declared |= {f"{module.group(1)}::{n.strip()}" for n in block.split(",") if n.strip()}
    used = set(re.findall(r'note\.keyword:\\"([\w:]+)\\"', ALERT_RULES.read_text(encoding="utf-8")))
    custom = {n for n in used if not n.startswith("SSL::")}      # SSL::* : policy Zeek expiring-certs
    assert custom and custom <= declared, f"notices inconnues des scripts : {custom - declared}"


def _attack():
    import importlib.util
    spec = importlib.util.spec_from_file_location("attack_under_test", ROOT / "portal" / "ocellane" / "attack.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize("engine", ["snort", "suricata"])
def test_ids_rules_mitre_metadata_matches_portal_catalog(engine):
    """Les métadonnées ATT&CK des règles maison et le catalogue du portail disent la même chose,
    et chaque règle maison est connue du catalogue (rattachée ou classée hygiène)."""
    attack = _attack()
    for rule in _ids_rules(ROOT / engine / "local.rules"):
        sid = re.search(r"\bsid:(\d+);", rule).group(1)
        entry = attack._CATALOG.get((engine, sid))
        assert entry, f"{engine} {sid} : absent de portal/ocellane/attack.py (DETECTIONS)"
        tech = entry[3]
        key = "mitre_technique_id" if engine == "suricata" else "mitre_technique"
        found = re.search(rf"\b{key} (T\d{{4}}(?:\.\d{{3}})?)\b", rule)
        if tech is None:
            assert not found, f"{engine} {sid} : hygiène dans le catalogue, technique dans la règle"
            continue
        assert found and found.group(1) == tech, f"{engine} {sid} : {found and found.group(1)} ≠ {tech}"
        tactic_id = attack.TACTIC_BY_NAME[entry[4] or attack.TECHNIQUES[tech][2]][0]
        tkey = "mitre_tactic_id" if engine == "suricata" else "mitre_tactic"
        assert re.search(rf"\b{tkey} {tactic_id}\b", rule), f"{engine} {sid} : tactique ≠ {tactic_id}"


def test_grafana_rules_mitre_labels_match_portal_catalog():
    attack = _attack()
    with (ROOT / "grafana" / "provisioning" / "alerting" / "rules.yaml").open(encoding="utf-8") as f:
        groups = yaml.safe_load(f)["groups"]
    for rule in (r for g in groups for r in g["rules"]):
        entry = attack._CATALOG.get(("grafana", rule["uid"]))
        labels = rule.get("labels") or {}
        if entry and entry[3]:
            assert labels.get("mitre_technique") == entry[3], rule["uid"]
            assert labels.get("mitre_tactic") == (entry[4] or attack.TECHNIQUES[entry[3]][2]), rule["uid"]
        else:
            assert "mitre_technique" not in labels, rule["uid"]


def test_beacon_detect_mitre_matches_portal_catalog():
    attack = _attack()
    src = (ROOT / "beacon-detect" / "beacon_detect.py").read_text(encoding="utf-8")
    pairs = dict(re.findall(r'^\s+"(\w+)":\s+\("[^"]+", "(T[\d.]+)"\),', src, re.M))
    expected = {k: t for (s, k, _, t, _) in attack.DETECTIONS if s == "beacon"}
    assert pairs == expected


def test_zeek_notices_in_attack_catalog_exist():
    """Les notices maison du catalogue ATT&CK sont bien déclarées par un script Zeek."""
    attack = _attack()
    declared = set()
    for script in (ROOT / "zeek" / "scripts").glob("*.zeek"):
        text = script.read_text(encoding="utf-8")
        module = re.search(r"^module (\w+);", text, re.M)
        enum = re.search(r"redef enum Notice::Type \+= \{([^}]*)\}", text, re.S)
        if module and enum:
            declared |= {f"{module.group(1)}::{n.strip()}" for n in enum.group(1).split(",") if n.strip()}
    custom = {k for (s, k, *_) in attack.DETECTIONS if s == "zeek" and not k.startswith("SSL::")}
    assert custom and custom <= declared, custom - declared
