# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Nicolas Malok
"""
Profils de déploiement (docs/profils.md) : ce qui démarre en lite / full / lab,
cohérence entre les fichiers compose et scripts/profile.sh (sans Docker).
"""
import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
COMPOSE_FILES = ["docker-compose.yml", "docker-compose.sensors.yml", "docker-compose.data.yml"]

# Cœur du profil lite : services sans profil compose (le portail tourne en systemd)
LITE = {"zeek", "suricata", "goflow2", "filebeat", "elasticsearch", "prometheus",
        "node-exporter", "grafana", "beacon-detect", "yara-scan", "blackbox"}
FULL_EXTRA = {"kibana", "n8n"}
# Services hors bundles lite / full / lab, activés par leur propre profil
STANDALONE = {"ollama": ["ia"], "caddy": ["proxy"]}


def _services(name):
    return yaml.safe_load((ROOT / name).read_text(encoding="utf-8"))["services"]


def _active(services, profiles):
    return {s for s, d in services.items()
            if not d.get("profiles") or set(d["profiles"]) & set(profiles)}


def _profile_sh_options():
    text = (ROOT / "scripts" / "profile.sh").read_text(encoding="utf-8")
    return set(re.search(r'^OPTIONS="([^"]+)"', text, re.M).group(1).split())


def test_lite_is_the_core():
    services = _services("docker-compose.yml")
    assert _active(services, []) == LITE


def test_full_adds_kibana_and_n8n_only():
    services = _services("docker-compose.yml")
    assert _active(services, ["full"]) == LITE | FULL_EXTRA


def test_lab_starts_everything_but_ia_and_proxy():
    services = _services("docker-compose.yml")
    assert _active(services, ["lab"]) == set(services) - set(STANDALONE)
    for name, profiles in STANDALONE.items():
        assert services[name]["profiles"] == profiles


@pytest.mark.parametrize("name", COMPOSE_FILES)
def test_every_optional_service_is_in_lab_and_has_an_option(name):
    options = _profile_sh_options()
    for svc, d in _services(name).items():
        profiles = d.get("profiles")
        if not profiles or svc in STANDALONE:
            continue
        assert "lab" in profiles, f"{name}:{svc} doit faire partie du profil lab"
        own = set(profiles) - {"lab", "full"}
        assert own and own <= options, f"{name}:{svc} : option inconnue de scripts/profile.sh ({profiles})"


@pytest.mark.parametrize("name", ["docker-compose.sensors.yml", "docker-compose.data.yml"])
def test_split_files_follow_the_main_file(name):
    main = _services("docker-compose.yml")
    for svc, d in _services(name).items():
        assert d.get("profiles") == main[svc].get("profiles"), f"{name}:{svc}"


def test_profile_sh_options_all_exist_in_compose():
    profiles = set()
    for d in _services("docker-compose.yml").values():
        profiles |= set(d.get("profiles") or [])
    assert _profile_sh_options() <= profiles
