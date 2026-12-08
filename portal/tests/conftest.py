# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Nicolas Malok
"""
Fixtures communes aux tests du portail.

L'environnement est fixé AVANT tout import de `config` (qui lit os.environ à
l'import) : édition Core (OLLAMA_URL vide), pas de Proxmox, services
Ocellane pointés sur un port fermé (127.0.0.1:9) pour que tout appel réseau
échoue immédiatement au lieu d'attendre un timeout. load_dotenv() n'écrase
jamais une variable déjà définie, donc un .env local ne perturbe pas les tests.
"""
import os
import sys

_PORTAL_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _PORTAL_DIR not in sys.path:
    sys.path.insert(0, _PORTAL_DIR)

_TEST_ENV = {
    "FLASK_SECRET_KEY": "test-secret-key",
    "FLASK_DEBUG": "false",
    "PORTAL_USERNAME": "admin",
    "PORTAL_PASSWORD": "test-password",
    "PROXMOX_HOST": "",
    "ESXI_HOST": "",
    "OLLAMA_URL": "",
    "OCELLANE_ES_URL": "http://127.0.0.1:9",
    "OCELLANE_GRAFANA_URL": "http://127.0.0.1:9",
    "OCELLANE_PROMETHEUS_URL": "http://127.0.0.1:9",
    "OCELLANE_AUTOBLOCK_URL": "http://127.0.0.1:9",
    "OCELLANE_BLACKBOX_URL": "",
    "OCELLANE_KIBANA_URL": "",
    "OCELLANE_NTOPNG_URL": "",
    "OCELLANE_ARKIME_URL": "",
    "OCELLANE_NETBOX_URL": "",
    "NETBOX_TOKEN": "",
    "NETBOX_TOKEN_KEY": "",
    "THRESHOLD_WEBHOOK_URL": "",
    "LICENSE_KEY": "",
    "LICENSE_ENFORCE": "false",
    # Édition Community pure, même si un paquet Pro est cloné dans pro/ sur le poste de développement
    "OCELLANE_PRO": "off",
}
os.environ.update(_TEST_ENV)

import pytest  # noqa: E402

from ocellane import hostgroups, thresholds, dashboard_layout, users, license as nw_license  # noqa: E402


@pytest.fixture(autouse=True)
def data_dir(tmp_path, monkeypatch):
    """Redirige tous les fichiers de données du portail vers un répertoire
    temporaire : aucun test ne touche portal/data/."""
    d = tmp_path / "data"
    d.mkdir()
    monkeypatch.setattr(hostgroups, "DATA_DIR", str(d))
    monkeypatch.setattr(hostgroups, "STORE_PATH", str(d / "hostgroups.json"))
    monkeypatch.setattr(thresholds, "DATA_DIR", str(d))
    monkeypatch.setattr(thresholds, "RULES_PATH", str(d / "thresholds.json"))
    monkeypatch.setattr(thresholds, "STATE_PATH", str(d / "threshold_state.json"))
    monkeypatch.setattr(dashboard_layout, "DATA_DIR", str(d))
    monkeypatch.setattr(dashboard_layout, "LAYOUT_PATH", str(d / "dashboard_layout.json"))
    monkeypatch.setattr(users, "DATA_DIR", str(d))
    monkeypatch.setattr(users, "AUTH_LOG_PATH", str(d / "auth.log"))
    monkeypatch.setattr(nw_license, "DATA_DIR", str(d))
    monkeypatch.setattr(nw_license, "LICENSE_FILE", str(d / "license.key"))
    return d


@pytest.fixture
def app_module():
    import app as portal_app
    return portal_app


@pytest.fixture
def app(app_module):
    app_module.app.config.update(TESTING=True)
    return app_module.app


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def logged_in(client):
    resp = client.post("/login", data={"username": "admin", "password": "test-password"})
    assert resp.status_code == 302
    return client
