# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Nicolas Malok
"""
Chargement de l'extension Pro (ocellane.extensions) : édition Community sans
paquet, paquet factice, paquet cassé (le portail démarre quand même), et
absence du code Pro dans ce dépôt (Community pure : routes, menu, carte de statut).
"""
import subprocess
import textwrap
from pathlib import Path

import pytest
from flask import Flask

from ocellane import extensions as nw_extensions


def _noop(fn):
    return fn


def _pro_required(feature):
    return _noop


def _load(app, **kw):
    import config
    return nw_extensions.load(app, login_required=_noop, admin_required=_noop,
                              pro_required=_pro_required, config=config, **kw)


def _fake_package(tmp_path, body):
    pkg = tmp_path / "ocellane_pro"
    pkg.mkdir()
    (pkg / "__init__.py").write_text(textwrap.dedent(body), encoding="utf-8")
    return str(tmp_path)


@pytest.fixture(autouse=True)
def _restore_state(app_module):
    """Chaque test repart de l'état réel (chargement fait par app.py — importé d'abord,
    sinon on sauverait un état vide) et le retrouve après son passage, magasin de comptes compris."""
    from ocellane import users as nw_users
    saved = dict(nw_extensions.STATE)
    saved_api, saved_store = nw_extensions._API, nw_users.store()
    yield
    nw_extensions.STATE.update(saved)
    nw_extensions._API = saved_api
    nw_users.set_store(saved_store)


@pytest.fixture
def _forget_fake_package():
    import sys
    real = sys.modules.get("ocellane_pro")
    saved_path = list(sys.path)
    yield
    sys.path[:] = saved_path   # le chargeur a inséré le dossier du paquet factice
    # ne pas laisser un ocellane_pro factice masquer le vrai pour les tests suivants
    if real is not None:
        sys.modules["ocellane_pro"] = real
    else:
        sys.modules.pop("ocellane_pro", None)


# ── Chargeur ──────────────────────────────────────────────────────────────

def test_disabled_means_community():
    app = Flask("x")
    api = _load(app, enabled=False)
    assert nw_extensions.STATE["loaded"] is False
    assert api.features == [] and api.nav == {s: [] for s in nw_extensions.NAV_SECTIONS}
    assert "désactivée" in nw_extensions.describe()
    with app.test_request_context("/"):
        ctx = {}
        for fn in app.template_context_processors[None]:
            ctx.update(fn())
        assert ctx["ai_enabled"] is False and ctx["pro_ext"]["loaded"] is False
        assert ctx["ext_commands"] == [] and ctx["ext_partials"] == {}


def test_absent_package_is_community(tmp_path, _forget_fake_package):
    """Aucun paquet ocellane_pro trouvable → Community, sans erreur."""
    import sys
    sys.modules.pop("ocellane_pro", None)
    saved_path = list(sys.path)
    sys.path[:] = [p for p in sys.path if not p.endswith("/pro")]   # masque un pro/ cloné sur le poste de développement
    try:
        app = Flask("x")
        _load(app, paths=[(str(tmp_path), "vide")], enabled=True)
    finally:
        sys.path[:] = saved_path
    st = nw_extensions.STATE
    assert st["loaded"] is False and st["error"] is None
    assert "absente" in nw_extensions.describe()


def test_fake_package_registers_everything(tmp_path, _forget_fake_package):
    import sys
    sys.modules.pop("ocellane_pro", None)
    path = _fake_package(tmp_path, '''
        from flask import Blueprint
        def register(api):
            bp = Blueprint("pro", __name__)
            @bp.route("/pro-test")
            @api.login_required
            @api.pro_required("reports")
            def pro_test():
                return "pro"
            api.register_blueprint(bp)
            api.add_nav("report", "Test Pro", "pro.pro_test", "bi-star", i18n="x")
            api.add_command("Test Pro", "/pro-test", "bi-star", hint="h")
            api.add_status_provider("demo", lambda: {"n": 1})
            api.add_status_provider("broken", lambda: 1 / 0)
            api.provide("ai_enabled", True)
            api.describe("fake-pro", "9.9", ["reports"])
    ''')
    app = Flask("x")
    api = _load(app, paths=[(path, "test")], enabled=True)
    st = nw_extensions.STATE
    assert st["loaded"] and st["name"] == "fake-pro" and st["version"] == "9.9" and st["features"] == ["reports"]
    assert nw_extensions.has_feature("reports") and not nw_extensions.has_feature("ia")
    assert api.nav["report"][0]["endpoint"] == "pro.pro_test"
    assert api.commands[0]["url"] == "/pro-test"
    assert api.status_extra() == {"demo": {"n": 1}, "broken": None}   # un fournisseur cassé n'empêche pas les autres
    assert app.test_client().get("/pro-test").data == b"pro"
    with app.test_request_context("/"):
        ctx = {}
        for fn in app.template_context_processors[None]:
            ctx.update(fn())
        assert ctx["ai_enabled"] is True and ctx["pro_ext"]["loaded"] is True
        assert ctx["ext_nav"]["report"][0]["label"] == "Test Pro"
    assert "fake-pro 9.9" in nw_extensions.describe()


def test_broken_package_does_not_prevent_startup(tmp_path, _forget_fake_package):
    import sys
    from ocellane import users as nw_users
    sys.modules.pop("ocellane_pro", None)
    path = _fake_package(tmp_path, '''
        def register(api):
            api.add_nav("report", "Moitié", "pro.x", "bi-x")
            api.set_user_store(object())
            raise RuntimeError("boum")
    ''')
    app = Flask("x")
    api = _load(app, paths=[(path, "test")], enabled=True)
    st = nw_extensions.STATE
    assert st["loaded"] is False and "RuntimeError: boum" in st["error"]
    assert api.nav["report"] == []   # rien de ce qu'elle a déclaré à moitié ne fuit
    assert nw_users.store() is None  # ni son magasin de comptes
    assert "erreur de chargement" in nw_extensions.describe()
    assert app.test_client().get("/nope").status_code == 404


def test_unknown_nav_section_is_refused():
    api = nw_extensions.ExtensionAPI(Flask("x"), login_required=_noop, admin_required=_noop,
                                     pro_required=_pro_required, config=None)
    with pytest.raises(ValueError):
        api.add_nav("nope", "x", "x", "bi-x")


# ── Community pure : le code Pro vit dans le dépôt privé ocellane-pro ──────

ROOT = Path(__file__).resolve().parents[2]


def test_no_pro_code_tracked_in_this_repo():
    """Le paquet ocellane_pro n'est jamais suivi ici (un clone local dans pro/ est ignoré par git)."""
    try:
        out = subprocess.run(["git", "ls-files", "pro", "portal/tests/test_pro_rbac.py"], cwd=ROOT,
                             capture_output=True, check=True, text=True).stdout
    except (OSError, subprocess.CalledProcessError):
        pytest.skip("pas de dépôt git (archive)")
    assert out.strip() == ""
    ignored = subprocess.run(["git", "check-ignore", "-q", "pro/ocellane_pro/__init__.py"], cwd=ROOT)
    assert ignored.returncode == 0, "pro/ doit rester ignoré par git (.gitignore)"


def test_portal_runs_as_community(app_module):
    st = nw_extensions.STATE
    assert st["loaded"] is False and st["error"] is None and st["features"] == []


def test_pro_routes_and_menu_absent(logged_in):
    for path in ("/compliance", "/reports", "/admin/users", "/evidence", "/inventory/registry", "/fleet",
                 "/actions"):
        assert logged_in.get(path).status_code == 404, path
    assert logged_in.post("/api/explain", json={"signature": "ET TEST"}).status_code == 404
    html = logged_in.get("/hostgroups").get_data(as_text=True)
    assert 'href="/compliance"' not in html and 'href="/reports"' not in html
    assert '"url": "/compliance"' not in html   # palette de commandes (ext_commands | tojson)


def test_status_page_without_extension(logged_in, monkeypatch):
    from ocellane import health as nw_health
    monkeypatch.setattr(nw_health, "check_all", lambda *a, **k: ([], "down"))
    resp = logged_in.get("/status")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "ocellane-pro" not in html and "absente" in html   # ligne « Extension Pro » de la carte Licence
    assert "Assistant IA — usage" not in html


def test_community_auth_without_user_store(logged_in, monkeypatch):
    """Sans extension : seul le compte d'amorçage du .env existe, et il reste administrateur."""
    from ocellane import users as nw_users
    monkeypatch.setattr(nw_users, "_STORE", None)
    assert nw_users.verify("admin", "test-password")["role"] == "admin"
    assert nw_users.verify("admin", "faux") is None and nw_users.verify("autre", "test-password") is None
    assert nw_users.list_users() == [nw_users.env_admin()]
    assert nw_users.get_user("autre") is None
    nw_users.touch_login("admin")   # sans magasin : rien à écrire, pas d'erreur
    assert logged_in.get("/auth/check").headers["X-Webauth-User"] == "admin"
