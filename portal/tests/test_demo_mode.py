# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Nicolas Malok
"""Mode démonstration : portail ouvert sans connexion, en lecture seule."""
import config
import pytest


@pytest.fixture
def demo(client, monkeypatch):
    monkeypatch.setattr(config, "DEMO_MODE", True)
    return client


def test_off_by_default(client):
    assert config.DEMO_MODE is False
    assert client.get("/alerts").status_code == 302          # connexion requise


def test_pages_open_without_login(demo):
    r = demo.get("/alerts")
    assert r.status_code == 200
    html = r.get_data(as_text=True)
    assert "demo-banner" in html and "données sont fictives" in html


def test_no_banner_outside_demo(logged_in):
    assert "demo-banner" not in logged_in.get("/alerts").get_data(as_text=True)


def test_read_only(demo):
    assert demo.post("/thresholds", data={}).status_code == 403
    assert demo.post("/api/alerts/explain", json={}).status_code in (403, 404)   # IA fermée aux visiteurs
    assert demo.get("/admin/license").status_code == 403


def test_login_disabled(demo):
    r = demo.post("/login", data={"username": "admin", "password": "test-password"})
    assert r.status_code == 403
    assert demo.get("/login").status_code == 302             # déjà « connecté » en visiteur


def test_script_routes_are_cached(demo, monkeypatch):
    import app as appmod
    appmod._DEMO_CACHE.clear()
    calls = []

    def fake_view():
        calls.append(1)
        return appmod.jsonify({"n": len(calls)})

    monkeypatch.setitem(appmod.app.view_functions, "api_ioc_graph", fake_view)
    assert demo.get("/api/ioc-graph").get_json() == {"n": 1}
    assert demo.get("/api/ioc-graph").get_json() == {"n": 1}   # servi par le cache, script non relancé
    assert len(calls) == 1 and not appmod._DEMO_RUNNING.locked()


def test_script_route_busy_and_error_release_lock(demo, monkeypatch):
    import app as appmod
    appmod._DEMO_CACHE.clear()
    appmod._DEMO_RUNNING.acquire()
    try:
        assert demo.get("/api/ioc-scores").status_code == 503   # une analyse tourne déjà
    finally:
        appmod._DEMO_RUNNING.release()

    def boom():
        raise RuntimeError("x")

    monkeypatch.setitem(appmod.app.view_functions, "api_ioc_scores", boom)
    monkeypatch.setitem(appmod.app.config, "PROPAGATE_EXCEPTIONS", False)
    assert demo.get("/api/ioc-scores").status_code == 500
    assert not appmod._DEMO_RUNNING.locked()


def test_seed_once_stops_after_first_fill(monkeypatch):
    """seed.py --once : première alimentation puis fin (copie figée), sans boucle de rafraîchissement."""
    import importlib.util
    from pathlib import Path
    path = Path(__file__).resolve().parents[2] / "scripts" / "demo" / "seed.py"
    spec = importlib.util.spec_from_file_location("demo_seed", path)
    seed = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(seed)
    calls = []
    monkeypatch.setattr(seed, "wait_for_es", lambda: calls.append("wait"))
    monkeypatch.setattr(seed, "indices", lambda pattern="*": [])
    monkeypatch.setattr(seed, "baseline", lambda: calls.append("baseline"))
    monkeypatch.setattr(seed, "events", lambda hours: calls.append(("events", hours)))
    monkeypatch.setattr(seed.time, "sleep", lambda s: (_ for _ in ()).throw(AssertionError("boucle")))
    seed.main(["--once"])
    assert calls == ["wait", "baseline", ("events", seed.EVENT_HOURS)]
