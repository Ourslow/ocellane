# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Nicolas Malok
"""Durcissement du portail : serveur WSGI, verrou de connexion, flux SSE, caches."""
import os
import runpy
import time

PORTAL_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_gunicorn_conf_single_worker_with_threads():
    """Un seul worker (état en mémoire) et assez de threads pour les flux SSE."""
    conf = runpy.run_path(os.path.join(PORTAL_DIR, "gunicorn.conf.py"))
    import app as portal_app
    assert conf["workers"] == 1 and conf["worker_class"] == "gthread"
    assert conf["threads"] > portal_app.SSE_MAX_STREAMS
    assert conf["control_socket_disable"] is True
    assert callable(conf["post_worker_init"])


def test_systemd_unit_and_makefile_use_gunicorn():
    root = os.path.dirname(PORTAL_DIR)
    unit = open(os.path.join(root, "systemd", "ocellane-portal.service"), encoding="utf-8").read()
    assert "-m gunicorn -c gunicorn.conf.py app:app" in unit and "python3 app.py" not in unit
    assert "/usr/bin/python3" in unit          # install.sh y substitue le python du venv
    makefile = open(os.path.join(root, "Makefile"), encoding="utf-8").read()
    assert "-m gunicorn -c gunicorn.conf.py app:app" in makefile
    assert "gunicorn" in open(os.path.join(PORTAL_DIR, "requirements.txt"), encoding="utf-8").read()


def test_background_tasks_start_once(app_module, monkeypatch):
    started = []

    class FakeThread:
        def __init__(self, **kw):
            started.append(kw.get("name"))

        def start(self):
            pass

    monkeypatch.setattr(app_module, "_BACKGROUND_STARTED", False)
    monkeypatch.setattr(app_module.threading, "Thread", FakeThread)
    assert app_module.start_background_tasks() is True
    assert app_module.start_background_tasks() is False
    # les seuils, puis les tâches périodiques déclarées par une extension (préfixe ext-)
    assert started[0] == "thresholds" and all(n.startswith("ext-") for n in started[1:])


def test_login_lock_ignores_forged_forwarded_for(client, app_module):
    """Hors mode proxy, X-Forwarded-For est fourni par le client : il ne doit pas
    permettre d'échapper au verrou en changeant d'adresse à chaque essai."""
    app_module._LOGIN_ATTEMPTS.clear()
    for i in range(app_module.LOGIN_MAX_FAILURES):
        client.post("/login", data={"username": "admin", "password": "x"},
                    headers={"X-Forwarded-For": f"198.51.100.{i}"})
    resp = client.post("/login", data={"username": "admin", "password": "test-password"},
                       headers={"X-Forwarded-For": "198.51.100.200"})
    assert resp.status_code == 429
    app_module._LOGIN_ATTEMPTS.clear()


def test_login_attempts_table_is_bounded(app_module, monkeypatch):
    monkeypatch.setattr(app_module, "LOGIN_ATTEMPTS_MAX_ENTRIES", 50)
    app_module._LOGIN_ATTEMPTS.clear()
    with app_module.app.test_request_context("/login"):
        for i in range(500):
            app_module._login_failed(f"203.0.113.{i}")
    assert len(app_module._LOGIN_ATTEMPTS) <= 50
    app_module._LOGIN_ATTEMPTS.clear()


def test_sse_streams_are_capped_and_slots_released(logged_in, app_module, monkeypatch):
    monkeypatch.setattr(app_module, "_SSE_SLOTS", app_module.threading.BoundedSemaphore(1))
    monkeypatch.setattr(app_module, "_sse_recent_alerts", lambda *a: ([], None))
    first = logged_in.get("/api/alerts/stream")
    assert first.status_code == 200
    refused = logged_in.get("/api/alerts/stream")
    assert refused.status_code == 503 and refused.headers["Retry-After"]
    first.close()                                   # onglet fermé : le créneau revient
    again = logged_in.get("/api/alerts/stream")
    assert again.status_code == 200
    again.close()
    logged_in.head("/api/alerts/stream").close()    # HEAD : générateur jamais démarré, créneau rendu quand même
    last = logged_in.get("/api/alerts/stream")
    assert last.status_code == 200
    last.close()


def test_vm_delete_requires_admin(client, app_module, monkeypatch):
    client.post("/login", data={"username": "admin", "password": "test-password"})
    monkeypatch.setattr(app_module, "get_proxmox", lambda: None)
    assert client.post("/vms/100/delete").status_code == 302      # admin : passe (Proxmox absent → retour accueil)
    monkeypatch.setattr(app_module.login_manager, "_user_callback", lambda uid: app_module._User(uid, "operator"))
    assert client.post("/vms/100/delete").status_code == 403


def test_topology_file_cache_expires(logged_in, app_module, data_dir, monkeypatch):
    """Un cache fichier plus vieux que le TTL n'est plus servi comme frais."""
    cache = data_dir / "topology-cache.json"
    cache.write_text('{"devices": [{"id": "vieux"}], "links": []}', encoding="utf-8")
    old = time.time() - app_module._TOPOLOGY_TTL - 60
    os.utime(cache, (old, old))
    monkeypatch.setattr(app_module, "_TOPOLOGY_CACHE", {"data": None, "ts": 0.0})
    calls = []

    def fake_run(cmd, **kw):
        calls.append(cmd)
        cache.write_text('{"devices": [{"id": "neuf"}], "links": []}', encoding="utf-8")

        class R:
            returncode = 0
            stderr = b""
        return R()

    monkeypatch.setattr(app_module.subprocess, "run", fake_run)
    body = logged_in.get("/api/topology").get_json()
    assert calls and str(cache) in calls[0]
    assert body["devices"][0]["id"] == "neuf"
    monkeypatch.setattr(app_module, "_TOPOLOGY_CACHE", {"data": None, "ts": 0.0})


def test_es_cache_is_pruned(monkeypatch):
    from ocellane import es_client
    es_client.cache_clear()
    monkeypatch.setattr(es_client, "_CACHE_MAX_ENTRIES", 20)

    @es_client._ttl_cache(60)
    def probe(i):
        return i, None

    for i in range(200):
        probe(i)
    assert len(es_client._CACHE) <= 20
    assert probe(199) == (199, None)
    es_client.cache_clear()


def test_analysis_routes_run_one_script_at_a_time(logged_in, app_module, data_dir, monkeypatch):
    """Dix requêtes simultanées à l'expiration du cache : le script d'analyse ne tourne qu'une fois."""
    import threading
    cache = data_dir / "topology-cache.json"
    monkeypatch.setattr(app_module, "_TOPOLOGY_CACHE", {"data": None, "ts": 0.0})
    runs = []

    def fake_run(cmd, **kw):
        runs.append(1)
        time.sleep(0.2)
        cache.write_text('{"devices": [], "links": []}', encoding="utf-8")

        class R:
            returncode = 0
            stderr = b""
        return R()

    monkeypatch.setattr(app_module.subprocess, "run", fake_run)
    cookie = logged_in.get_cookie("session")
    codes = []

    def call():
        c = app_module.app.test_client()
        c.set_cookie("session", cookie.value)
        codes.append(c.get("/api/topology").status_code)

    threads = [threading.Thread(target=call) for _ in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert codes == [200] * 10 and len(runs) == 1
    monkeypatch.setattr(app_module, "_TOPOLOGY_CACHE", {"data": None, "ts": 0.0})
