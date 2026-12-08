# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Nicolas Malok
"""Configuration gunicorn du portail (serveur WSGI d'exploitation).

Lancement : `gunicorn -c gunicorn.conf.py app:app` depuis portal/ (service systemd
ocellane-portal, `make portal`). `python3 app.py` reste disponible pour la mise au
point (serveur de développement Werkzeug, FLASK_DEBUG).

Un seul processus worker, plusieurs threads : le portail garde de l'état en mémoire
(verrou anti-force-brute de /login, caches des requêtes Elasticsearch, vérification
périodique des seuils) qui ne doit exister qu'en un exemplaire. Les threads servent
les requêtes concurrentes et les flux d'alertes en direct (SSE), qui occupent chacun
un thread tant que l'onglet est ouvert.
"""
import os
from pathlib import Path

from dotenv import load_dotenv

# Mêmes fichiers que config.py (portal/.env puis ../.env), lus avant le chargement de l'application
_HERE = Path(__file__).resolve().parent
load_dotenv(_HERE / ".env")
load_dotenv(_HERE.parent / ".env")

bind = os.environ.get("PORTAL_BIND") or f"0.0.0.0:{os.environ.get('PORT') or '5050'}"
workers = 1
worker_class = "gthread"
threads = int(os.environ.get("PORTAL_THREADS") or 32)
# Délai du battement de cœur du worker (pas d'une requête) : un rapport PDF ou une
# analyse PCAP de plusieurs minutes ne provoque pas de redémarrage.
timeout = 120
graceful_timeout = 10      # les flux SSE ne retiennent pas l'arrêt au-delà
keepalive = 5
# En-têtes bornés (défauts gunicorn explicités)
limit_request_line = 8190
limit_request_fields = 100
# Derrière Caddy, X-Forwarded-* est traité par ProxyFix dans app.py (un proxy de confiance)
forwarded_allow_ips = "127.0.0.1"
# Pas de socket de contrôle (gunicorn ≥ 25) : aucune surface d'administration locale
control_socket_disable = True
accesslog = None
errorlog = "-"
loglevel = os.environ.get("PORTAL_LOG_LEVEL") or "info"


def post_worker_init(worker):
    """Tâches de fond du portail (vérification des seuils) : une fois, dans le worker."""
    from app import start_background_tasks
    start_background_tasks()
