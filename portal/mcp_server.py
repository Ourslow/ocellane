# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Nicolas Malok
"""
Serveur MCP de Ocellane (édition Community, lecture seule) — docs/mcp.md.

Une extension peut déclarer un second point d'accès, avec ses propres outils et
son propre jeton (`extension_endpoint`) : le point d'accès de lecture ne change pas.

Expose aux modèles d'IA (Claude, Ollama via un client MCP, n8n…) les outils
de `ocellane.mcp_tools` : agrégats compacts sur les données de la sonde.

    python3 mcp_server.py --stdio            # client local ou via SSH (pas de jeton)
    python3 mcp_server.py --http             # 127.0.0.1:5060/mcp, jeton MCP_TOKEN obligatoire

En HTTP, le serveur n'écoute que sur 127.0.0.1 ; l'accès depuis le réseau passe
par Caddy (https://<sonde>/mcp, profil « proxy »). Chaque requête doit porter
`Authorization: Bearer <MCP_TOKEN>`.
"""

import argparse
import functools
import hmac
import inspect
import json
import logging
import os
import sys
from pathlib import Path
from urllib.parse import urlparse

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError as MCPToolError
from mcp.server.transport_security import TransportSecuritySettings
from mcp_types import ToolAnnotations

import config
from ocellane import mcp_tools

log = logging.getLogger("ocellane.mcp")
DEFAULT_PORT = int(os.getenv("MCP_PORT", "5060"))
MIN_TOKEN_LEN = 32


def _version():
    try:
        return (Path(__file__).resolve().parent.parent / "VERSION").read_text().strip()
    except OSError:
        return ""


def _expose(fn):
    """Sérialise le résultat en JSON compact (le rendu par défaut du SDK est
    indenté : ~30 % de tokens en plus) et traduit les erreurs prévues des outils
    en erreurs MCP lisibles par le modèle (le SDK masque le message des autres)."""
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        try:
            return json.dumps(fn(*args, **kwargs), ensure_ascii=False, separators=(",", ":"), default=str)
        except mcp_tools.ToolError as e:
            raise MCPToolError(str(e)) from e
    wrapper.__signature__ = inspect.signature(fn).replace(return_annotation=str)
    return wrapper


def extension_endpoint(transport="http"):
    """Point d'accès supplémentaire déclaré par l'extension, ou None. Contrat : le paquet expose
    `mcp_endpoint(transport)` qui rend {"path", "token", "tools": [(fonction, lecture_seule)],
    "instructions"} ; les outils sont déjà enveloppés par `mcp_tools.guarded`. Jamais d'exception."""
    try:
        from ocellane import extensions
        if os.getenv("OCELLANE_PRO", "auto").strip().lower() == "off":
            return None
        module, _source = extensions._import_package()
        provider = getattr(module, "mcp_endpoint", None)
        extra = provider(transport) if provider else None
        if not extra or not extra.get("tools"):
            return None
        path = str(extra.get("path") or "")
        if not path.startswith("/mcp/") or (transport == "http" and len(str(extra.get("token") or "")) < MIN_TOKEN_LEN):
            return None
        return extra
    except Exception:   # noqa: BLE001 - une extension cassée ne doit pas empêcher le serveur de lecture
        log.exception("point d'accès MCP de l'extension ignoré")
        return None


def build_server(extra=None):
    """Serveur de lecture ; avec `extra` (extension_endpoint), les outils de l'extension en plus."""
    server = MCPServer(
        name="ocellane",
        title="Ocellane",
        description="Sonde réseau Ocellane : flux, alertes IDS, DNS, TLS, performance applicative, SLA.",
        instructions=mcp_tools.INSTRUCTIONS + (str(extra.get("instructions") or "") if extra else ""),
        version=_version(),
    )
    read_only = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
    for fn in mcp_tools.TOOLS:
        server.tool(annotations=read_only, structured_output=False)(_expose(fn))
    writes = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False)
    for fn, is_read_only in (extra["tools"] if extra else []):
        server.tool(annotations=read_only if is_read_only else writes, structured_output=False)(_expose(fn))

    @server.resource("ocellane://schema", name="schema", mime_type="text/markdown",
                     description="Index, champs et conventions des données de la sonde")
    def schema() -> str:
        return mcp_tools.SCHEMA

    @server.resource("ocellane://hostgroups", name="hostgroups", mime_type="application/json",
                     description="Groupes d'hôtes définis dans le portail (nom, description, taille)")
    def hostgroups() -> str:
        return mcp_tools.hostgroups_resource()

    @server.resource("ocellane://thresholds", name="thresholds", mime_type="application/json",
                     description="Règles de seuils applicatifs configurées dans le portail")
    def thresholds() -> str:
        return mcp_tools.thresholds_resource()

    return server


class BearerAuth:
    """Middleware ASGI : refuse toute requête HTTP sans le bon jeton (401),
    sauf /health (supervision locale, make health)."""

    def __init__(self, app, token):
        self.app = app
        self.expected = f"Bearer {token}".encode()

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope.get("path") != "/health":
            got = dict(scope.get("headers") or []).get(b"authorization", b"")
            if not hmac.compare_digest(got, self.expected):
                body = b'{"error":"jeton MCP manquant ou invalide (Authorization: Bearer <MCP_TOKEN>)"}'
                await send({"type": "http.response.start", "status": 401,
                            "headers": [(b"content-type", b"application/json"),
                                        (b"www-authenticate", b'Bearer realm="ocellane-mcp"')]})
                await send({"type": "http.response.body", "body": body})
                return
        await self.app(scope, receive, send)


class TwoEndpoints:
    """Deux applications ASGI dans un même processus : les requêtes sous `prefix` vont à la
    seconde. Chacune garde son jeton ; le cycle de vie (lifespan) est transmis aux deux."""

    def __init__(self, main, second, prefix):
        self.main, self.second, self.prefix = main, second, prefix.rstrip("/")

    async def __call__(self, scope, receive, send):
        if scope["type"] != "lifespan":
            path = scope.get("path", "")
            inside = path == self.prefix or path.startswith(self.prefix + "/")
            await (self.second if inside else self.main)(scope, receive, send)
            return
        message = await receive()
        if message["type"] != "lifespan.startup":
            return
        try:
            async with self.main.app.router.lifespan_context(self.main.app), \
                    self.second.app.router.lifespan_context(self.second.app):
                await send({"type": "lifespan.startup.complete"})
                await receive()
        except Exception as exc:   # noqa: BLE001
            await send({"type": "lifespan.startup.failed", "message": str(exc)})
            raise
        await send({"type": "lifespan.shutdown.complete"})


def build_http_app(server, token, extra=None):
    allowed_hosts = ["127.0.0.1:*", "localhost:*", "[::1]:*"]
    public = urlparse(config.PUBLIC_URL) if config.PUBLIC_URL else None
    if public and public.hostname:
        allowed_hosts += [public.netloc, f"{public.hostname}:*"]
    security = TransportSecuritySettings(enable_dns_rebinding_protection=True, allowed_hosts=allowed_hosts,
                                         allowed_origins=[config.PUBLIC_URL] if config.PUBLIC_URL else [])

    from starlette.responses import JSONResponse

    @server.custom_route("/health", methods=["GET"])
    async def health(_request):
        return JSONResponse({"status": "ok", "tools": len(mcp_tools.TOOLS), "redact": mcp_tools.REDACT})

    app = server.streamable_http_app(streamable_http_path="/mcp", stateless_http=True, json_response=True,
                                     transport_security=security)
    if not extra:
        return BearerAuth(app, token)
    if hmac.compare_digest(str(extra["token"]), token):
        raise ValueError("le jeton du point d'accès de l'extension doit différer de MCP_TOKEN")
    second = build_server(extra).streamable_http_app(streamable_http_path=extra["path"], stateless_http=True,
                                                     json_response=True, transport_security=security)
    return TwoEndpoints(BearerAuth(app, token), BearerAuth(second, extra["token"]), extra["path"])


def main(argv=None):
    p = argparse.ArgumentParser(description="Serveur MCP Ocellane (lecture seule)")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--stdio", action="store_true", help="transport stdio (défaut)")
    mode.add_argument("--http", action="store_true", help="transport HTTP « streamable » sur /mcp")
    p.add_argument("--actions", action="store_true",
                   help="en stdio : servir aussi les outils de l'extension (demandes d'action), s'ils sont activés")
    p.add_argument("--host", default=os.getenv("MCP_HOST", "127.0.0.1"))
    p.add_argument("--port", type=int, default=DEFAULT_PORT)
    args = p.parse_args(argv)

    if not args.http:
        build_server(extension_endpoint("stdio") if args.actions else None).run("stdio")
        return 0
    server = build_server()

    token = os.getenv("MCP_TOKEN", "")
    if len(token) < MIN_TOKEN_LEN:
        print(f"MCP_TOKEN absent ou trop court (< {MIN_TOKEN_LEN} caractères) dans .env — "
              "générer avec : python3 -c \"import secrets; print(secrets.token_hex(32))\"", file=sys.stderr)
        return 2
    import uvicorn
    uvicorn.run(build_http_app(server, token, extension_endpoint("http")), host=args.host, port=args.port,
                log_level="warning")
    return 0


if __name__ == "__main__":
    sys.exit(main())
