#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Nicolas Malok
"""Assistant de premier démarrage de la machine virtuelle Ocellane.

Sert une page HTTPS (certificat auto-signé) sur le port 8443 tant que la sonde
n'est pas installée. L'accès est protégé par un code affiché sur la console de
la machine. L'assistant demande l'interface de capture, le profil, le mot de
passe et l'adresse publique, lance install.sh, affiche le contrôle de santé,
puis se désactive. Bibliothèque standard uniquement.
"""
from __future__ import annotations

import hmac
import html
import json
import os
import re
import secrets
import ssl
import subprocess
import threading
import time
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

HERE = Path(__file__).resolve().parent
ROOT = Path(os.environ.get("OCELLANE_ROOT", "/opt/ocellane"))
STATE = Path(os.environ.get("FIRSTBOOT_STATE", "/var/lib/ocellane-firstboot"))
PORT = int(os.environ.get("FIRSTBOOT_PORT", "8443"))
RUN_USER = os.environ.get("FIRSTBOOT_USER", "ocellane")
ISSUE_FILE = Path(os.environ.get("FIRSTBOOT_ISSUE", "/etc/issue.d/ocellane.issue"))
SUDOERS_FILE = Path(os.environ.get("FIRSTBOOT_SUDOERS", "/etc/sudoers.d/90-ocellane-firstboot"))
# Test hook: replaces the real installer command (JSON list).
INSTALL_CMD = os.environ.get("FIRSTBOOT_INSTALL_CMD", "")
LINGER_SECONDS = int(os.environ.get("FIRSTBOOT_LINGER", "900"))

PROFILES = {
    "lite": "Essentiel : capture, détection, portail, tableaux de bord. Environ 4 Go de mémoire.",
    "full": "Complet : ajoute l'exploration des journaux et l'automatisation. Environ 5 Go.",
    "lab": "Labo et formation : tous les services, IA locale comprise. 16 Go conseillés.",
}
CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
MAX_FAILURES = 5
LOCK_SECONDS = 60
MIN_PASSWORD = 12
PASSWORD_RE = re.compile(r"^[A-Za-z0-9!%&()*+,\-./:;<=>?@\[\]^_{|}~]+$")
URL_RE = re.compile(r"^https://[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:\d{1,5})?$")
SKIP_IFACES = re.compile(r"^(lo|docker\d*|veth.*|br-.*|virbr.*|tun.*|tap.*)$")

DONE_MARKER = STATE / "firstboot.done"
CODE_PATH = STATE / "code"
LOG_PATH = STATE / "install.log"


# ── Machine state ────────────────────────────────────────────────────────────
def list_interfaces(sys_net: Path = Path("/sys/class/net")) -> list[dict]:
    """Physical-looking interfaces with their state and IPv4 addresses."""
    addrs: dict[str, list[str]] = {}
    default_if = ""
    try:
        out = subprocess.run(["ip", "-j", "-4", "addr"], capture_output=True, text=True, timeout=5).stdout
        for item in json.loads(out or "[]"):
            addrs[item["ifname"]] = [a["local"] for a in item.get("addr_info", []) if a.get("local")]
        out = subprocess.run(["ip", "-j", "route", "show", "default"], capture_output=True, text=True, timeout=5).stdout
        routes = json.loads(out or "[]")
        default_if = routes[0].get("dev", "") if routes else ""
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    result = []
    names = sorted(p.name for p in sys_net.iterdir()) if sys_net.is_dir() else []
    for name in names:
        if SKIP_IFACES.match(name):
            continue
        base = sys_net / name

        def read(key: str, base: Path = base) -> str:
            try:
                return (base / key).read_text().strip()
            except OSError:
                return ""

        result.append({
            "name": name,
            "state": read("operstate") or "unknown",
            "mac": read("address"),
            "addresses": addrs.get(name, []),
            "management": name == default_if,
        })
    return result


def host_address() -> str:
    for itf in list_interfaces():
        if itf["management"] and itf["addresses"]:
            return itf["addresses"][0]
    for itf in list_interfaces():
        if itf["addresses"]:
            return itf["addresses"][0]
    return ""


def setup_code() -> str:
    """One-time code shown on the console; created on first call."""
    STATE.mkdir(parents=True, exist_ok=True)
    if CODE_PATH.exists():
        return CODE_PATH.read_text().strip()
    raw = "".join(secrets.choice(CODE_ALPHABET) for _ in range(8))
    code = f"{raw[:4]}-{raw[4:]}"
    CODE_PATH.touch(mode=0o600)
    CODE_PATH.write_text(code + "\n")
    return code


def write_issue(code: str, fingerprint: str = "") -> None:
    """Console banner telling where to open the assistant."""
    addr = host_address() or "<adresse de la machine>"
    lines = [
        "",
        "  Ocellane : premier démarrage",
        f"  Ouvrez  https://{addr}:{PORT}/  dans un navigateur du même réseau.",
        f"  Code d'installation : {code}",
    ]
    if fingerprint:
        lines.append(f"  Empreinte SHA-256 du certificat : {fingerprint}")
    lines += ["  Le navigateur signale un certificat auto-signé : c'est attendu à cette étape.", ""]
    try:
        ISSUE_FILE.parent.mkdir(parents=True, exist_ok=True)
        ISSUE_FILE.write_text("\n".join(lines) + "\n")
    except OSError:
        return
    reload_console()


def reload_console() -> None:
    """Ask the login prompts to show the new banner (agetty reads /etc/issue.d)."""
    if INSTALL_CMD:
        return
    try:
        subprocess.run(["agetty", "--reload"], capture_output=True, timeout=5, check=False)
    except (OSError, subprocess.SubprocessError):
        pass


def clear_issue() -> None:
    try:
        ISSUE_FILE.unlink()
    except OSError:
        return
    reload_console()


def redact_log(secret: str) -> None:
    """install.sh prints the portal password at the end: keep it out of the saved log."""
    if not secret or not LOG_PATH.exists():
        return
    text = LOG_PATH.read_text(encoding="utf-8", errors="replace")
    if secret in text:
        LOG_PATH.write_text(text.replace(secret, "(mot de passe choisi dans l'assistant)"), encoding="utf-8")


# ── Validation ───────────────────────────────────────────────────────────────
def validate(form: dict[str, str], interfaces: list[dict]) -> tuple[dict[str, str], list[str]]:
    """Return (clean values, error messages in French)."""
    errors: list[str] = []
    iface = form.get("iface", "").strip()
    if iface not in {i["name"] for i in interfaces}:
        errors.append("Choisissez une interface de capture dans la liste.")
    profile = form.get("profile", "").strip()
    if profile not in PROFILES:
        errors.append("Choisissez un profil.")
    password = form.get("password", "")
    if len(password) < MIN_PASSWORD:
        errors.append(f"Le mot de passe doit compter au moins {MIN_PASSWORD} caractères.")
    elif not PASSWORD_RE.match(password):
        errors.append("Le mot de passe contient un caractère non accepté (espace, guillemet, #, $, \\ ou accent).")
    elif password != form.get("password2", ""):
        errors.append("Les deux mots de passe ne sont pas identiques.")
    url = form.get("public_url", "").strip().rstrip("/")
    if url and not URL_RE.match(url):
        errors.append("L'adresse publique doit avoir la forme https://nom-ou-adresse (sans chemin).")
    return {"iface": iface, "profile": profile, "password": password, "public_url": url}, errors


def install_command(values: dict[str, str]) -> list[str]:
    if INSTALL_CMD:
        return json.loads(INSTALL_CMD)
    cmd = ["runuser", "-u", RUN_USER, "--", "./install.sh",
           "--profile", values["profile"], "--iface", values["iface"]]
    if values["public_url"]:
        cmd += ["--public-url", values["public_url"]]
    return cmd


def set_env_value(path: Path, key: str, value: str) -> None:
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    for i, line in enumerate(lines):
        if re.match(rf"^#?\s*{re.escape(key)}=", line):
            lines[i] = f"{key}={value}"
            break
    else:
        lines.append(f"{key}={value}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def prepare_password(password: str) -> None:
    """Portal admin password (portal/.env, kept by install.sh) and console account."""
    env = ROOT / "portal" / ".env"
    if not env.exists():
        example = ROOT / "portal" / ".env.example"
        env.write_text(example.read_text(encoding="utf-8") if example.exists() else "", encoding="utf-8")
    set_env_value(env, "PORTAL_PASSWORD", password)
    os.chmod(env, 0o600)
    if INSTALL_CMD:
        return
    subprocess.run(["chown", f"{RUN_USER}:", str(env)], check=False)
    subprocess.run(["chpasswd"], input=f"{RUN_USER}:{password}\n", text=True, check=False)


# ── Installation job ─────────────────────────────────────────────────────────
class Job:
    """Runs the installer once at a time and keeps its state."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.state = "done" if DONE_MARKER.exists() else "idle"   # idle | running | failed | done
        self.health = ""
        self.public_url = ""
        self.finished_at = 0.0

    def start(self, values: dict[str, str]) -> bool:
        with self.lock:
            if self.state in ("running", "done"):
                return False
            self.state = "running"
            self.public_url = values["public_url"]
        threading.Thread(target=self._run, args=(values,), daemon=True).start()
        return True

    def _run(self, values: dict[str, str]) -> None:
        ok = False
        try:
            STATE.mkdir(parents=True, exist_ok=True)
            prepare_password(values["password"])
            if not INSTALL_CMD:
                SUDOERS_FILE.write_text(f"{RUN_USER} ALL=(ALL) NOPASSWD:ALL\n")
                os.chmod(SUDOERS_FILE, 0o440)
            with LOG_PATH.open("w", encoding="utf-8") as log:
                proc = subprocess.run(install_command(values), cwd=ROOT, stdout=log,
                                      stderr=subprocess.STDOUT, check=False)
            redact_log(values["password"])
            ok = proc.returncode == 0
            if ok:
                self.health = self._health()
        except Exception as exc:  # noqa: BLE001 - reported to the operator in the log
            with LOG_PATH.open("a", encoding="utf-8") as log:
                log.write(f"\nErreur de l'assistant : {exc}\n")
        finally:
            if not INSTALL_CMD:
                try:
                    SUDOERS_FILE.unlink()
                except OSError:
                    pass
            if ok:
                DONE_MARKER.write_text(time.strftime("%Y-%m-%dT%H:%M:%S\n"))
                try:
                    CODE_PATH.unlink()
                except OSError:
                    pass
            with self.lock:
                self.state = "done" if ok else "failed"
                self.finished_at = time.time()
            if ok:
                clear_issue()

    @staticmethod
    def _health() -> str:
        script = ROOT / "scripts" / "health-check.sh"
        if not script.exists():
            return ""
        try:
            out = subprocess.run(["bash", str(script), "--no-color"], cwd=ROOT, capture_output=True,
                                 text=True, timeout=300, check=False)
            return (out.stdout + out.stderr).strip()
        except (OSError, subprocess.SubprocessError) as exc:
            return f"Contrôle de santé indisponible : {exc}"

    def snapshot(self) -> dict:
        tail = ""
        if LOG_PATH.exists():
            data = LOG_PATH.read_bytes()[-6000:]
            tail = re.sub(r"\x1b\[[0-9;]*m", "", data.decode("utf-8", "replace"))
        addr = host_address()
        portal = self.public_url or (f"http://{addr}:5050" if addr else "")
        return {"state": self.state, "log": tail, "health": self.health, "portal": portal}


# ── HTTP ─────────────────────────────────────────────────────────────────────
class Guard:
    """Setup-code check with a lock-out after repeated failures."""

    def __init__(self) -> None:
        self.failures = 0
        self.locked_until = 0.0
        self.sessions: set[str] = set()
        self.lock = threading.Lock()

    def try_code(self, given: str, expected: str) -> tuple[str | None, str]:
        with self.lock:
            now = time.time()
            if now < self.locked_until:
                return None, f"Trop d'essais. Réessayez dans {int(self.locked_until - now) + 1} secondes."
            cleaned = given.strip().upper().replace(" ", "")
            if expected and hmac.compare_digest(cleaned.replace("-", ""), expected.replace("-", "")):
                self.failures = 0
                token = secrets.token_urlsafe(32)
                self.sessions.add(token)
                return token, ""
            self.failures += 1
            if self.failures >= MAX_FAILURES:
                self.failures = 0
                self.locked_until = now + LOCK_SECONDS
            return None, "Code incorrect. Il est affiché sur la console de la machine."

    def valid(self, token: str) -> bool:
        return bool(token) and token in self.sessions


JOB = Job()
GUARD = Guard()
PAGE = (HERE / "static" / "page.html").read_text(encoding="utf-8") if (HERE / "static" / "page.html").exists() else "{{body}}"
STATIC = {"/wizard.css": "text/css; charset=utf-8", "/wizard.js": "application/javascript; charset=utf-8"}


def render_code_form(error: str = "") -> str:
    err = f'<p class="error" role="alert">{html.escape(error)}</p>' if error else ""
    return f"""
<h1>Premier démarrage</h1>
<p>Saisissez le code d'installation affiché sur la console de la machine virtuelle.</p>
{err}
<form method="post" action="/unlock" autocomplete="off">
  <label for="code">Code d'installation</label>
  <input id="code" name="code" required autofocus maxlength="12" placeholder="XXXX-XXXX" class="code">
  <button type="submit">Continuer</button>
</form>"""


def render_setup_form(csrf: str, values: dict[str, str] | None = None, errors: list[str] | None = None) -> str:
    values = values or {}
    interfaces = list_interfaces()
    errs = "".join(f"<li>{html.escape(e)}</li>" for e in (errors or []))
    errs = f'<ul class="error" role="alert">{errs}</ul>' if errs else ""
    chosen_if = values.get("iface") or next((i["name"] for i in interfaces if not i["management"]), "")
    rows = []
    for itf in interfaces:
        notes = [f"état {itf['state']}"]
        notes.append(", ".join(itf["addresses"]) if itf["addresses"] else "sans adresse")
        if itf["management"]:
            notes.append("accès à la machine")
        checked = " checked" if itf["name"] == chosen_if else ""
        rows.append(
            f'<label class="choice"><input type="radio" name="iface" value="{html.escape(itf["name"])}"{checked} required>'
            f'<span><strong>{html.escape(itf["name"])}</strong> <small>{html.escape(" · ".join(notes))}</small></span></label>')
    if not rows:
        rows.append('<p class="error">Aucune interface réseau détectée.</p>')
    chosen_profile = values.get("profile") or "lite"
    profiles = "".join(
        f'<label class="choice"><input type="radio" name="profile" value="{key}"{" checked" if key == chosen_profile else ""}>'
        f"<span><strong>{key}</strong> <small>{html.escape(text)}</small></span></label>"
        for key, text in PROFILES.items())
    url = html.escape(values.get("public_url", ""))
    return f"""
<h1>Configurer la sonde</h1>
<p>Quatre réponses, puis l'installation démarre. Elle télécharge les composants et dure de 10 à 20 minutes selon la connexion.</p>
{errs}
<form method="post" action="/install" autocomplete="off">
  <input type="hidden" name="csrf" value="{csrf}">
  <fieldset><legend>1. Interface de capture</legend>
    <p class="hint">Celle qui reçoit la copie du trafic (port miroir ou TAP). De préférence une interface sans adresse, distincte de l'accès à la machine.</p>
    {"".join(rows)}
  </fieldset>
  <fieldset><legend>2. Profil</legend>{profiles}</fieldset>
  <fieldset><legend>3. Mot de passe administrateur</legend>
    <p class="hint">Au moins {MIN_PASSWORD} caractères. Il sert au compte <code>admin</code> du portail et au compte <code>{html.escape(RUN_USER)}</code> de la console.</p>
    <label for="password">Mot de passe</label>
    <input id="password" name="password" type="password" required minlength="{MIN_PASSWORD}" autocomplete="new-password">
    <label for="password2">Confirmation</label>
    <input id="password2" name="password2" type="password" required minlength="{MIN_PASSWORD}" autocomplete="new-password">
  </fieldset>
  <fieldset><legend>4. Adresse publique (facultatif)</legend>
    <p class="hint">Par exemple <code>https://sonde.exemple.fr</code>. Si elle est renseignée, tout passe par une seule adresse HTTPS. Sinon, le portail répond sur le port 5050.</p>
    <label for="public_url">Adresse</label>
    <input id="public_url" name="public_url" type="url" value="{url}" placeholder="https://">
  </fieldset>
  <button type="submit">Installer</button>
</form>"""


def render_progress() -> str:
    return """
<h1 id="title">Installation en cours</h1>
<p id="lead">Vous pouvez laisser cette page ouverte. Elle se met à jour toute seule.</p>
<div id="result" hidden></div>
<h2>Journal</h2>
<pre id="log" aria-live="polite">Démarrage…</pre>
<div id="health-block" hidden><h2>Contrôle de santé</h2><pre id="health"></pre></div>
<form method="post" action="/retry" id="retry" hidden><button type="submit">Corriger et relancer</button></form>
<script src="/wizard.js"></script>"""


class Handler(BaseHTTPRequestHandler):
    server_version = "OcellaneFirstBoot"
    sys_version = ""

    def log_message(self, fmt: str, *args) -> None:  # quiet: no request log with form data
        return

    # helpers
    def _token(self) -> str:
        cookie = SimpleCookie(self.headers.get("Cookie", ""))
        return cookie["fb"].value if "fb" in cookie else ""

    def _authed(self) -> bool:
        return GUARD.valid(self._token())

    def _send(self, body: str | bytes, status: int = 200, ctype: str = "text/html; charset=utf-8",
              headers: dict[str, str] | None = None) -> None:
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; form-action 'self'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def _page(self, body: str, status: int = 200, headers: dict[str, str] | None = None) -> None:
        self._send(PAGE.replace("{{body}}", body), status, headers=headers)

    def _redirect(self, where: str, headers: dict[str, str] | None = None) -> None:
        self._send("", HTTPStatus.SEE_OTHER, headers={"Location": where, **(headers or {})})

    def _form(self) -> dict[str, str]:
        length = min(int(self.headers.get("Content-Length", "0") or 0), 16384)
        data = parse_qs(self.rfile.read(length).decode("utf-8", "replace"), keep_blank_values=True)
        return {k: v[0] for k, v in data.items()}

    # routes
    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path in STATIC:
            file = HERE / "static" / path.lstrip("/")
            return self._send(file.read_bytes(), ctype=STATIC[path])
        if path == "/status":
            if not self._authed():
                return self._send('{"error":"auth"}', HTTPStatus.FORBIDDEN, "application/json")
            return self._send(json.dumps(JOB.snapshot()), ctype="application/json")
        if path != "/":
            return self._send("", HTTPStatus.NOT_FOUND)
        if not self._authed():
            if JOB.state == "done":
                return self._page("<h1>Installation terminée</h1><p>Cet assistant est fermé. Ouvrez le portail de la sonde.</p>")
            return self._page(render_code_form())
        if JOB.state == "idle":
            return self._page(render_setup_form(self._token()))
        return self._page(render_progress())

    def do_POST(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        form = self._form()
        if path == "/unlock":
            if JOB.state == "done":
                return self._redirect("/")
            token, error = GUARD.try_code(form.get("code", ""), setup_code())
            if not token:
                return self._page(render_code_form(error), HTTPStatus.FORBIDDEN)
            return self._redirect("/", {"Set-Cookie": f"fb={token}; Path=/; HttpOnly; Secure; SameSite=Strict"})
        if not self._authed() or not hmac.compare_digest(form.get("csrf", self._token() if path == "/retry" else ""), self._token()):
            return self._send("", HTTPStatus.FORBIDDEN)
        if path == "/retry":
            with JOB.lock:
                if JOB.state == "failed":
                    JOB.state = "idle"
            return self._redirect("/")
        if path == "/install":
            values, errors = validate(form, list_interfaces())
            if errors:
                return self._page(render_setup_form(self._token(), values, errors), HTTPStatus.BAD_REQUEST)
            JOB.start(values)
            return self._redirect("/")
        return self._send("", HTTPStatus.NOT_FOUND)


def make_certificate() -> tuple[Path, Path, str]:
    """Self-signed certificate for the assistant; returns (cert, key, sha256 fingerprint)."""
    cert, key = STATE / "cert.pem", STATE / "key.pem"
    if not cert.exists() or not key.exists():
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
             "-days", "30", "-subj", "/CN=ocellane-firstboot", "-keyout", str(key), "-out", str(cert)],
            check=True, capture_output=True)
        os.chmod(key, 0o600)
    out = subprocess.run(["openssl", "x509", "-in", str(cert), "-noout", "-fingerprint", "-sha256"],
                         capture_output=True, text=True, check=False).stdout
    return cert, key, out.strip().split("=", 1)[-1]


def main() -> None:
    STATE.mkdir(parents=True, exist_ok=True)
    os.chmod(STATE, 0o700)
    if DONE_MARKER.exists():
        return
    cert, key, fingerprint = make_certificate()
    write_issue(setup_code(), fingerprint)
    httpd = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)

    def close_when_done() -> None:
        # Leave the result on screen for a while, then stop for good.
        while not (JOB.state == "done" and time.time() - JOB.finished_at > LINGER_SECONDS):
            time.sleep(5)
        httpd.shutdown()

    def refresh_issue() -> None:
        # The address may arrive after start (DHCP): keep the console banner current.
        while JOB.state != "done":
            write_issue(setup_code(), fingerprint)
            time.sleep(30)

    threading.Thread(target=close_when_done, daemon=True).start()
    threading.Thread(target=refresh_issue, daemon=True).start()
    httpd.serve_forever()


if __name__ == "__main__":
    main()
