# SPDX-License-Identifier: AGPL-3.0-or-later
"""Assistant de premier démarrage de la machine virtuelle (packaging/vm/firstboot)."""
import importlib.util
import json
import os
import subprocess
import time
import xml.dom.minidom
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
VM = ROOT / "packaging" / "vm"
IFACES = [{"name": "ens18", "state": "up", "mac": "", "addresses": ["192.0.2.10"], "management": True},
          {"name": "ens19", "state": "up", "mac": "", "addresses": [], "management": False}]
GOOD = {"iface": "ens19", "profile": "lite", "password": "UnBonMotDePasse12", "password2": "UnBonMotDePasse12",
        "public_url": ""}


@pytest.fixture()
def wizard(tmp_path, monkeypatch):
    root = tmp_path / "root"
    (root / "portal").mkdir(parents=True)
    (root / "scripts").mkdir()
    (root / "portal" / ".env.example").write_text("PORTAL_USERNAME=admin\nPORTAL_PASSWORD=changeme\n")
    (root / "scripts" / "health-check.sh").write_text("echo 'tout est vert'\n")
    fake = tmp_path / "fake.sh"
    fake.write_text("#!/bin/bash\necho installation\nexit ${FAKE_RC:-0}\n")
    fake.chmod(0o755)
    monkeypatch.setenv("OCELLANE_ROOT", str(root))
    monkeypatch.setenv("FIRSTBOOT_STATE", str(tmp_path / "state"))
    monkeypatch.setenv("FIRSTBOOT_ISSUE", str(tmp_path / "issue"))
    monkeypatch.setenv("FIRSTBOOT_INSTALL_CMD", json.dumps([str(fake)]))
    spec = importlib.util.spec_from_file_location("firstboot_wizard", VM / "firstboot" / "wizard.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def wait(job, states, seconds=10):
    end = time.time() + seconds
    while job.state not in states and time.time() < end:
        time.sleep(0.05)
    return job.state


def test_validate_accepts_good_answers(wizard):
    values, errors = wizard.validate(dict(GOOD, public_url="https://sonde.exemple.fr/"), IFACES)
    assert errors == []
    assert values["public_url"] == "https://sonde.exemple.fr"


@pytest.mark.parametrize("change", [
    {"iface": "eth9"},
    {"iface": "ens19; reboot"},
    {"profile": "max"},
    {"password": "court", "password2": "court"},
    {"password": "avec espace 123456", "password2": "avec espace 123456"},
    {"password": "Dollar$Diese#12345", "password2": "Dollar$Diese#12345"},
    {"password2": "UnAutreMotDePasse12"},
    {"public_url": "http://sonde.exemple.fr"},
    {"public_url": "https://sonde.exemple.fr/chemin"},
    {"public_url": "https://sonde.exemple.fr --ia"},
])
def test_validate_rejects(wizard, change):
    _, errors = wizard.validate(dict(GOOD, **change), IFACES)
    assert errors


def test_install_command_only_carries_validated_values(wizard, monkeypatch):
    monkeypatch.setattr(wizard, "INSTALL_CMD", "")
    values, _ = wizard.validate(dict(GOOD, public_url="https://sonde.exemple.fr"), IFACES)
    cmd = wizard.install_command(values)
    assert cmd[-6:] == ["--profile", "lite", "--iface", "ens19", "--public-url", "https://sonde.exemple.fr"]
    assert GOOD["password"] not in " ".join(cmd)   # never on a command line


def test_setup_code_is_stable_and_private(wizard):
    code = wizard.setup_code()
    assert code == wizard.setup_code()
    assert len(code) == 9 and code[4] == "-"
    assert (wizard.CODE_PATH.stat().st_mode & 0o077) == 0


def test_guard_locks_after_repeated_failures(wizard):
    guard = wizard.Guard()
    for _ in range(wizard.MAX_FAILURES):
        token, _ = guard.try_code("AAAA-AAAA", "BBBB-CCCC")
        assert token is None
    token, message = guard.try_code("BBBB-CCCC", "BBBB-CCCC")
    assert token is None and "Trop d'essais" in message
    guard.locked_until = 0
    token, _ = guard.try_code("bbbb cccc", "BBBB-CCCC")
    assert token and guard.valid(token) and not guard.valid("autre")


def test_job_success_sets_password_and_closes_assistant(wizard):
    job = wizard.Job()
    assert job.start(dict(GOOD))
    assert wait(job, {"done", "failed"}) == "done"
    env = (wizard.ROOT / "portal" / ".env").read_text()
    assert "PORTAL_PASSWORD=UnBonMotDePasse12" in env and "changeme" not in env
    assert (os.stat(wizard.ROOT / "portal" / ".env").st_mode & 0o077) == 0
    snap = job.snapshot()
    assert "installation" in snap["log"] and "tout est vert" in snap["health"]
    assert wizard.DONE_MARKER.exists() and not wizard.CODE_PATH.exists()
    assert not job.start(dict(GOOD))          # never twice


def test_job_failure_can_be_retried(wizard, monkeypatch):
    monkeypatch.setenv("FAKE_RC", "3")
    job = wizard.Job()
    job.start(dict(GOOD))
    assert wait(job, {"done", "failed"}) == "failed"
    assert not wizard.DONE_MARKER.exists()
    monkeypatch.setenv("FAKE_RC", "0")
    with job.lock:
        job.state = "idle"
    job.start(dict(GOOD))
    assert wait(job, {"done", "failed"}) == "done"


def test_pages_have_no_inline_script(wizard):
    html = wizard.render_code_form() + wizard.render_setup_form("jeton") + wizard.render_progress()
    assert "onclick=" not in html and "<script>" not in html
    assert 'value="jeton"' in html


def test_ovf_template_is_valid_and_complete():
    text = (VM / "ocellane.ovf.in").read_text(encoding="utf-8")
    xml.dom.minidom.parseString(text)
    script = (VM / "build-ova.sh").read_text(encoding="utf-8")
    for key in ("NAME", "VERSION", "DISK_FILE", "DISK_SIZE", "CAPACITY", "CPUS", "MEMORY_MB"):
        assert f"@{key}@" in text and f"s/@{key}@/" in script


def test_build_script_wraps_a_disk_into_an_ova(tmp_path):
    disk = tmp_path / "disque.vmdk"
    disk.write_bytes(b"\0" * 4096)
    out = tmp_path / "dist"
    env = dict(os.environ, OUT=str(out))
    subprocess.run(["bash", str(VM / "build-ova.sh"), "--ovf-only", str(disk)], check=True, env=env,
                   capture_output=True)
    version = (ROOT / "VERSION").read_text().strip()
    ova = out / f"ocellane-{version}.ova"
    names = subprocess.run(["tar", "-tf", str(ova)], check=True, capture_output=True, text=True).stdout.split()
    assert [n.rsplit(".", 1)[1] for n in names] == ["ovf", "mf", "vmdk"]   # order required by the format
    assert (out / f"ocellane-{version}.ova.sha256").exists()


def test_unit_stops_after_first_install():
    unit = (VM / "firstboot" / "ocellane-firstboot.service").read_text(encoding="utf-8")
    assert "ConditionPathExists=!/var/lib/ocellane-firstboot/firstboot.done" in unit


def test_password_is_kept_out_of_the_saved_log(wizard, tmp_path):
    fake = tmp_path / "bavard.sh"
    fake.write_text("#!/bin/bash\necho \"Portail admin  : admin / UnBonMotDePasse12\"\n")
    fake.chmod(0o755)
    wizard.INSTALL_CMD = json.dumps([str(fake)])
    job = wizard.Job()
    job.start(dict(GOOD))
    assert wait(job, {"done", "failed"}) == "done"
    log = wizard.LOG_PATH.read_text()
    assert "UnBonMotDePasse12" not in log and "admin /" in log
    assert "UnBonMotDePasse12" not in job.snapshot()["log"]


def test_image_carries_no_ssh_host_key():
    """Every probe built from the image must get its own SSH host keys."""
    script = (VM / "build-ova.sh").read_text(encoding="utf-8")
    assert "rm -f /etc/ssh/ssh_host_*" in script and "ssh-keygen -A" not in script
    assert "truncate -s 0 /etc/machine-id" in script
    unit = (VM / "firstboot" / "ocellane-hostkeys.service").read_text(encoding="utf-8")
    assert "Before=ssh.service" in unit and "ExecStart=/usr/bin/ssh-keygen -A" in unit
    assert "ocellane-hostkeys.service" in script
