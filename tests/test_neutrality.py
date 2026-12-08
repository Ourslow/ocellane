# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Nicolas Malok
"""
Le dépôt est celui d'un produit : aucune organisation tierce (employeur, école, client),
aucun numéro de ticket interne ni ancien nom de code ne doit y apparaître.

Les termes interdits ne sont pas écrits en clair (le test lui-même est public) :
on compare l'empreinte SHA-256 de chaque mot et de chaque paire de mots consécutifs,
après passage en minuscules et retrait des accents.
"""
import hashlib
import re
import subprocess
import unicodedata
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

FORBIDDEN_DIGESTS = {
    "fd461953c867a660", "825610f504b3e382", "5a36b0948fb336a7", "6ef27ec07057e8de",
    "260fa9e5c73c605e", "f1e617aae4093732", "5de3456b97387279", "5053f5e99424f720",
    "5d4cce10266f510b", "008e7c41518d52d6", "42b4caa43db11df1", "c4987858bbc92546",
}
TICKET = re.compile(r"\bT_0\d{2}\b")
OLD_NAME = re.compile(r"net ?watch|ostinel|netpi(qu|ck)et", re.IGNORECASE)
TEXT_SUFFIXES = {".py", ".html", ".js", ".css", ".sh", ".md", ".yml", ".yaml", ".json",
                 ".zeek", ".txt", ".ini", ".toml", ".lua", ".rules", ".cfg", ".svg", ""}


def _digest(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def _words(line):
    norm = "".join(c for c in unicodedata.normalize("NFKD", line.lower()) if not unicodedata.combining(c))
    return re.findall(r"[a-z0-9]+", norm)


def _tracked_files():
    try:
        out = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True).stdout
        files = [ROOT / p for p in out.decode("utf-8", "replace").split("\0") if p]
        if files:
            return files
    except (OSError, subprocess.CalledProcessError):
        pass
    skip = {".git", "venv", ".venv", "node_modules", "__pycache__", ".pytest_cache", ".ruff_cache"}
    return [p for p in ROOT.rglob("*") if p.is_file() and not skip & set(p.parts)]


def _text_lines():
    for path in _tracked_files():
        if path.suffix.lower() not in TEXT_SUFFIXES or not path.is_file() or "vendor" in path.parts:
            continue
        if path.name == "test_neutrality.py":
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for i, line in enumerate(text.splitlines(), 1):
            yield path, i, line


def test_no_third_party_organisation_or_ticket_traces():
    offenders = []
    for path, i, line in _text_lines():
        words = _words(line)
        grams = words + [f"{a} {b}" for a, b in zip(words, words[1:])]
        if TICKET.search(line) or any(_digest(g) in FORBIDDEN_DIGESTS for g in grams):
            offenders.append(f"{path.relative_to(ROOT)}:{i}: {line.strip()[:100]}")
    assert not offenders, "Traces non neutres dans le dépôt :\n" + "\n".join(offenders[:40])


def test_no_former_code_name():
    offenders = [f"{p.relative_to(ROOT)}:{i}: {ln.strip()[:100]}"
                 for p, i, ln in _text_lines() if OLD_NAME.search(ln)]
    assert not offenders, "Ancien nom de code encore présent :\n" + "\n".join(offenders[:40])


BRAND_FILES = [ROOT / "README.md", ROOT / "site" / "index.html", ROOT / "portal" / "app.py"] \
    + sorted((ROOT / "portal" / "templates").glob("*.html"))
BAD_BRAND = re.compile(r"Ocellane (Portal|v[0-9]\b)")


def test_brand_naming_is_consistent():
    """Pas de « Portal » ni de « v2 » accolé au nom : la version s'affiche à part (brand/README.md)."""
    offenders = []
    for path in BRAND_FILES:
        if not path.exists():
            continue
        for i, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if BAD_BRAND.search(line):
                offenders.append(f"{path.relative_to(ROOT)}:{i}: {line.strip()[:100]}")
    assert not offenders, "Nommage incohérent :\n" + "\n".join(offenders[:40])
