# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Nicolas Malok
"""Marque affichée par le portail (ocellane.extensions) : celle du produit par défaut, complétée
par le fournisseur d'une extension, sans jamais casser une page."""
from flask import Flask

import config
from ocellane import extensions as nw_extensions


def _api():
    noop = lambda f: f  # noqa: E731
    return nw_extensions.ExtensionAPI(Flask("x"), login_required=noop, admin_required=noop,
                                      pro_required=lambda feature: noop, config=config)


def test_default_brand_is_the_product():
    b = _api().brand()
    assert b["name"] == config.PRODUCT_NAME and b["custom"] is False and b["logo_url"] is None


def test_provider_overrides_known_keys_only():
    api = _api()
    api.set_brand_provider(lambda: {"name": "Prestataire", "accent": "#22c3a6", "inconnu": "x", "tagline": ""})
    b = api.brand()
    assert b["name"] == "Prestataire" and b["accent"] == "#22c3a6" and b["custom"] is True
    assert "inconnu" not in b and b["tagline"] == config.PRODUCT_TAGLINE          # valeur vide : celle du produit


def test_provider_returning_none_or_failing_keeps_the_product():
    api = _api()
    api.set_brand_provider(lambda: None)
    assert api.brand()["custom"] is False
    api.set_brand_provider(lambda: 1 / 0)
    assert api.brand()["name"] == config.PRODUCT_NAME


def test_login_page_names_the_product(client):
    html = client.get("/login").get_data(as_text=True)
    assert "<title>Connexion — " in html and config.VERSION in html
