"""Service layer wiring tests."""

from __future__ import annotations

from websentinel.config import Settings
from websentinel.services import create_client


def test_create_client_defaults_to_same_site_redirects(settings):
    with create_client(settings) as client:
        assert client.redirect_scope == "same-site"


def test_create_client_can_opt_into_public_redirects(settings):
    with create_client(settings, allow_external_redirects=True) as client:
        assert client.redirect_scope == "public"


def test_create_client_respects_request_budget_override(settings):
    with create_client(settings, max_requests=3) as client:
        assert client.remaining_requests == 3


def test_settings_default_report_directory_is_isolated():
    assert "home" in Settings().report_dir
