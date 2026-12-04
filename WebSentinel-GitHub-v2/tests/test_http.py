"""Safe HTTP client tests against the local test server."""

from __future__ import annotations

import pytest

from websentinel.config import Settings
from websentinel.core.errors import (
    RequestLimitExceeded,
    UnsafeTargetError,
)
from websentinel.core.http import SafeHttpClient


def test_get_returns_response_and_custom_header(client, local_site):
    result = client.get(local_site.url + "/ok")
    try:
        assert result.status_code == 200
        assert result.response.headers["X-Test"] == "yes"
        assert result.url == local_site.url + "/ok"
        assert result.request_count == 1
        assert result.response_ms >= 0
    finally:
        result.response.close()


def test_user_agent_and_headers_are_identifiable(client, local_site):
    result = client.get(local_site.url + "/json")
    try:
        assert "WebSentinel" in result.response.text
    finally:
        result.response.close()
    user_agent = local_site.header("user-agent")
    assert user_agent is not None
    assert user_agent.startswith("WebSentinel/")


def test_same_site_redirect_is_followed(client, local_site):
    result = client.get(local_site.url + "/redirect")
    try:
        assert result.status_code == 200
        assert result.url == local_site.url + "/ok"
        assert len(result.redirects) == 1
        assert result.redirects[0].status_code == 302
        assert result.request_count == 2
    finally:
        result.response.close()


def test_cross_site_redirect_is_blocked(client, local_site):
    result = client.get(local_site.url + "/cross")
    try:
        assert result.status_code == 302
        assert result.blocked_redirect == "http://example.com/"
        assert "cross-site redirect blocked" in (result.blocked_reason or "")
        assert result.redirects == []
    finally:
        result.response.close()


def test_redirect_scope_none_stops_immediately(client, local_site):
    result = client.get(local_site.url + "/redirect", redirect_scope="none")
    try:
        assert result.status_code == 302
        assert result.redirects == []
        assert result.blocked_redirect is None
    finally:
        result.response.close()


def test_client_default_redirect_scope_is_configurable(local_site):
    settings = Settings(timeout=5, request_delay=0)
    with SafeHttpClient(settings, allow_private=True, redirect_scope="none") as no_redirects:
        result = no_redirects.get(local_site.url + "/redirect")
        try:
            assert result.status_code == 302
            assert result.redirects == []
        finally:
            result.response.close()

    with SafeHttpClient(settings, allow_private=True, redirect_scope="same-site") as same_site:
        result = same_site.get(local_site.url + "/redirect")
        try:
            assert result.status_code == 200
            assert len(result.redirects) == 1
        finally:
            result.response.close()


def test_invalid_default_redirect_scope_is_rejected(settings):
    with pytest.raises(ValueError):
        SafeHttpClient(settings, redirect_scope="everywhere")


def test_redirect_limit_is_enforced(local_site):
    settings = Settings(timeout=5, request_delay=0, max_redirects=2)
    with SafeHttpClient(settings, allow_private=True) as limited:
        result = limited.get(local_site.url + "/loop")
        try:
            assert result.blocked_reason == "redirect limit reached"
            assert len(result.redirects) == 2
        finally:
            result.response.close()


def test_private_targets_are_blocked_by_default(local_site):
    settings = Settings(timeout=2, request_delay=0, max_requests=5)
    with SafeHttpClient(settings) as guarded:
        with pytest.raises(UnsafeTargetError):
            guarded.get(local_site.url + "/ok")


def test_request_budget_is_enforced(local_site):
    settings = Settings(timeout=5, request_delay=0, max_requests=1)
    with SafeHttpClient(settings, allow_private=True) as limited:
        with pytest.raises(RequestLimitExceeded):
            limited.get(local_site.url + "/redirect")


def test_read_text_truncates_large_body(client, local_site):
    result = client.get(local_site.url + "/large")
    text, truncated = client.read_text(result, max_bytes=1000)
    assert len(text) == 1000
    assert truncated is True


def test_read_bytes_honours_hard_limit(client, local_site):
    result = client.get(local_site.url + "/large")
    text, truncated = client.read_text(result, max_bytes=1000)
    assert text == "x" * 1000
    assert truncated


def test_head_request_has_no_body(client, local_site):
    result = client.head(local_site.url + "/ok")
    try:
        assert result.status_code == 200
        body, truncated = client.read_bytes(result)
        assert body == b""
        assert truncated is False
    finally:
        result.response.close()


def test_404_is_returned_without_exception(client, local_site):
    result = client.get(local_site.url + "/missing")
    try:
        assert result.status_code == 404
    finally:
        result.response.close()


def test_only_get_and_head_are_allowed(client, local_site):
    with pytest.raises(ValueError):
        client.request("POST", local_site.url + "/ok")


def test_invalid_redirect_scope_is_rejected(client, local_site):
    with pytest.raises(ValueError):
        client.get(local_site.url + "/ok", redirect_scope="anything")


def test_client_tracks_used_requests(client, local_site):
    before = client.used_requests
    result = client.get(local_site.url + "/ok")
    try:
        assert client.used_requests == before + 1
        assert client.remaining_requests >= 0
    finally:
        result.response.close()
