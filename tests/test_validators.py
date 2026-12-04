"""Target validation and SSRF policy tests."""

from __future__ import annotations

import pytest

from websentinel.core.errors import TargetValidationError, UnsafeTargetError
from websentinel.utils.validators import (
    defragment,
    is_public_ip,
    is_same_site,
    normalize_domain,
    normalize_target,
    parse_ip,
    site_key,
    validate_target,
)


def test_normalize_adds_https_and_root_path():
    target = normalize_target("example.com")
    assert target.url == "https://example.com/"
    assert target.scheme == "https"
    assert target.port == 443
    assert target.hostname == "example.com"


def test_normalize_keeps_explicit_http_and_query_but_drops_fragment():
    target = normalize_target("http://example.com:8080/path?q=1#section")
    assert target.url == "http://example.com:8080/path?q=1"
    assert target.port == 8080


def test_normalize_protocol_relative_url():
    assert normalize_target("//example.com/x").url == "https://example.com/x"


def test_normalize_preserves_ipv6_brackets():
    assert normalize_target("https://[2606:4700::1111]/").hostname == "2606:4700::1111"


@pytest.mark.parametrize(
    "value",
    [
        "ftp://example.com/file",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "https://user:pass@example.com/",
        "https://example.com/bad path",
        "https://example.com\\path",
        "https://example.com/\nnext",
    ],
)
def test_normalize_rejects_unsafe_urls(value):
    with pytest.raises(TargetValidationError):
        normalize_target(value)


@pytest.mark.parametrize(
    "value",
    [
        "localhost",
        "http://localhost/",
        "http://metadata.google.internal/",
        "http://printer.local/",
        "http://router.lan/",
        "http://service.internal/",
    ],
)
def test_normalize_rejects_internal_hostnames(value):
    with pytest.raises(UnsafeTargetError):
        normalize_target(value)


def test_validate_blocks_private_targets():
    with pytest.raises(UnsafeTargetError):
        validate_target("http://127.0.0.1/")


def test_validate_allows_private_only_when_explicit():
    target = validate_target("http://127.0.0.1:8080/", allow_private=True)
    assert target.ip_addresses == ("127.0.0.1",)


def test_validate_blocks_private_literal_without_resolving():
    with pytest.raises(UnsafeTargetError):
        validate_target("http://10.0.0.5/")


@pytest.mark.parametrize(
    ("address", "expected"),
    [
        ("8.8.8.8", True),
        ("1.1.1.1", True),
        ("2606:4700:4700::1111", True),
        ("10.0.0.1", False),
        ("172.16.0.1", False),
        ("192.168.1.1", False),
        ("127.0.0.1", False),
        ("169.254.169.254", False),
        ("100.64.0.1", False),
        ("0.0.0.0", False),
        ("::1", False),
        ("not-an-ip", False),
    ],
)
def test_is_public_ip(address, expected):
    assert is_public_ip(address) is expected


def test_parse_ip_unwraps_mapped_ipv4():
    assert str(parse_ip("::ffff:127.0.0.1")) == "127.0.0.1"


def test_normalize_domain_accepts_urls():
    assert normalize_domain("example.com") == "example.com"
    assert normalize_domain("https://example.com/path?q=1") == "example.com"


@pytest.mark.parametrize("value", ["127.0.0.1", "localhost", "example", "example.com/path"])
def test_normalize_domain_rejects_non_domains(value):
    with pytest.raises(TargetValidationError):
        normalize_domain(value)


def test_site_key_merges_www_only():
    assert site_key("www.example.com") == "example.com"
    assert site_key("api.example.com") == "api.example.com"
    assert is_same_site("www.example.com", "example.com")
    assert not is_same_site("example.com", "example.net")


def test_defragment_removes_fragment():
    assert defragment("https://example.com/a?b=1#c") == "https://example.com/a?b=1"
