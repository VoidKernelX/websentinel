"""SSL/TLS analyzer tests using an injected handshake connector."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone

import pytest

from websentinel.core.errors import NetworkError
from websentinel.modules import ssl as ssl_module
from websentinel.modules.ssl import (
    TlsHandshake,
    analyze_ssl,
    hostname_matches,
    parse_certificate,
    summarize_validity,
)
from websentinel.utils.validators import ValidatedTarget

CERT = {
    "subject": ((("commonName", "example.com"),),),
    "issuer": (
        (("commonName", "Test Intermediate CA"),),
        (("organizationName", "Test Org"),),
        (("countryName", "US"),),
    ),
    "serialNumber": "AB12CD34",
    "version": 3,
    "notBefore": "Jan  1 00:00:00 2025 GMT",
    "notAfter": "Jan  1 00:00:00 2030 GMT",
    "subjectAltName": (
        ("DNS", "example.com"),
        ("DNS", "*.example.com"),
        ("IP Address", "93.184.216.34"),
    ),
}


def _handshake(**overrides):
    values = {
        "tls_version": "TLSv1.3",
        "cipher_name": "TLS_AES_256_GCM_SHA384",
        "cipher_protocol": "TLSv1.3",
        "cipher_bits": 256,
        "cert": CERT,
        "cert_der": b"abc",
        "verified": True,
        "verify_error": None,
    }
    values.update(overrides)
    return TlsHandshake(**values)


def _patch_target(monkeypatch, hostname="example.com", port=443, ip="93.184.216.34"):
    target = ValidatedTarget(
        url=f"https://{hostname}/",
        scheme="https",
        hostname=hostname,
        port=port,
        ip_addresses=(ip,),
    )

    def fake_validate(value, *, allow_private=False, resolve=True):
        return target

    monkeypatch.setattr(ssl_module, "validate_target", fake_validate)
    return target


def test_parse_certificate_builds_stable_structure():
    parsed = parse_certificate(CERT, b"abc")
    assert parsed["subject"]["common_name"] == "example.com"
    assert parsed["issuer"]["organization"] == "Test Org"
    assert parsed["issuer_line"] == "Test Intermediate CA, Test Org, US"
    assert parsed["serial_number"] == "AB12CD34"
    assert parsed["not_before"].startswith("2025-01-01T00:00:00")
    assert parsed["not_after"].startswith("2030-01-01T00:00:00")
    expected = hashlib.sha256(b"abc").hexdigest().upper()
    assert parsed["fingerprint_sha256"] == ":".join(
        expected[index : index + 2] for index in range(0, len(expected), 2)
    )
    assert len(parsed["subject_alt_names"]) == 3


def test_parse_certificate_without_der_has_no_fingerprint():
    assert parse_certificate(CERT)["fingerprint_sha256"] is None


def test_hostname_matches_exact_san():
    result = hostname_matches(CERT, "example.com")
    assert result["matches"] is True
    assert result["source"] == "subjectAltName"


def test_hostname_matches_wildcard_single_label():
    assert hostname_matches(CERT, "www.example.com")["matches"] is True


def test_wildcard_does_not_match_multiple_labels():
    result = hostname_matches(CERT, "a.b.example.com")
    assert result["matches"] is False


def test_hostname_matches_ip_san():
    result = hostname_matches(CERT, "93.184.216.34")
    assert result["matches"] is True
    assert result["source"] == "subjectAltName (IP)"


def test_hostname_mismatch_has_reason():
    result = hostname_matches(CERT, "other.example.net")
    assert result["matches"] is False
    assert "subjectAltName" in result["reason"]


def test_hostname_falls_back_to_common_name():
    cert = {
        "subject": ((("commonName", "legacy.example.com"),),),
        "subjectAltName": (),
    }
    result = hostname_matches(cert, "legacy.example.com")
    assert result["matches"] is True
    assert result["source"] == "commonName fallback"


def test_summarize_validity_expiring_and_expired():
    now = 1_700_000_000.0
    soon = summarize_validity(now - 100, now + 10 * 86400, now_ts=now)
    assert soon["expired"] is False
    assert soon["expires_soon"] is True
    assert soon["expiring_soon_7_days"] is False

    expired = summarize_validity(now - 200, now - 100, now_ts=now)
    assert expired["expired"] is True

    future = summarize_validity(now + 100, now + 200, now_ts=now)
    assert future["not_yet_valid"] is True


def test_analyze_ssl_valid_certificate(monkeypatch, settings):
    _patch_target(monkeypatch)
    calls = []

    def connector(hostname, port, ip, timeout, verify):
        calls.append((hostname, port, ip, timeout, verify))
        return _handshake()

    data = analyze_ssl("example.com", settings, connector=connector)
    assert calls == [("example.com", 443, "93.184.216.34", 5.0, True)]
    assert data["valid"] is True
    assert data["verified"] is True
    assert data["tls_version"] == "TLSv1.3"
    assert data["cipher"]["bits"] == 256
    assert data["hostname_match"]["matches"] is True
    assert data["issues"] == []
    assert data["certificate"]["subject"]["common_name"] == "example.com"


def test_analyze_ssl_reports_unverified_certificate(monkeypatch, settings):
    _patch_target(monkeypatch)

    def connector(*_args):
        return _handshake(
            verified=False,
            verify_error="Certificate verification failed: certificate has expired",
        )

    data = analyze_ssl("example.com", settings, connector=connector)
    assert data["valid"] is False
    assert data["verified"] is False
    assert data["issues"][0]["severity"] == "high"
    assert "expired" in data["issues"][0]["message"]


def test_analyze_ssl_reports_hostname_mismatch(monkeypatch, settings):
    _patch_target(monkeypatch)
    cert = dict(CERT)
    cert["subjectAltName"] = (("DNS", "other.example.net"),)

    def connector(*_args):
        return _handshake(cert=cert)

    data = analyze_ssl("example.com", settings, connector=connector)
    assert data["hostname_match"]["matches"] is False
    assert data["valid"] is False
    assert any("hostname" in issue["message"].lower() for issue in data["issues"])


def test_analyze_ssl_flags_weak_protocol(monkeypatch, settings):
    _patch_target(monkeypatch)

    def connector(*_args):
        return _handshake(tls_version="TLSv1.1")

    data = analyze_ssl("example.com", settings, connector=connector)
    assert any(issue["severity"] == "medium" for issue in data["issues"])


def test_analyze_ssl_raises_when_connection_fails(monkeypatch, settings):
    _patch_target(monkeypatch)

    def connector(*_args):
        raise OSError("connection refused")

    with pytest.raises(NetworkError):
        analyze_ssl("example.com", settings, connector=connector)


def test_acl_target_forces_https(monkeypatch, settings):
    seen = {}

    def fake_validate(value, *, allow_private=False, resolve=True):
        seen["value"] = value
        return ValidatedTarget(
            url=value,
            scheme="https",
            hostname="example.com",
            port=443,
            ip_addresses=("93.184.216.34",),
        )

    monkeypatch.setattr(ssl_module, "validate_target", fake_validate)
    analyze_ssl("example.com", settings, connector=lambda *args: _handshake())
    assert seen["value"].startswith("https://example.com/")


def test_validity_days_are_integer_days():
    now = datetime(2026, 1, 1, tzinfo=timezone.utc).timestamp()
    result = summarize_validity(now - 10, now + 86400 * 2 + 30, now_ts=now)
    assert result["days_remaining"] == 2
