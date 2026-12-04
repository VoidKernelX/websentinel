"""HTTP security header analysis tests."""

from __future__ import annotations

from websentinel.modules.headers import (
    _grade_for,
    _parse_cookies,
    _parse_hsts,
    analyze_headers,
)


def test_all_headers_pass_over_plain_http(client, local_site):
    data = analyze_headers(local_site.url + "/headers", client)
    assert data["https"] is False
    assert data["score"] == 70
    assert data["grade"] == "C"
    assert data["present"] == 9
    assert data["missing"] == 2
    assert data["warnings"] == 0

    checks = {check["id"]: check for check in data["checks"]}
    assert checks["https"]["status"] == "fail"
    assert checks["hsts"]["status"] == "fail"
    assert checks["csp"]["status"] == "pass"
    assert checks["x-frame-options"]["status"] == "pass"
    assert checks["cookies"]["status"] == "pass"
    assert len(data["cookies"]) == 1
    assert data["cookies"][0]["secure"] is True


def test_missing_headers_are_flagged(client, local_site):
    data = analyze_headers(local_site.url + "/ok", client)
    checks = {check["id"]: check for check in data["checks"]}
    assert checks["csp"]["status"] == "fail"
    assert checks["hsts"]["status"] == "fail"
    assert checks["x-frame-options"]["status"] == "fail"
    assert data["score"] == 10
    assert data["grade"] == "F"
    assert data["missing"] == 10


def test_information_disclosure_is_reported(client, local_site):
    data = analyze_headers(local_site.url + "/ok", client)
    headers = {item["header"] for item in data["disclosure"]}
    assert "Server" in headers


def test_hsts_parser_accepts_recommended_policy():
    parsed = _parse_hsts("max-age=31536000; includeSubDomains; preload")
    assert parsed == {
        "max_age": 31536000,
        "include_subdomains": True,
        "preload": True,
        "valid": True,
    }


def test_hsts_parser_rejects_invalid_max_age():
    assert _parse_hsts("max-age=not-a-number")["valid"] is False
    assert _parse_hsts(None)["valid"] is False


def test_cookie_parser_reports_missing_flags():
    cookies = _parse_cookies(["session=abc; Path=/"], https=True)
    assert len(cookies) == 1
    assert cookies[0]["name"] == "session"
    assert "Missing Secure flag" in cookies[0]["issues"]
    assert "Missing HttpOnly flag" in cookies[0]["issues"]
    assert "Missing SameSite attribute" in cookies[0]["issues"]


def test_cookie_parser_accepts_secure_cookie():
    cookies = _parse_cookies(
        ["session=abc; Secure; HttpOnly; SameSite=Strict"], https=True
    )
    assert cookies[0]["issues"] == []


def test_cookie_parser_flags_samesite_none_without_secure():
    cookies = _parse_cookies(["pref=1; HttpOnly; SameSite=None"], https=True)
    assert "SameSite=None without Secure" in cookies[0]["issues"]


def test_grade_boundaries():
    assert _grade_for(100) == "A"
    assert _grade_for(90) == "A"
    assert _grade_for(80) == "B"
    assert _grade_for(70) == "C"
    assert _grade_for(50) == "D"
    assert _grade_for(49) == "F"
