"""Terminal rendering smoke tests using an off-screen Rich console."""

from __future__ import annotations

import io
from pathlib import Path

from rich.console import Console

from websentinel.core.models import ModuleResult
from websentinel.ui.components import (
    main_menu_panel,
    print_banner,
    summary_panel,
)
from websentinel.ui.render import (
    render_module_overview,
    render_report_paths,
    render_result,
)
from websentinel.ui.theme import SENTINEL_THEME


def _console():
    return Console(file=io.StringIO(), force_terminal=False, width=110, theme=SENTINEL_THEME)


def _result(module, data, success=True, error=None):
    return ModuleResult(
        module=module,
        target="https://example.com/",
        success=success,
        started_at="2026-12-02T12:00:00Z",
        duration_ms=10,
        data=data,
        error=error,
        error_type="NetworkError" if error else None,
    )


SCAN = {
    "requested_url": "https://example.com/",
    "final_url": "https://example.com/",
    "status_code": 200,
    "reason": "OK",
    "response_ms": 12.5,
    "http_version": "HTTP/1.1",
    "https": True,
    "server": {"server": "nginx", "x_powered_by": None},
    "content_type": "text/html",
    "content_length": 512,
    "request_count": 1,
    "reachable": True,
    "ok": True,
    "redirects": [],
    "scheme_probes": [],
}

SSL = {
    "hostname": "example.com",
    "port": 443,
    "connected_ip": "93.184.216.34",
    "tls_version": "TLSv1.3",
    "cipher": {"name": "TLS_AES_256_GCM_SHA384", "bits": 256},
    "verified": True,
    "valid": True,
    "validity": {"days_remaining": 80},
    "hostname_match": {"matches": True},
    "certificate": {
        "subject_line": "example.com",
        "issuer_line": "Test CA",
        "serial_number": "AB",
        "not_before": "2025-01-01T00:00:00Z",
        "not_after": "2030-01-01T00:00:00Z",
        "fingerprint_sha256": "AA:BB",
        "subject_alt_names": [{"value": "example.com"}],
    },
    "issues": [],
}

HEADERS = {
    "score": 80,
    "grade": "B",
    "present": 9,
    "warnings": 0,
    "missing": 2,
    "checks": [
        {
            "header": "Content-Security-Policy",
            "status": "pass",
            "severity": "high",
            "risk": "XSS risk.",
            "recommendation": "Keep the policy.",
        }
    ],
    "cookies": [],
    "disclosure": [],
    "headers": [["Server", "nginx"]],
}

DNS = {
    "domain": "example.com",
    "canonical_name": None,
    "total_records": 1,
    "records": {"A": [{"value": "93.184.216.34", "ttl": 300, "private": False}]},
    "errors": {},
}

TECH = {
    "technologies": [
        {
            "name": "Nginx",
            "category": "Web Server",
            "confidence": "high",
            "version": "1.25.3",
            "evidence": ["Server: nginx"],
        }
    ],
    "html_truncated": False,
}

LINKS = {
    "summary": {
        "pages_crawled": 1,
        "total_discovered": 1,
        "internal": 1,
        "external": 0,
        "checked": 1,
        "ok": 1,
        "broken": 0,
        "blocked": 0,
        "errors": 0,
        "external_checking_enabled": False,
    },
    "links": [
        {
            "url": "https://example.com/ok",
            "text": "OK",
            "internal": True,
            "status": "ok",
            "status_code": 200,
            "elapsed_ms": 10,
        }
    ],
}


def test_banner_and_menu_render():
    console = _console()
    print_banner(console)
    console.print(main_menu_panel(console))
    output = console.file.getvalue()
    assert "WebSentinel CLI" in output
    assert "MAIN MENU" in output
    assert "Website Scanner" in output
    assert "Exit" in output


def test_each_module_renders():
    cases = [
        ("scan", SCAN, "Website"),
        ("ssl", SSL, "TLS connection"),
        ("headers", HEADERS, "Header score"),
        ("dns", DNS, "DNS records"),
        ("tech", TECH, "Detected technologies"),
        ("links", LINKS, "LINK CHECK SUMMARY"),
    ]
    for module, data, needle in cases:
        console = _console()
        render_result(_result(module, data), console)
        assert needle in console.file.getvalue(), module


def test_failed_result_renders_error():
    console = _console()
    render_result(_result("scan", {}, success=False, error="boom"), console)
    output = console.file.getvalue()
    assert "failed" in output
    assert "boom" in output


def test_module_overview_renders_success_and_failure():
    console = _console()
    results = [
        _result("scan", SCAN),
        _result("ssl", {}, success=False, error="tls failed"),
        _result("headers", HEADERS),
        _result("dns", DNS),
        _result("tech", TECH),
        _result("links", LINKS),
    ]
    render_module_overview(results, console)
    output = console.file.getvalue()
    assert "Module results" in output
    assert "SUCCESS" in output
    assert "ERROR" in output
    assert "tls failed" in output


def test_summary_panel_renders_score():
    console = _console()
    summary_panel(
        "https://example.com/",
        72,
        "C",
        [("high", 2), ("medium", 0), ("low", 3)],
        console,
    )
    output = console.file.getvalue()
    assert "DIAGNOSTIC SUMMARY" in output
    assert "72/100" in output
    assert "high: 2" in output


def test_report_paths_render(tmp_path):
    console = _console()
    render_report_paths(
        {"json": Path(tmp_path / "a.json"), "html": Path(tmp_path / "a.html")},
        console,
    )
    output = console.file.getvalue()
    assert "REPORTS SAVED" in output
    assert "a.json" in output
    assert "a.html" in output
