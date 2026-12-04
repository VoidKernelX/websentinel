"""Website scanner tests."""

from __future__ import annotations

from websentinel.core.runner import run_module
from websentinel.modules.scanner import scan_website


def test_scan_reports_reachable_site(client, local_site):
    data = scan_website(local_site.url + "/", client, probe_schemes=False)
    assert data["reachable"] is True
    assert data["ok"] is True
    assert data["status_code"] == 200
    assert data["requested_url"] == local_site.url + "/"
    assert data["final_url"] == local_site.url + "/"
    assert data["https"] is False
    assert data["server"]["server"] == "TestServer/1.0"
    assert data["response_ms"] >= 0
    assert data["request_count"] == 1


def test_scan_records_same_site_redirect(client, local_site):
    data = scan_website(local_site.url + "/redirect", client, probe_schemes=False)
    assert data["status_code"] == 200
    assert data["final_url"] == local_site.url + "/ok"
    assert len(data["redirects"]) == 1


def test_scan_records_blocked_cross_site_redirect(client, local_site):
    data = scan_website(local_site.url + "/cross", client, probe_schemes=False)
    assert data["status_code"] == 302
    assert data["blocked_redirect"] == "http://example.com/"
    assert data["blocked_reason"]


def test_scan_handles_404(client, local_site):
    data = scan_website(local_site.url + "/missing", client, probe_schemes=False)
    assert data["status_code"] == 404
    assert data["ok"] is False


def test_scan_scheme_probes_are_optional(client, local_site):
    with_probes = scan_website(local_site.url + "/", client, probe_schemes=True)
    assert len(with_probes["scheme_probes"]) == 2
    urls = [probe["url"] for probe in with_probes["scheme_probes"]]
    assert any(url.startswith("http://") for url in urls)
    assert any(url.startswith("https://") for url in urls)


def test_run_module_captures_errors(client, local_site):
    result = run_module(
        "scan",
        local_site.url,
        scan_website,
        local_site.url,
        client,
        probe_schemes=False,
    )
    assert result.success is True
    assert result.module == "scan"
    assert result.duration_ms >= 0
    assert result.data["status_code"] == 200


def test_run_module_records_expected_failure(client):
    from websentinel.core.errors import TargetValidationError

    def failing(_url, _client):
        raise TargetValidationError("bad target")

    result = run_module("scan", "https://example.com", failing, "https://example.com", client)
    assert result.success is False
    assert result.error == "bad target"
    assert result.error_type == "TargetValidationError"
    assert result.data == {}
