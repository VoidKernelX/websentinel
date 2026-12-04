"""Report aggregation, storage and HTML rendering tests."""

from __future__ import annotations

import json

import pytest

from websentinel.core.errors import ReportError
from websentinel.core.models import ModuleResult
from websentinel.report.builder import build_report
from websentinel.report.html_report import render_html
from websentinel.report.storage import (
    delete_report,
    list_reports,
    resolve_report,
    save_report,
    write_json,
)

NOW = "2026-12-02T12:00:00Z"


def module(module_name, data, *, success=True, error=None, duration_ms=12):
    return ModuleResult(
        module=module_name,
        target="https://example.com/",
        success=success,
        started_at=NOW,
        duration_ms=duration_ms,
        data=data,
        error=error,
        error_type="NetworkError" if error else None,
    )


def sample_results():
    return [
        module(
            "scan",
            {
                "ok": True,
                "status_code": 200,
                "https": True,
                "response_ms": 42.0,
            },
        ),
        module(
            "ssl",
            {
                "valid": True,
                "validity": {"days_remaining": 90, "expires_soon": False},
                "issues": [],
            },
        ),
        module(
            "headers",
            {
                "score": 80,
                "grade": "B",
                "checks": [
                    {
                        "id": "csp",
                        "status": "fail",
                        "severity": "high",
                        "recommendation": "Fix the CSP.",
                    },
                    {
                        "id": "https",
                        "status": "pass",
                        "severity": "high",
                        "recommendation": "Keep HTTPS.",
                    },
                ],
                "disclosure": [],
            },
        ),
        module(
            "links",
            {"summary": {"checked": 10, "broken": 0, "errors": 0}},
        ),
    ]


def test_build_report_scores_and_structures_output():
    report = build_report(
        "https://example.com/",
        sample_results(),
        scan_type="full",
        duration_ms=1234,
        generated_at=NOW,
    )
    assert report["schema_version"] == 2
    assert report["generator"]["name"] == "WebSentinel CLI"
    assert report["generated_at"] == NOW
    assert report["scan_type"] == "full"
    assert report["duration_ms"] == 1234
    assert set(report["results"]) == {"scan", "ssl", "headers", "links"}

    summary = report["summary"]
    assert summary["score"] == 89
    assert summary["grade"] == "B"
    assert summary["modules_total"] == 4
    assert summary["modules_successful"] == 4
    assert summary["modules_failed"] == 0
    assert summary["finding_counts"]["high"] == 1
    assert any("CSP" in item["recommendation"] for item in summary["recommendations"])


def test_failed_scan_reduces_score():
    results = sample_results()
    results[0] = module("scan", {}, success=False, error="timeout")
    report = build_report("https://example.com/", results, generated_at=NOW)
    assert report["summary"]["score"] == 69
    assert report["summary"]["grade"] == "D"
    assert report["summary"]["modules_failed"] == 1


def test_failed_ssl_and_dns_generate_recommendations():
    results = [
        module("ssl", {}, success=False, error="tls failed"),
        module("dns", {}, success=False, error="dns failed"),
    ]
    report = build_report("https://example.com/", results, generated_at=NOW)
    messages = [item["recommendation"] for item in report["summary"]["recommendations"]]
    assert any("SSL/TLS Analyzer" in message for message in messages)
    assert any(("DNS Analyzer" in message or "DNS Intelligence" in message) for message in messages)


def test_recommendations_are_deduplicated_and_sorted():
    results = [
        module(
            "headers",
            {
                "score": 40,
                "grade": "F",
                "checks": [
                    {
                        "status": "fail",
                        "severity": "low",
                        "recommendation": "Same advice.",
                    },
                    {
                        "status": "warn",
                        "severity": "high",
                        "recommendation": "Same advice.",
                    },
                    {
                        "status": "fail",
                        "severity": "medium",
                        "recommendation": "Another fix.",
                    },
                ],
                "disclosure": [],
            },
        )
    ]
    report = build_report("https://example.com/", results, generated_at=NOW)
    recommendations = report["summary"]["recommendations"]
    assert [item["recommendation"] for item in recommendations].count("Same advice.") == 1
    assert recommendations[0]["recommendation"] == "Another fix."
    assert recommendations[1]["recommendation"] == "Same advice."


def test_report_with_no_results_is_successful():
    report = build_report("https://example.com/", [], generated_at=NOW)
    assert report["summary"]["score"] == 100
    assert report["summary"]["grade"] == "A"
    assert report["summary"]["modules_total"] == 0


def test_save_report_writes_json_and_html(tmp_path):
    report = build_report("https://example.com/", sample_results(), generated_at=NOW)
    directory = tmp_path / "reports"
    paths = save_report(report, directory, formats=("json", "html"))
    assert set(paths) == {"json", "html"}
    for path in paths.values():
        assert path.is_file()
    assert json.loads(paths["json"].read_text(encoding="utf-8"))["target"] == report["target"]
    html = paths["html"].read_text(encoding="utf-8")
    assert html.startswith("<!DOCTYPE html>")
    assert "Content-Security-Policy" in html
    assert "Web Security Diagnostic Report" in html


def test_save_report_uses_unique_names(tmp_path):
    report = build_report("https://example.com/", sample_results(), generated_at=NOW)
    first = save_report(report, tmp_path, formats=("json",))
    second = save_report(report, tmp_path, formats=("json",))
    assert first["json"] != second["json"]
    assert first["json"].is_file() and second["json"].is_file()


def test_save_report_honours_explicit_paths(tmp_path):
    report = build_report("https://example.com/", sample_results(), generated_at=NOW)
    custom = tmp_path / "nested" / "custom.json"
    paths = save_report(
        report,
        tmp_path,
        formats=("json",),
        json_path=custom,
    )
    assert paths["json"] == custom
    assert custom.is_file()


def test_save_report_rejects_same_explicit_path_for_both_formats(tmp_path):
    report = build_report("https://example.com/", sample_results(), generated_at=NOW)
    same = tmp_path / "report.out"
    with pytest.raises(ReportError):
        save_report(
            report,
            tmp_path,
            formats=("json", "html"),
            json_path=same,
            html_path=same,
        )


def test_save_report_rejects_empty_format_list(tmp_path):
    with pytest.raises(ReportError):
        save_report({}, tmp_path, formats=("pdf",))


def test_list_resolve_and_delete_reports(tmp_path):
    report = build_report("https://example.com/", sample_results(), generated_at=NOW)
    paths = save_report(report, tmp_path, formats=("json", "html"))
    reports = list_reports(tmp_path)
    assert len(reports) == 2
    assert {item["format"] for item in reports} == {"json", "html"}

    resolved = resolve_report(tmp_path, paths["json"].name)
    assert resolved == paths["json"].resolve()
    delete_report(tmp_path, paths["json"].name)
    assert not paths["json"].exists()
    assert len(list_reports(tmp_path)) == 1


def test_resolve_report_blocks_path_traversal(tmp_path):
    directory = tmp_path / "reports"
    directory.mkdir()
    outside = tmp_path / "secret.json"
    outside.write_text("{}", encoding="utf-8")
    with pytest.raises(ReportError):
        resolve_report(directory, outside)
    with pytest.raises(ReportError):
        resolve_report(directory, "../secret.json")


def test_write_json_rejects_non_serialisable_data(tmp_path):
    with pytest.raises(ReportError):
        write_json({"bad": object()}, tmp_path / "bad.json")


def test_html_report_escapes_untrusted_values():
    report = build_report(
        "<script>alert(1)</script>",
        [
            module(
                "scan",
                {},
                success=False,
                error="<img src=x onerror=alert(1)>",
            )
        ],
        generated_at=NOW,
    )
    html = render_html(report)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<img src=x onerror=alert(1)>" not in html
    assert "&lt;img src=x onerror=alert(1)&gt;" in html
    assert "default-src 'none'" in html
