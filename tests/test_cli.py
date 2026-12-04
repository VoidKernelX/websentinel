"""Command-line interface tests (no external network required)."""

from __future__ import annotations

import pytest

from websentinel.cli import build_parser, main
from websentinel.config import Settings
from websentinel.report.builder import build_report
from websentinel.report.storage import save_report
from websentinel.core.models import ModuleResult


def test_parser_accepts_scan_options():
    parser = build_parser()
    args = parser.parse_args(
        ["scan", "example.com", "--timeout", "5", "--delay", "0", "--max-requests", "20"]
    )
    assert args.command == "scan"
    assert args.url == "example.com"
    assert args.timeout == 5.0
    assert args.delay == 0.0
    assert args.max_requests == 20


def test_parser_rejects_out_of_range_timeout():
    parser = build_parser()
    with pytest.raises(SystemExit):
        parser.parse_args(["scan", "example.com", "--timeout", "0"])


def test_version_flag_exits_successfully(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert "WebSentinel" in capsys.readouterr().out


def test_version_accepts_no_color_after_subcommand(capsys):
    assert main(["version", "--no-color"]) == 0
    assert "WebSentinel CLI" in capsys.readouterr().out


def test_version_queries_distribution_names_not_import_names(monkeypatch, capsys):
    import importlib.metadata as metadata

    seen = []
    real_version = metadata.version

    def spy(name):
        seen.append(name)
        return real_version(name)

    monkeypatch.setattr(metadata, "version", spy)
    assert main(["version"]) == 0
    capsys.readouterr()
    assert "beautifulsoup4" in seen
    assert "dnspython" in seen
    assert "bs4" not in seen
    assert "dns" not in seen


def test_version_command(capsys):
    assert main(["version"]) == 0
    output = capsys.readouterr().out
    assert "WebSentinel CLI" in output
    assert "Python" in output


def test_no_command_without_terminal_prints_help(capsys):
    assert main([]) == 0
    output = capsys.readouterr().out
    assert "usage:" in output
    assert "Interactive menu unavailable" in output


def test_menu_requires_terminal(capsys):
    assert main(["menu"]) == 2
    assert "requires a terminal" in capsys.readouterr().out


def test_invalid_url_exits_with_usage_error(capsys):
    assert main(["scan", "not a url", "--yes"]) == 2
    assert "Invalid target" in capsys.readouterr().out


def test_invalid_domain_exits_with_usage_error(capsys):
    assert main(["dns", "127.0.0.1", "--yes"]) == 2
    assert "Invalid domain" in capsys.readouterr().out


def test_private_target_is_rejected_by_module(capsys):
    assert main(["ssl", "http://127.0.0.1:1", "--yes"]) == 1
    output = capsys.readouterr().out
    assert "non-public" in output or "Refusing" in output


def test_authorization_required_without_yes(capsys):
    assert main(["ssl", "http://127.0.0.1:1"]) == 2
    assert "Authorization confirmation is required" in capsys.readouterr().out


def test_settings_show(capsys):
    assert main(["settings", "--show"]) == 0
    output = capsys.readouterr().out
    assert "Current settings" in output
    assert "max_requests" in output


def test_settings_set_persists_value(capsys):
    assert main(["settings", "--set", "timeout=3.5"]) == 0
    assert "Settings saved" in capsys.readouterr().out
    assert Settings.load().timeout == 3.5


def test_settings_invalid_value_fails(capsys):
    assert main(["settings", "--set", "timeout=999"]) == 2
    assert "Invalid setting" in capsys.readouterr().out


def test_settings_reset_without_confirmation_fails(capsys):
    assert main(["settings", "--reset"]) == 2
    assert "Re-run with --yes" in capsys.readouterr().out


def test_settings_reset_cancelled_interactively(monkeypatch, capsys):
    monkeypatch.setattr("websentinel.cli._is_interactive", lambda: True)
    monkeypatch.setattr(
        "websentinel.cli.Confirm.ask", lambda *args, **kwargs: False
    )
    assert main(["settings", "--reset"]) == 0
    assert "Reset cancelled." in capsys.readouterr().out


def test_report_list_with_no_reports(capsys):
    assert main(["report", "--list"]) == 0
    assert "No reports yet" in capsys.readouterr().out


def test_report_list_shows_saved_report(capsys, tmp_path):
    settings = Settings()
    result = ModuleResult(
        module="scan",
        target="https://example.com/",
        success=True,
        started_at="2026-12-02T12:00:00Z",
        duration_ms=10,
        data={"ok": True, "status_code": 200, "response_ms": 10.0},
    )
    report = build_report("https://example.com/", [result])
    save_report(report, settings.report_path, formats=("json", "html"))

    assert main(["report", "--list"]) == 0
    output = capsys.readouterr().out
    assert "Generated reports" in output
    assert ".json" in output
    assert ".html" in output


def test_report_delete_requires_yes(capsys):
    assert main(["report", "--delete", "missing.json"]) == 1
    assert "Report not found" in capsys.readouterr().out


def _wired_environment(monkeypatch):
    monkeypatch.setenv("WIRED_TERMINAL", "1")
    monkeypatch.setenv("WIRED_TERMINAL_INTERACTIVE", "1")
    monkeypatch.setenv("WIRED_TERMINAL_CAPABILITIES", "line-input,plain-text,utf-8")


def test_wired_host_opens_interactive_menu(monkeypatch, capsys):
    _wired_environment(monkeypatch)
    chamadas = []

    def fake_run_menu(settings):
        chamadas.append(settings)
        return 7

    monkeypatch.setattr("websentinel.interactive.run_menu", fake_run_menu)
    assert main([]) == 7
    output = capsys.readouterr().out
    assert "Interactive menu unavailable" not in output
    assert len(chamadas) == 1


def test_wired_host_runs_menu_subcommand(monkeypatch, capsys):
    _wired_environment(monkeypatch)
    monkeypatch.setattr(
        "websentinel.interactive.run_menu", lambda settings: 0
    )
    assert main(["menu"]) == 0
    assert "requires a terminal" not in capsys.readouterr().out

