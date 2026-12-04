"""Command-line interface and interactive menu entry point."""

from __future__ import annotations

import argparse
import importlib.metadata
import math
import platform
import sys
import time
import webbrowser
from pathlib import Path
from typing import Any, Sequence

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TaskProgressColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.prompt import Confirm
from rich.table import Table
from rich.text import Text

from websentinel import __version__
from websentinel.authorization import ensure_authorization
from websentinel.config import (
    SETTING_SPECS,
    Settings,
    config_path,
    parse_set_overrides,
)
from websentinel.constants import APP_NAME, PROJECT_URL
from websentinel.core.errors import (
    ConfigurationError,
    ReportError,
    WebSentinelError,
)
from websentinel.report.builder import build_report
from websentinel.report.storage import delete_report, list_reports, resolve_report
from websentinel.services import persist_report, run_full_scan, run_single, ALL_MODULES
from websentinel.management.history import add_history_entry, list_history, clear_history
from websentinel.management.compare import load_report_ref, compare_reports
from websentinel.management.batch import load_targets, run_batch
from websentinel.management.watchlist import load_watchlist, add_target as wl_add, remove_target as wl_remove, watch as wl_watch
from websentinel.management.plugins import list_plugins as pl_list, install_plugin, set_plugin_enabled
from websentinel.management.export import export_report as export_report_file, export_history_csv
from websentinel.ui.components import (
    error,
    error_panel,
    info,
    info_panel,
    module_label,
    module_rule,
    success,
    summary_panel,
)
from websentinel.ui.render import (
    render_module_overview,
    render_report_paths,
    render_result,
)
from websentinel.ui.terminal import is_interactive
from websentinel.ui.theme import console, set_no_color
from websentinel.utils.formatting import human_bytes
from websentinel.utils.logging import configure_logging
from websentinel.utils.validators import normalize_domain, normalize_target

EXAMPLE_TEXT = """examples:
  python main.py
  python main.py scan https://example.com
  python main.py ssl example.com
  python main.py headers https://example.com
  python main.py dns example.com
  python main.py tech https://example.com
  python main.py links https://example.com --max-pages 3 --max-links 30
  python main.py full https://example.com
  python main.py full https://example.com --no-save
  python main.py report --list
  python main.py settings --show
"""


def _bounded_float(minimum: float, maximum: float):
    def parse(value: str) -> float:
        try:
            number = float(value)
        except ValueError as exc:
            raise argparse.ArgumentTypeError(f"expected a number, got {value!r}") from exc
        if not math.isfinite(number) or not minimum <= number <= maximum:
            raise argparse.ArgumentTypeError(
                f"must be between {minimum:g} and {maximum:g}"
            )
        return number

    return parse


def _bounded_int(minimum: int, maximum: int):
    def parse(value: str) -> int:
        try:
            number = int(value)
        except ValueError as exc:
            raise argparse.ArgumentTypeError(f"expected an integer, got {value!r}") from exc
        if not minimum <= number <= maximum:
            raise argparse.ArgumentTypeError(
                f"must be between {minimum} and {maximum}"
            )
        return number

    return parse


def _display_flags_parser() -> argparse.ArgumentParser:
    """Minimal display flags for commands that do not run diagnostics."""

    flags = argparse.ArgumentParser(add_help=False)
    flags.add_argument(
        "--no-color",
        action="store_true",
        default=argparse.SUPPRESS,
        help="disable ANSI colours",
    )
    flags.add_argument(
        "--verbose",
        action="store_true",
        default=argparse.SUPPRESS,
        help="verbose diagnostics",
    )
    return flags


def _common_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--timeout",
        type=_bounded_float(1, 120),
        default=None,
        metavar="SECONDS",
        help="request timeout (1-120 seconds)",
    )
    common.add_argument(
        "--delay",
        type=_bounded_float(0, 10),
        default=None,
        metavar="SECONDS",
        help="polite delay between requests (0-10 seconds)",
    )
    common.add_argument(
        "--max-requests",
        type=_bounded_int(1, 2000),
        default=None,
        metavar="N",
        help="maximum HTTP requests for this run (1-2000)",
    )
    common.add_argument(
        "--max-redirects",
        type=_bounded_int(0, 20),
        default=None,
        metavar="N",
        help="maximum redirect hops (0-20)",
    )
    common.add_argument(
        "--allow-external-redirects",
        action="store_true",
        default=False,
        help=(
            "follow redirects to other public hosts (only for authorized targets; "
            "same-site redirects are followed by default)"
        ),
    )
    common.add_argument(
        "--json",
        nargs="?",
        const="AUTO",
        default=None,
        metavar="PATH",
        help="write a JSON report (omit PATH for an automatic name)",
    )
    common.add_argument(
        "--html",
        nargs="?",
        const="AUTO",
        default=None,
        metavar="PATH",
        help="write an HTML report (omit PATH for an automatic name)",
    )
    common.add_argument(
        "--csv",
        nargs="?",
        const="AUTO",
        default=None,
        metavar="PATH",
        help="write a CSV report (omit PATH for an automatic name)",
    )
    common.add_argument(
        "--report-dir",
        default=None,
        metavar="DIR",
        help="override the report output directory",
    )
    common.add_argument(
        "-y",
        "--yes",
        action="store_true",
        default=argparse.SUPPRESS,
        help="confirm authorization / non-interactive prompts",
    )
    common.add_argument(
        "--no-color",
        action="store_true",
        default=argparse.SUPPRESS,
        help="disable ANSI colours",
    )
    common.add_argument(
        "--verbose",
        action="store_true",
        default=argparse.SUPPRESS,
        help="verbose diagnostics and tracebacks",
    )
    return common


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="websentinel",
        description=(
            "WebSentinel CLI - authorized, read-only web security diagnostics. "
            "It checks availability, TLS, HTTP headers, DNS records, technologies "
            "and links without exploitation or intrusive scanning."
        ),
        epilog=EXAMPLE_TEXT,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"{APP_NAME} {__version__} ({PROJECT_URL})",
    )
    parser.add_argument(
        "-y", "--yes", action="store_true", help="confirm authorization / prompts"
    )
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--verbose", action="store_true", help="verbose diagnostics")
    subparsers = parser.add_subparsers(dest="command", metavar="COMMAND")
    common = _common_parser()

    scan = subparsers.add_parser(
        "scan", parents=[common], help="website availability scanner"
    )
    scan.add_argument("url", help="target URL or hostname")
    scan.add_argument(
        "--no-probe-schemes",
        action="store_true",
        help="skip the extra HTTP and HTTPS availability probes",
    )

    ssl_parser = subparsers.add_parser(
        "ssl", parents=[common], help="SSL/TLS certificate analyzer"
    )
    ssl_parser.add_argument("target", help="hostname or URL (default port 443)")

    headers = subparsers.add_parser(
        "headers", parents=[common], help="HTTP security headers analyzer"
    )
    headers.add_argument("url", help="target URL")

    dns_parser = subparsers.add_parser(
        "dns", parents=[common], help="DNS records analyzer"
    )
    dns_parser.add_argument("domain", help="domain name (for example example.com)")

    tech = subparsers.add_parser(
        "tech", parents=[common], help="passive technology detector"
    )
    tech.add_argument("url", help="target URL")

    links = subparsers.add_parser(
        "links", parents=[common], help="bounded broken-link checker"
    )
    links.add_argument("url", help="starting URL")
    links.add_argument(
        "--external",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="check external links too (opt-in; only for authorized targets)",
    )
    links.add_argument(
        "--max-pages", type=_bounded_int(1, 50), default=None, help="pages to crawl (1-50)"
    )
    links.add_argument(
        "--max-links", type=_bounded_int(1, 500), default=None, help="links to check (1-500)"
    )

    intelligence = subparsers.add_parser("intelligence", parents=[common], help="website intelligence (RDAP, HTTP, server, page)")
    intelligence.add_argument("url", help="target URL or hostname")
    performance = subparsers.add_parser("performance", parents=[common], help="web performance analysis")
    performance.add_argument("url", help="target URL")
    seo = subparsers.add_parser("seo", parents=[common], help="SEO analyzer")
    seo.add_argument("url", help="target URL")
    cookies_cmd = subparsers.add_parser("cookies", parents=[common], help="cookie security analyzer")
    cookies_cmd.add_argument("url", help="target URL")
    privacy = subparsers.add_parser("privacy", parents=[common], help="privacy/third-party analyzer")
    privacy.add_argument("url", help="target URL")
    accessibility = subparsers.add_parser("accessibility", parents=[common], help="basic accessibility analyzer")
    accessibility.add_argument("url", help="target URL")
    sitemap = subparsers.add_parser("sitemap", parents=[common], help="sitemap analyzer")
    sitemap.add_argument("url", help="target URL")
    robots = subparsers.add_parser("robots", parents=[common], help="robots.txt analyzer")
    robots.add_argument("url", help="target URL")
    api = subparsers.add_parser("api", parents=[common], help="public API endpoint inspector")
    api.add_argument("url", help="API endpoint URL")
    full = subparsers.add_parser(
        "full", parents=[common], help="run every module and save a report"
    )
    full.add_argument("url", help="target URL")
    full.add_argument(
        "--no-save", action="store_true", help="do not write JSON/HTML reports"
    )
    full.add_argument(
        "--no-probe-schemes",
        action="store_true",
        help="skip the extra HTTP and HTTPS availability probes",
    )

    report = subparsers.add_parser(
        "report", parents=[common], help="list, open or delete reports"
    )
    report_group = report.add_mutually_exclusive_group()
    report_group.add_argument("--list", action="store_true", help="list reports (default)")
    report_group.add_argument("--open", metavar="FILE", help="open a report")
    report_group.add_argument("--delete", metavar="FILE", help="delete a report")

    settings = subparsers.add_parser(
        "settings", parents=[common], help="show or change persistent settings"
    )
    settings.add_argument("--show", action="store_true", help="show settings (default)")
    settings.add_argument(
        "--set",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="update a setting (repeatable)",
    )
    settings.add_argument("--reset", action="store_true", help="reset to defaults")

    batch = subparsers.add_parser("batch", parents=[common], help="batch scan targets from TXT/CSV")
    batch.add_argument("file", help="TXT or CSV file with targets")
    batch.add_argument("--concurrency", type=_bounded_int(1,10), default=None, help="max concurrent targets (1-10)")
    batch.add_argument("--full", action="store_true", help="run full diagnostic per target (default: quick scan)")
    history = subparsers.add_parser("history", parents=[_display_flags_parser()], help="show local scan history")
    history.add_argument("--limit", type=_bounded_int(1,500), default=20, help="number of entries")
    history.add_argument("--clear", action="store_true", help="clear history (requires --yes)")
    compare = subparsers.add_parser("compare", parents=[_display_flags_parser()], help="compare two reports/history entries")
    compare.add_argument("first", help="report path or history id/index")
    compare.add_argument("second", help="report path or history id/index")
    watch = subparsers.add_parser("watch", parents=[common], help="monitor watchlist targets while active")
    watch.add_argument("--add", metavar="URL", help="add target to watchlist")
    watch.add_argument("--remove", metavar="URL", help="remove target from watchlist")
    watch.add_argument("--list", action="store_true", help="list watchlist")
    watch.add_argument("--interval", type=_bounded_int(10,3600), default=None, help="seconds between checks")
    watch.add_argument("--once", action="store_true", help="run one check cycle")
    plugins = subparsers.add_parser("plugins", parents=[_display_flags_parser()], help="plugin manager")
    plugins.add_argument("--list", action="store_true", help="list plugins")
    plugins.add_argument("--install", metavar="FILE", help="install plugin from .py file")
    plugins.add_argument("--enable", metavar="ID", help="enable installed plugin")
    plugins.add_argument("--disable", metavar="ID", help="disable plugin")
    export = subparsers.add_parser("export", parents=[common], help="export report/history")
    export.add_argument("source", nargs="?", help="report path or history id/index")
    export.add_argument("--format", choices=["json","html","csv","all"], default="all")
    export.add_argument("--out", dest="out_dir", help="output directory")
    export.add_argument("--history-csv", metavar="PATH", help="export history list to CSV")
    subparsers.add_parser(
        "version", parents=[_display_flags_parser()], help="show version information"
    )
    subparsers.add_parser(
        "menu", parents=[_display_flags_parser()], help="open the interactive menu"
    )
    return parser


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _settings_for(args: argparse.Namespace) -> Settings:
    settings = Settings.load()
    overrides: dict[str, Any] = {}
    for attribute, key in (
        ("timeout", "timeout"),
        ("delay", "request_delay"),
        ("max_requests", "max_requests"),
        ("max_redirects", "max_redirects"),
        ("report_dir", "report_dir"),
    ):
        value = getattr(args, attribute, None)
        if value is not None:
            overrides[key] = value
    return settings.with_overrides(**overrides)


def _is_interactive() -> bool:
    return is_interactive(console)


def _validate_url(value: str) -> str | None:
    try:
        return normalize_target(value).url
    except WebSentinelError as exc:
        error_panel("Invalid target", str(exc), console)
        return None


def _validate_domain(value: str) -> str | None:
    try:
        return normalize_domain(value)
    except WebSentinelError as exc:
        error_panel("Invalid domain", str(exc), console)
        return None


def _report_formats(args: argparse.Namespace, *, full: bool) -> tuple[str, ...]:
    if getattr(args, "no_save", False):
        return ()
    json_flag = getattr(args, "json", None)
    html_flag = getattr(args, "html", None)
    csv_flag = getattr(args, "csv", None)
    if full and json_flag is None and html_flag is None and csv_flag is None:
        return ("json", "html")
    formats = []
    if json_flag is not None:
        formats.append("json")
    if html_flag is not None:
        formats.append("html")
    if csv_flag is not None:
        formats.append("csv")
    return tuple(formats)


def _explicit_path(flag: str | None) -> str | None:
    if flag is None or flag == "AUTO":
        return None
    return flag


def _save_report(
    args: argparse.Namespace,
    settings: Settings,
    target: str,
    results: list[Any],
    scan_type: str,
    duration_ms: int,
    *,
    full: bool = False,
) -> tuple[dict[str, Path], dict[str, Any] | None]:
    formats = _report_formats(args, full=full)
    report = None
    if formats or full:
        report = build_report(
            target, results, scan_type=scan_type, duration_ms=duration_ms
        )
    if not formats:
        return {}, report
    try:
        paths = persist_report(
            report or {},
            settings,
            formats=formats,
            json_path=_explicit_path(getattr(args, "json", None)),
            html_path=_explicit_path(getattr(args, "html", None)),
            csv_path=_explicit_path(getattr(args, "csv", None)),
        )
        if report is not None:
            try:
                add_history_entry(settings, report, paths)
            except Exception:
                pass
        return paths, report
    except ReportError as exc:
        error_panel("Report could not be saved", str(exc), console)
        if report is not None:
            try:
                add_history_entry(settings, report, {})
            except Exception:
                pass
        return {}, report


def _render_paths_and_result(
    result: Any,
    paths: dict[str, Path],
    console_: Console = console,
) -> None:
    render_result(result, console_)
    if paths:
        render_report_paths(paths, console_)


def _run_with_status(
    description: str,
    func: Any,
) -> Any:
    with console.status(Text(description), spinner="dots"):
        return func()


def _single_command(
    args: argparse.Namespace,
    module: str,
    target: str,
    *,
    probe_schemes: bool = True,
    check_external: bool | None = None,
    max_pages: int | None = None,
    max_links: int | None = None,
    allow_external_redirects: bool = False,
) -> int:
    settings = _settings_for(args)
    if not ensure_authorization(settings, assume_yes=getattr(args, "yes", False)):
        return 2

    if module == "links":
        progress = Progress(
            SpinnerColumn(style="sentinel.accent"),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(bar_width=30),
            TaskProgressColumn(),
            TimeElapsedColumn(),
            console=console,
            transient=True,
        )
        task = progress.add_task("Collecting links...", total=None)

        def on_progress(phase: str, current: int, total: int) -> None:
            label = "Crawling pages" if phase == "crawl" else "Checking links"
            progress.update(
                task,
                description=f"{label}: {current}/{total}",
                completed=current,
                total=max(1, total),
            )

        started = time.perf_counter()
        with progress:
            result = run_single(
                module,
                target,
                settings,
                check_external=check_external,
                max_pages=max_pages,
                max_links=max_links,
                allow_external_redirects=allow_external_redirects,
                on_progress=on_progress,
            )
        duration_ms = int((time.perf_counter() - started) * 1000)
    else:
        started = time.perf_counter()
        result = _run_with_status(
            f"Running {module_label(module)}...",
            lambda: run_single(
                module,
                target,
                settings,
                probe_schemes=probe_schemes,
                check_external=check_external,
                max_pages=max_pages,
                max_links=max_links,
                allow_external_redirects=allow_external_redirects,
            ),
        )
        duration_ms = int((time.perf_counter() - started) * 1000)

    module_rule(module_label(module), target, console)
    paths, _report = _save_report(
        args, settings, target, [result], module, duration_ms
    )
    _render_paths_and_result(result, paths)
    return 0 if result.success else 1


# ---------------------------------------------------------------------------
# Command handlers
# ---------------------------------------------------------------------------


def _handle_scan(args: argparse.Namespace) -> int:
    target = _validate_url(args.url)
    if target is None:
        return 2
    return _single_command(
        args,
        "scan",
        target,
        probe_schemes=not args.no_probe_schemes,
        allow_external_redirects=args.allow_external_redirects,
    )


def _handle_ssl(args: argparse.Namespace) -> int:
    target = _validate_url(args.target)
    if target is None:
        return 2
    return _single_command(args, "ssl", target)


def _handle_headers(args: argparse.Namespace) -> int:
    target = _validate_url(args.url)
    if target is None:
        return 2
    return _single_command(
        args, "headers", target, allow_external_redirects=args.allow_external_redirects
    )


def _handle_dns(args: argparse.Namespace) -> int:
    target = _validate_domain(args.domain)
    if target is None:
        return 2
    return _single_command(args, "dns", target)


def _handle_tech(args: argparse.Namespace) -> int:
    target = _validate_url(args.url)
    if target is None:
        return 2
    return _single_command(
        args, "tech", target, allow_external_redirects=args.allow_external_redirects
    )


def _handle_links(args: argparse.Namespace) -> int:
    target = _validate_url(args.url)
    if target is None:
        return 2
    return _single_command(
        args,
        "links",
        target,
        check_external=args.external,
        max_pages=args.max_pages,
        max_links=args.max_links,
        allow_external_redirects=args.allow_external_redirects,
    )


def _handle_full(args: argparse.Namespace) -> int:
    target = _validate_url(args.url)
    if target is None:
        return 2
    settings = _settings_for(args)
    if not ensure_authorization(settings, assume_yes=getattr(args, "yes", False)):
        return 2

    started = time.perf_counter()
    progress = Progress(
        SpinnerColumn(style="sentinel.accent"),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(bar_width=28),
        TaskProgressColumn(),
        TimeElapsedColumn(),
        console=console,
        transient=True,
    )
    task = progress.add_task("Starting full diagnostic...", total=6)

    def on_module(module: str, phase: str, index: int, total: int) -> None:
        if phase == "start":
            progress.update(
                task,
                description=f"{module_label(module)} ({index}/{total})",
            )
        else:
            progress.advance(task)

    def on_link_progress(phase: str, current: int, total: int) -> None:
        label = "crawling" if phase == "crawl" else "checking links"
        progress.update(
            task,
            description=f"Link Checker: {label} {current}/{total}",
        )

    with progress:
        results = run_full_scan(
            target,
            settings,
            probe_schemes=not args.no_probe_schemes,
            allow_external_redirects=args.allow_external_redirects,
            on_module=on_module,
            on_link_progress=on_link_progress,
        )
    duration_ms = int((time.perf_counter() - started) * 1000)

    paths, report = _save_report(
        args, settings, target, results, "full", duration_ms, full=True
    )
    assert report is not None
    summary = report["summary"]
    module_rule("Full Diagnostic Scan", target, console)
    summary_panel(
        target,
        int(summary["score"]),
        str(summary["grade"]),
        summary["finding_counts"].items(),
        console,
    )
    render_module_overview(results, console)
    for result in results:
        module_rule(result.label, None, console)
        render_result(result, console)
    if paths:
        render_report_paths(paths, console)
    elif getattr(args, "no_save", False):
        info_panel(
            "No report saved",
            "Reporting was disabled with --no-save.",
            console,
        )
    failed = any(not result.success for result in results)
    return 1 if failed else 0


def _report_rows(reports: list[dict[str, Any]], settings: Settings) -> Table:
    table = Table(
        title="Generated reports",
        title_style="sentinel.accent",
        box=box.SIMPLE_HEAD,
        border_style="sentinel.border",
        header_style="sentinel.primary",
        expand=True,
        pad_edge=False,
    )
    table.add_column("#", justify="right", style="sentinel.muted", no_wrap=True)
    table.add_column("File", style="sentinel.title", overflow="fold")
    table.add_column("Type", no_wrap=True)
    table.add_column("Size", justify="right", no_wrap=True)
    table.add_column("Modified (UTC)", no_wrap=True)
    for index, report in enumerate(reports, start=1):
        table.add_row(
            str(index),
            report["name"],
            report["format"].upper(),
            human_bytes(report["size"]),
            report["modified"].replace("T", " ").replace("+00:00", "Z"),
        )
    table.caption = f"[sentinel.muted]{settings.report_path}[/]"
    return table


def _handle_report(args: argparse.Namespace) -> int:
    settings = _settings_for(args)
    if args.open:
        try:
            path = resolve_report(settings.report_path, args.open)
        except WebSentinelError as exc:
            error_panel("Report not found", str(exc), console)
            return 1
        try:
            opened = webbrowser.open(path.as_uri())
        except Exception as exc:  # noqa: BLE001
            error_panel("Could not open report", str(exc), console)
            return 1
        if opened:
            success(f"Opened {path}", console)
        else:
            info_panel("Report path", str(path), console)
        return 0

    if args.delete:
        try:
            path = resolve_report(settings.report_path, args.delete)
        except WebSentinelError as exc:
            error_panel("Report not found", str(exc), console)
            return 1
        if not getattr(args, "yes", False):
            if not _is_interactive():
                error("Re-run with --yes to delete reports non-interactively.", console)
                return 2
            if not Confirm.ask(f"Delete {path.name}?", default=False, console=console):
                info("Deletion cancelled.", console)
                return 0
        try:
            delete_report(settings.report_path, path)
        except WebSentinelError as exc:
            error_panel("Could not delete report", str(exc), console)
            return 1
        success(f"Deleted {path.name}", console)
        return 0

    reports = list_reports(settings.report_path)
    if not reports:
        info_panel(
            "No reports yet",
            f"No JSON or HTML reports were found in {settings.report_path}. "
            "Run a full diagnostic or add --json/--html to a module command.",
            console,
        )
        return 0
    console.print(_report_rows(reports, settings))
    return 0


def _settings_table(settings: Settings) -> Table:
    table = Table(
        title="Current settings",
        title_style="sentinel.accent",
        box=box.SIMPLE_HEAD,
        border_style="sentinel.border",
        header_style="sentinel.primary",
        expand=True,
        pad_edge=False,
    )
    table.add_column("Setting", style="sentinel.title", no_wrap=True)
    table.add_column("Value", overflow="fold")
    table.add_column("Description", style="sentinel.muted", overflow="fold")
    for spec in SETTING_SPECS:
        value = getattr(settings, spec.key)
        if isinstance(value, bool):
            rendered = "yes" if value else "no"
        else:
            rendered = str(value)
        table.add_row(spec.key, Text(rendered), spec.description)
    return table


def _handle_settings(args: argparse.Namespace) -> int:
    settings = _settings_for(args)
    if args.reset and args.set:
        error_panel("Conflicting options", "Use --reset or --set, not both.", console)
        return 2
    if args.reset:
        if not getattr(args, "yes", False):
            if not _is_interactive():
                error("Re-run with --yes to reset settings non-interactively.", console)
                return 2
            if not Confirm.ask("Reset all settings to defaults?", default=False, console=console):
                info("Reset cancelled.", console)
                return 0
        settings = Settings()
    if args.set:
        try:
            overrides = parse_set_overrides(args.set)
            settings.apply_mapping(overrides, strict=True)
        except ConfigurationError as exc:
            error_panel("Invalid setting", str(exc), console)
            return 2
    if args.reset or args.set:
        try:
            saved = settings.save()
        except ConfigurationError as exc:
            error_panel("Could not save settings", str(exc), console)
            return 1
        success(f"Settings saved to {saved}", console)
    console.print(_settings_table(settings))
    console.print(
        Text(f"Config file: {config_path()}", style="sentinel.muted"),
    )
    console.print(
        Text(f"Report directory: {settings.report_path}", style="sentinel.muted"),
    )
    return 0


def _handle_version(args: argparse.Namespace) -> int:
    # Keys are PyPI distribution names (what ``importlib.metadata`` looks up),
    # not import names: ``bs4``/``dns`` are modules, not distributions.
    packages = (
        ("rich", "rich"),
        ("requests", "requests"),
        ("beautifulsoup4", "beautifulsoup4"),
        ("dnspython", "dnspython"),
    )
    table = Table.grid(padding=(0, 2))
    table.add_column(style="sentinel.muted", justify="right")
    table.add_column()
    table.add_row("WebSentinel CLI", Text(__version__, style="sentinel.title"))
    table.add_row("Python", platform.python_version())
    table.add_row("Platform", platform.platform())
    for label, package in packages:
        try:
            version = importlib.metadata.version(package)
        except importlib.metadata.PackageNotFoundError:
            version = "not installed"
        table.add_row(label, version)
    console.print(
        Panel(
            table,
            title="[sentinel.title]VERSION[/]",
            subtitle=f"[sentinel.muted]{PROJECT_URL}[/]",
            border_style="sentinel.border",
            box=box.ROUNDED,
        )
    )
    return 0


def _handle_intelligence(args: argparse.Namespace) -> int:
    target = _validate_url(args.url)
    return 2 if target is None else _single_command(args, "intelligence", target, allow_external_redirects=getattr(args,'allow_external_redirects',False))

def _handle_performance(args: argparse.Namespace) -> int:
    target = _validate_url(args.url)
    return 2 if target is None else _single_command(args, "performance", target, allow_external_redirects=getattr(args,'allow_external_redirects',False))

def _handle_seo(args: argparse.Namespace) -> int:
    target = _validate_url(args.url)
    return 2 if target is None else _single_command(args, "seo", target, allow_external_redirects=getattr(args,'allow_external_redirects',False))

def _handle_cookies(args: argparse.Namespace) -> int:
    target = _validate_url(args.url)
    return 2 if target is None else _single_command(args, "cookies", target, allow_external_redirects=getattr(args,'allow_external_redirects',False))

def _handle_privacy(args: argparse.Namespace) -> int:
    target = _validate_url(args.url)
    return 2 if target is None else _single_command(args, "privacy", target, allow_external_redirects=getattr(args,'allow_external_redirects',False))

def _handle_accessibility(args: argparse.Namespace) -> int:
    target = _validate_url(args.url)
    return 2 if target is None else _single_command(args, "accessibility", target, allow_external_redirects=getattr(args,'allow_external_redirects',False))

def _handle_sitemap(args: argparse.Namespace) -> int:
    target = _validate_url(args.url)
    return 2 if target is None else _single_command(args, "sitemap", target, allow_external_redirects=getattr(args,'allow_external_redirects',False))

def _handle_robots(args: argparse.Namespace) -> int:
    target = _validate_url(args.url)
    return 2 if target is None else _single_command(args, "robots", target, allow_external_redirects=getattr(args,'allow_external_redirects',False))

def _handle_api(args: argparse.Namespace) -> int:
    target = _validate_url(args.url)
    return 2 if target is None else _single_command(args, "api", target, allow_external_redirects=getattr(args,'allow_external_redirects',False))

def _handle_batch(args: argparse.Namespace) -> int:
    settings = _settings_for(args)
    if not ensure_authorization(settings, assume_yes=getattr(args, "yes", False)): return 2
    try:
        targets = load_targets(args.file)
    except Exception as exc:
        error_panel("Batch file error", str(exc), console); return 2
    if not targets:
        error_panel("Batch", "No targets found in file.", console); return 2
    from websentinel.report.builder import build_report
    def runner(t, s):
        res = run_full_scan(t, s) if getattr(args,'full',False) else [run_single('scan', t, s)]
        report = build_report(t, res, scan_type='full' if getattr(args,'full',False) else 'scan', duration_ms=sum(r.duration_ms for r in res))
        paths = persist_report(report, s, formats=("json","html"))
        add_history_entry(s, report, paths)
        return report
    info(f"Batch scanning {len(targets)} target(s)...", console)
    result = run_batch(targets, settings, runner, concurrency=getattr(args,'concurrency',None), on_progress=lambda d,tgt,st,s: info(f"[{d}/{tgt}] {st}: {s}", console))
    console.print(Text(f"Batch complete: {result['successful']}/{result['total']} successful", style="sentinel.success"))
    return 0 if result['failed']==0 else 1

def _handle_history(args: argparse.Namespace) -> int:
    settings = _settings_for(args)
    if getattr(args,'clear',False):
        if not getattr(args,'yes',False): error("Use --yes to clear history.", console); return 2
        n = clear_history(settings); success(f"Cleared {n} history entries.", console); return 0
    entries = list_history(settings, limit=getattr(args,'limit',20))
    if not entries: info_panel("History", "No history entries found.", console); return 0
    table = Table(title="Scan History", box=box.SIMPLE_HEAD, border_style="sentinel.border")
    table.add_column("ID", style="sentinel.muted"); table.add_column("Date"); table.add_column("Target", overflow="fold"); table.add_column("Type"); table.add_column("Score", justify="right")
    for e in entries:
        table.add_row(str(e.get('id','')), str(e.get('generated_at','')), str(e.get('target','')), str(e.get('scan_type','')), str(e.get('score','')))
    console.print(table)
    return 0

def _handle_compare(args: argparse.Namespace) -> int:
    settings = _settings_for(args)
    try:
        a = load_report_ref(settings, args.first); b = load_report_ref(settings, args.second)
        cmp = compare_reports(a,b)
    except Exception as exc:
        error_panel("Compare error", str(exc), console); return 2
    console.print(Text(f"Comparing: {cmp['a'].get('target')} vs {cmp['b'].get('target')}", style="sentinel.title"))
    table = Table(title="Score Comparison", box=box.SIMPLE_HEAD)
    table.add_column("Category"); table.add_column("A", justify="right"); table.add_column("B", justify="right"); table.add_column("Delta", justify="right")
    for k,v in (cmp.get('scores') or {}).items():
        d=v['delta']; style='sentinel.success' if d>0 else ('sentinel.error' if d<0 else 'sentinel.muted')
        table.add_row(k, str(v['a']), str(v['b']), Text(f"{d:+d}", style=style))
    console.print(table)
    return 0

def _handle_watch(args: argparse.Namespace) -> int:
    settings = _settings_for(args)
    if getattr(args,'add',None): e = wl_add(settings, args.add); success(f"Added to watchlist: {e['url']}", console); return 0
    if getattr(args,'remove',None): ok = wl_remove(settings, args.remove); (success if ok else error)(f"Remove {args.remove}: {'ok' if ok else 'not found'}", console); return 0 if ok else 1
    if getattr(args,'list',False):
        items = load_watchlist(settings)
        if not items: info_panel("Watchlist","Watchlist is empty.", console); return 0
        for i in items: console.print(Text(f"- {i.get('url')} (enabled={i.get('enabled',True)})"))
        return 0
    if not ensure_authorization(settings, assume_yes=getattr(args,'yes',False)): return 2
    from websentinel.report.builder import build_report
    def check(url, s):
        res = [run_single('scan', url, s)]
        return build_report(url, res, scan_type='watch', duration_ms=sum(r.duration_ms for r in res))
    info("Watch mode active. Press Ctrl+C to stop.", console)
    try:
        wl_watch(settings, check, interval=getattr(args,'interval',None), iterations=1 if getattr(args,'once',False) else None, on_result=lambda r: console.print(Text(f"{r.get('checked_at')} {r.get('url')} score={r.get('score')} {'CHANGED' if r.get('changed') else ''} {r.get('error','')}", style='sentinel.warning' if r.get('changed') or r.get('error') else 'sentinel.muted')))
    except KeyboardInterrupt:
        info("Watch stopped.", console)
    return 0

def _handle_plugins(args: argparse.Namespace) -> int:
    settings = _settings_for(args)
    if getattr(args,'install',None): meta = install_plugin(settings, args.install); success(f"Installed plugin {meta.get('id')}", console); return 0
    if getattr(args,'enable',None): meta = set_plugin_enabled(settings, args.enable, True); success(f"Enabled plugin {meta.get('id')}", console); return 0
    if getattr(args,'disable',None): meta = set_plugin_enabled(settings, args.disable, False); success(f"Disabled plugin {meta.get('id')}", console); return 0
    items = pl_list(settings)
    if not items: info_panel("Plugins","No plugins found. Install with --install <file.py>.", console); return 0
    table = Table(title="Plugins", box=box.SIMPLE_HEAD)
    table.add_column("ID"); table.add_column("Name"); table.add_column("Version"); table.add_column("Enabled"); table.add_column("Path", overflow="fold")
    for it in items:
        table.add_row(str(it.get('id')), str(it.get('name')), str(it.get('version')), 'yes' if it.get('enabled') else 'no', str(it.get('path')))
    console.print(table)
    return 0

def _handle_export(args: argparse.Namespace) -> int:
    settings = _settings_for(args)
    if getattr(args,'history_csv',None):
        from websentinel.management.history import load_history
        pth = export_history_csv(load_history(settings), args.history_csv)
        success(f"History exported to {pth}", console); return 0
    if not args.source:
        error_panel("Export", "Provide report/history reference or --history-csv.", console); return 2
    try:
        report = load_report_ref(settings, args.source)
    except Exception as exc:
        error_panel("Export", str(exc), console); return 2
    fmt = getattr(args,'format','all')
    formats = ('json','html','csv') if fmt=='all' else (fmt,)
    paths = export_report_file(report, settings, formats=formats, out_dir=getattr(args,'out_dir',None))
    render_report_paths(paths, console)
    return 0

_COMMANDS = {
    "scan": _handle_scan,
    "intelligence": _handle_intelligence,
    "headers": _handle_headers,
    "ssl": _handle_ssl,
    "dns": _handle_dns,
    "tech": _handle_tech,
    "performance": _handle_performance,
    "seo": _handle_seo,
    "cookies": _handle_cookies,
    "privacy": _handle_privacy,
    "accessibility": _handle_accessibility,
    "links": _handle_links,
    "sitemap": _handle_sitemap,
    "robots": _handle_robots,
    "api": _handle_api,
    "full": _handle_full,
    "batch": _handle_batch,
    "history": _handle_history,
    "compare": _handle_compare,
    "watch": _handle_watch,
    "watchlist": _handle_watch,
    "plugins": _handle_plugins,
    "export": _handle_export,
    "report": _handle_report,
    "settings": _handle_settings,
    "version": _handle_version,
}


def main(argv: Sequence[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    args = parser.parse_args(argv)

    set_no_color(bool(getattr(args, "no_color", False)))
    configure_logging(bool(getattr(args, "verbose", False)))

    try:
        if args.command is None:
            if _is_interactive():
                from websentinel.interactive import run_menu

                return run_menu(Settings.load())
            parser.print_help()
            console.print()
            info_panel(
                "Interactive menu unavailable",
                "stdin/stdout is not a terminal. Use a subcommand such as "
                "`python main.py full https://example.com`.",
                console,
            )
            return 0
        if args.command == "menu":
            if not _is_interactive():
                error("The interactive menu requires a terminal.", console)
                return 2
            from websentinel.interactive import run_menu

            return run_menu(Settings.load())
        handler = _COMMANDS.get(args.command)
        if handler is None:  # pragma: no cover - argparse prevents this
            parser.error(f"unknown command {args.command!r}")
        return int(handler(args))
    except KeyboardInterrupt:
        console.print()
        error("Cancelled by user.", console)
        return 130
    except WebSentinelError as exc:
        error_panel("WebSentinel error", str(exc), console)
        return 1
    except Exception as exc:  # noqa: BLE001 - final safety net
        if getattr(args, "verbose", False):
            console.print_exception(show_locals=False)
        error_panel(
            "Unexpected error",
            f"{type(exc).__name__}: {exc}. Re-run with --verbose for details.",
            console,
        )
        return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
