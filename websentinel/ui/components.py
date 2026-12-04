"""Reusable Rich components: banner, menus, badges and notices."""

from __future__ import annotations

from typing import Any, Iterable

from rich import box
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from websentinel.constants import (
    APP_NAME,
    AUTHORIZATION_NOTICE,
    MODULE_LABELS,
    PROJECT_URL,
    VERSION,
)
from websentinel.ui.theme import console as default_console

_BANNER = r"""
 __        __   _     ____             _   _            _ 
 \ \      / /__| |__ / ___|  ___ _ __ | |_(_)_ __   ___| |
  \ \ /\ / / _ \ '_ \\___ \ / _ \ '_ \| __| | '_ \ / _ \ |
   \ V  V /  __/ |_) |__) |  __/ | | | |_| | | | |  __/ |
    \_/\_/ \___|_.__/____/ \___|_| |_|\__|_|_| |_|\___|_|
"""

_BANNER_STYLES = (
    "sentinel.logo1",
    "sentinel.logo2",
    "sentinel.logo3",
    "sentinel.logo4",
    "sentinel.logo5",
)

_STATUS_STYLES = {
    "pass": "sentinel.success",
    "ok": "sentinel.success",
    "success": "sentinel.success",
    "valid": "sentinel.success",
    "warn": "sentinel.warning",
    "warning": "sentinel.warning",
    "redirect": "sentinel.warning",
    "blocked": "sentinel.warning",
    "fail": "sentinel.error",
    "failed": "sentinel.error",
    "error": "sentinel.error",
    "broken": "sentinel.error",
    "invalid": "sentinel.error",
    "expired": "sentinel.error",
    "skipped": "sentinel.muted",
    "not_checked": "sentinel.muted",
    "info": "sentinel.info",
}

_SEVERITY_STYLES = {
    "critical": "sentinel.critical",
    "high": "sentinel.high",
    "medium": "sentinel.medium",
    "low": "sentinel.low",
    "info": "sentinel.none",
}


def text(value: Any, style: str | None = None) -> Text:
    """Create a Text object; dynamic values never pass through Rich markup."""

    return Text("" if value is None else str(value), style=style)


def status_badge(status: str) -> Text:
    return Text(
        (status or "unknown").replace("_", " ").upper(),
        style=_STATUS_STYLES.get(status, "sentinel.none"),
    )


def severity_badge(severity: str) -> Text:
    name = (severity or "info").lower()
    return Text(name.upper(), style=_SEVERITY_STYLES.get(name, "sentinel.none"))


def score_style(score: int) -> str:
    if score >= 90:
        return "sentinel.success"
    if score >= 70:
        return "sentinel.warning"
    return "sentinel.error"


def print_banner(console: Console = default_console) -> None:
    lines = [line for line in _BANNER.splitlines() if line.strip()]
    for line, style in zip(lines, _BANNER_STYLES):
        console.print(Text(line, style=style))
    console.print()
    console.print(
        Text.assemble(
            (f"{APP_NAME}", "sentinel.title"),
            (f"  v{VERSION}", "sentinel.muted"),
        )
    )
    console.print(Text("See Beyond the Surface.", style="sentinel.accent"))
    console.print(
        Text(
            "Authorized, passive web diagnostics  |  Use only with permission",
            style="sentinel.muted",
        )
    )
    console.print(
        Text.assemble(
            ("Developer: ", "sentinel.muted"),
            (PROJECT_URL, "sentinel.muted"),
        )
    )
    console.print()


def main_menu_panel(console: Console = default_console) -> Panel:
    grid = Table.grid(padding=(0, 2))
    grid.add_column(justify="right", style="sentinel.accent", width=5)
    grid.add_column(style="sentinel.title", width=28)
    grid.add_column(style="sentinel.muted")
    def section(title: str):
        grid.add_row("", Text(title, style="sentinel.primary"), "")
    section("ANALYSIS")
    for n, label, desc in [
        ("01","Website Scanner","availability, response time and redirects"),
        ("02","Website Intelligence","RDAP, server, redirects, page info"),
        ("03","Security Headers","CSP, HSTS, headers and recommendations"),
        ("04","SSL/TLS Analyzer","certificate, expiry, hostname, protocol"),
        ("05","DNS Intelligence","A/AAAA/MX/NS/TXT/CNAME/SOA diagnostics"),
        ("06","Technology Fingerprint","passive CMS/framework/server detection"),
        ("07","Web Performance","response, size, resources, hints"),
        ("08","SEO Analyzer","title, meta, headings, OG, ALT, sitemap"),
        ("09","Cookie Analyzer","Secure, HttpOnly, SameSite, expiry"),
        ("10","Privacy Analyzer","third-party scripts and trackers"),
        ("11","Accessibility Analyzer","basic accessibility checks"),
        ("12","Broken Links","internal/external link checking"),
        ("13","Sitemap Analyzer","discovery, XML validation, URLs"),
        ("14","Robots Analyzer","robots.txt rules and sitemaps"),
        ("15","API Inspector","endpoint status, headers, JSON format"),
    ]:
        grid.add_row(f"[{n}]", label, desc)
    section("MANAGEMENT")
    for n, label, desc in [
        ("16","Full Diagnostic","run all analyzers and score"),
        ("17","Batch Scan","scan targets from TXT/CSV"),
        ("18","History","local scan history"),
        ("19","Compare Reports","compare two reports"),
        ("20","Watchlist","monitor authorized targets"),
        ("21","Plugin Manager","install/activate plugins"),
        ("22","Settings","configuration"),
        ("23","Export Center","export reports JSON/HTML/CSV"),
        ("00","Exit","close WebSentinel"),
    ]:
        grid.add_row(f"[{n}]", label, desc)
    return Panel(grid, title="[sentinel.title]MAIN MENU[/]", subtitle="[sentinel.muted]WEBSENTINEL CLI - Select an option[/]", border_style="sentinel.border", box=box.ROUNDED, padding=(1,2))


def module_rule(
    title: str, target: str | None = None, console: Console = default_console
) -> None:
    console.print()
    if target:
        console.rule(
            f"[sentinel.title]{escape(title)}[/]  [sentinel.muted]{escape(target)}[/]",
            style="sentinel.border",
        )
    else:
        console.rule(f"[sentinel.title]{escape(title)}[/]", style="sentinel.border")


def section(title: str, console: Console = default_console) -> None:
    console.print()
    console.print(Text(title, style="sentinel.primary"))


def success(message: str, console: Console = default_console) -> None:
    console.print(Text("OK  ", style="sentinel.success") + Text(message))


def warning(message: str, console: Console = default_console) -> None:
    console.print(Text("WARN  ", style="sentinel.warning") + Text(message))


def error(message: str, console: Console = default_console) -> None:
    console.print(Text("ERROR  ", style="sentinel.error") + Text(message))


def info(message: str, console: Console = default_console) -> None:
    console.print(Text("INFO  ", style="sentinel.info") + Text(message))


def error_panel(
    title: str, message: str, console: Console = default_console
) -> None:
    console.print(
        Panel(
            Text(message),
            title=f"[sentinel.error]{escape(title)}[/]",
            border_style="sentinel.error",
            box=box.ROUNDED,
        )
    )


def warning_panel(
    title: str, message: str, console: Console = default_console
) -> None:
    console.print(
        Panel(
            Text(message),
            title=f"[sentinel.warning]{escape(title)}[/]",
            border_style="sentinel.warning",
            box=box.ROUNDED,
        )
    )


def info_panel(title: str, message: str, console: Console = default_console) -> None:
    console.print(
        Panel(
            Text(message),
            title=f"[sentinel.info]{escape(title)}[/]",
            border_style="sentinel.border",
            box=box.ROUNDED,
        )
    )


def authorization_panel(console: Console = default_console) -> None:
    console.print(
        Panel(
            Text(AUTHORIZATION_NOTICE),
            title="[sentinel.warning]AUTHORIZED USE REQUIRED[/]",
            border_style="sentinel.warning",
            box=box.ROUNDED,
            padding=(1, 2),
        )
    )


def module_label(module: str) -> str:
    return MODULE_LABELS.get(module, module.title())


def summary_panel(
    target: str,
    score: int,
    grade: str,
    findings: Iterable[tuple[str, int]],
    console: Console = default_console,
) -> None:
    table = Table.grid(padding=(0, 2))
    table.add_column(style="sentinel.muted", justify="right")
    table.add_column()
    table.add_row("Target", Text(target, style="sentinel.title"))
    table.add_row("Health score", Text(f"{score}/100  (Grade {grade})", style=score_style(score)))
    visible = [(name, count) for name, count in findings if count]
    if visible:
        table.add_row(
            "Findings",
            Text("  ".join(f"{name}: {count}" for name, count in visible), style="sentinel.muted"),
        )
    console.print(
        Panel(
            table,
            title="[sentinel.title]DIAGNOSTIC SUMMARY[/]",
            border_style="sentinel.border",
            box=box.ROUNDED,
        )
    )
