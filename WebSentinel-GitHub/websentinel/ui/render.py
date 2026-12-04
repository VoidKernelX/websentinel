"""Render module results in the terminal."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.progress_bar import ProgressBar
from rich.table import Table
from rich.text import Text

from websentinel.core.models import ModuleResult
from websentinel.ui.components import (
    error_panel,
    score_style,
    severity_badge,
    status_badge,
    text,
    warning_panel,
)
from websentinel.ui.theme import console as default_console
from websentinel.utils.formatting import human_bytes, human_duration, truncate


def _display(value: Any) -> Text:
    if value is None or value == "":
        return Text("-", style="sentinel.muted")
    return Text(str(value))


def _kv_table(title: str, rows: list[tuple[str, Any]]) -> Table:
    table = Table(
        title=title,
        title_style="sentinel.accent",
        box=box.SIMPLE,
        border_style="sentinel.border",
        show_header=False,
        pad_edge=False,
        expand=False,
    )
    table.add_column(style="sentinel.muted", no_wrap=True, width=24)
    table.add_column(overflow="fold")
    for label, value in rows:
        table.add_row(Text(label), _display(value))
    return table


def _status_code(value: Any) -> Text:
    if value is None:
        return Text("-", style="sentinel.muted")
    try:
        code = int(value)
    except (TypeError, ValueError):
        return Text(str(value))
    if 200 <= code < 300:
        style = "sentinel.success"
    elif 300 <= code < 400:
        style = "sentinel.warning"
    elif 400 <= code < 500:
        style = "sentinel.warning"
    else:
        style = "sentinel.error"
    return Text(str(code), style=style)


def _standard_table(title: str | None, columns: list[tuple[str, str, bool]]) -> Table:
    table = Table(
        title=title,
        title_style="sentinel.accent",
        box=box.SIMPLE_HEAD,
        border_style="sentinel.border",
        header_style="sentinel.primary",
        show_lines=False,
        expand=True,
        pad_edge=False,
    )
    for label, style, nowrap in columns:
        table.add_column(label, style=style or None, no_wrap=nowrap, overflow="fold")
    return table


def render_scan(data: dict[str, Any], console: Console = default_console) -> None:
    rows = [
        ("Requested URL", data.get("requested_url")),
        ("Final URL", data.get("final_url")),
        ("Status", _status_code(data.get("status_code"))),
        ("Reason", data.get("reason")),
        ("Response time", human_duration(data.get("response_ms"))),
        ("HTTP version", data.get("http_version")),
        ("HTTPS", "Yes" if data.get("https") else "No"),
        ("Server", (data.get("server") or {}).get("server")),
        ("Powered by", (data.get("server") or {}).get("x_powered_by")),
        ("Content type", data.get("content_type")),
        ("Content length", human_bytes(data.get("content_length"))),
        ("Requests used", data.get("request_count")),
    ]
    console.print(_kv_table("Website", rows))

    redirects = data.get("redirects") or []
    if redirects:
        table = _standard_table(
            "Redirect chain",
            [("Status", "sentinel.warning", True), ("From", "", False), ("To", "", False)],
        )
        for hop in redirects:
            table.add_row(
                _status_code(hop.get("status_code")),
                Text(hop.get("url") or "-"),
                Text(hop.get("location") or "-"),
            )
        console.print(table)

    if data.get("blocked_redirect"):
        warning_panel(
            "Redirect not followed",
            f"{data['blocked_redirect']}\n{data.get('blocked_reason') or 'Blocked by target policy.'}",
            console,
        )

    probes = data.get("scheme_probes") or []
    if probes:
        table = _standard_table(
            "HTTP / HTTPS availability",
            [
                ("Reachable", "", True),
                ("URL", "", False),
                ("Code", "", True),
                ("Time", "", True),
                ("Final URL / error", "", False),
            ],
        )
        for probe in probes:
            if probe.get("error"):
                table.add_row(
                    status_badge("error"),
                    Text(probe.get("url") or "-"),
                    Text("-"),
                    Text("-"),
                    Text(probe["error"]),
                )
            else:
                reachable = bool(probe.get("reachable"))
                table.add_row(
                    status_badge("ok" if reachable else "error"),
                    Text(probe.get("url") or "-"),
                    _status_code(probe.get("status_code")),
                    Text(human_duration(probe.get("elapsed_ms"))),
                    Text(probe.get("error") or probe.get("final_url") or "-"),
                )
        console.print(table)

    if data.get("reachable") and not data.get("ok"):
        warning_panel(
            "HTTP status indicates a problem",
            f"The site responded with HTTP {data.get('status_code')} ({data.get('reason')}). "
            "Authentication or access-control responses are reported as-is; WebSentinel "
            "does not attempt to bypass them.",
            console,
        )


def render_ssl(data: dict[str, Any], console: Console = default_console) -> None:
    validity = data.get("validity") or {}
    issues = data.get("issues") or []
    valid = bool(data.get("valid"))
    headline = (
        f"Certificate valid - {validity.get('days_remaining')} day(s) remaining"
        if valid
        else "Certificate requires attention"
    )
    console.print(
        Panel(
            Text(headline, style="sentinel.success" if valid else "sentinel.error"),
            border_style="sentinel.success" if valid else "sentinel.error",
            box=box.ROUNDED,
        )
    )

    rows = [
        ("Hostname", data.get("hostname")),
        ("Port", data.get("port")),
        ("Connected IP", data.get("connected_ip")),
        ("TLS version", data.get("tls_version")),
        ("Cipher", (data.get("cipher") or {}).get("name")),
        ("Cipher bits", (data.get("cipher") or {}).get("bits")),
        ("Chain verified", "Yes" if data.get("verified") else "No"),
        ("Hostname matches", "Yes" if (data.get("hostname_match") or {}).get("matches") else "No"),
        ("Expires in", f"{validity.get('days_remaining')} days" if validity.get("days_remaining") is not None else None),
        ("Checked at", data.get("checked_at")),
    ]
    console.print(_kv_table("TLS connection", rows))

    cert = data.get("certificate") or {}
    cert_rows = [
        ("Subject", cert.get("subject_line")),
        ("Issuer", cert.get("issuer_line")),
        ("Serial", cert.get("serial_number")),
        ("Not before", cert.get("not_before")),
        ("Not after", cert.get("not_after")),
        ("SHA-256", cert.get("fingerprint_sha256")),
    ]
    console.print(_kv_table("Certificate", cert_rows))

    sans = cert.get("subject_alt_names") or []
    if sans:
        names = ", ".join(str(item.get("value")) for item in sans[:40])
        if len(sans) > 40:
            names += f" ... (+{len(sans) - 40} more)"
        console.print(_kv_table("Subject alternative names", [("SANs", names)]))

    if data.get("verification_error"):
        error_panel("Certificate verification", str(data["verification_error"]), console)
    if issues:
        table = _standard_table(
            "TLS findings",
            [("Severity", "", True), ("Finding", "", False)],
        )
        for issue in issues:
            table.add_row(
                severity_badge(issue.get("severity", "info")),
                Text(issue.get("message") or "-"),
            )
        console.print(table)


def _header_detail(check: dict[str, Any]) -> Text:
    detail = Text()
    if check.get("value"):
        detail.append("Value: ", style="sentinel.muted")
        detail.append(str(check["value"]))
        detail.append("\n")
    if check.get("note"):
        detail.append(str(check["note"]), style="sentinel.warning")
        detail.append("\n")
    detail.append("Risk: ", style="sentinel.muted")
    detail.append(str(check.get("risk") or "-"))
    detail.append("\nFix: ", style="sentinel.accent")
    detail.append(str(check.get("recommendation") or "-"))
    return detail


def render_headers(data: dict[str, Any], console: Console = default_console) -> None:
    score = int(data.get("score") or 0)
    console.print()
    console.print(
        Text.assemble(
            ("Header score: ", "sentinel.muted"),
            (f"{score}/100", score_style(score)),
            (f"   Grade {data.get('grade')}", score_style(score)),
        )
    )
    console.print(
        ProgressBar(
            total=100,
            completed=max(0, min(100, score)),
            width=40,
            complete_style=score_style(score),
        )
    )
    console.print(
        Text(
            f"{data.get('present')} passing  |  {data.get('warnings')} warning(s)  |  "
            f"{data.get('missing')} missing",
            style="sentinel.muted",
        )
    )

    table = _standard_table(
        "Security header checks",
        [
            ("Status", "", True),
            ("Severity", "", True),
            ("Header", "sentinel.primary", False),
            ("Finding", "", False),
        ],
    )
    for check in data.get("checks", []):
        table.add_row(
            status_badge(check.get("status", "")),
            severity_badge(check.get("severity", "")),
            Text(str(check.get("header") or "-")),
            _header_detail(check),
        )
    console.print(table)

    cookies = data.get("cookies") or []
    if cookies:
        cookie_table = _standard_table(
            "Cookies",
            [
                ("Name", "sentinel.primary", False),
                ("Secure", "", True),
                ("HttpOnly", "", True),
                ("SameSite", "", True),
                ("Issues", "", False),
            ],
        )
        for cookie in cookies:
            cookie_table.add_row(
                Text(str(cookie.get("name") or "-")),
                Text("Yes" if cookie.get("secure") else "No", style="sentinel.success" if cookie.get("secure") else "sentinel.warning"),
                Text("Yes" if cookie.get("http_only") else "No", style="sentinel.success" if cookie.get("http_only") else "sentinel.warning"),
                _display(cookie.get("same_site")),
                Text(", ".join(cookie.get("issues") or []) or "None"),
            )
        console.print(cookie_table)

    disclosure = data.get("disclosure") or []
    if disclosure:
        disclosure_table = _standard_table(
            "Information disclosure",
            [
                ("Severity", "", True),
                ("Header", "sentinel.primary", False),
                ("Value", "", False),
            ],
        )
        for item in disclosure:
            disclosure_table.add_row(
                severity_badge(item.get("severity", "info")),
                Text(str(item.get("header") or "-")),
                Text(str(item.get("value") or "-")),
            )
        console.print(disclosure_table)

    raw = data.get("headers") or []
    if raw:
        raw_table = _standard_table(
            "Response headers (values truncated in terminal)",
            [("Header", "sentinel.primary", False), ("Value", "", False)],
        )
        for name, value in raw:
            raw_table.add_row(Text(str(name)), Text(truncate(str(value), 180)))
        console.print(raw_table)


def render_dns(data: dict[str, Any], console: Console = default_console) -> None:
    rows = [
        ("Domain", data.get("domain")),
        ("Canonical name", data.get("canonical_name")),
        ("Total records", data.get("total_records")),
    ]
    console.print(_kv_table("DNS overview", rows))

    records = data.get("records") or {}
    table = _standard_table(
        "DNS records",
        [
            ("Type", "sentinel.primary", True),
            ("Value", "", False),
            ("TTL", "", True),
            ("Priority", "", True),
            ("Flags", "", True),
        ],
    )
    for rtype in ("A", "AAAA", "CNAME", "MX", "NS", "TXT"):
        entries = records.get(rtype) or []
        if not entries:
            table.add_row(Text(rtype), Text("no records", style="sentinel.muted"), Text("-"), Text("-"), Text("-"))
            continue
        for entry in entries:
            table.add_row(
                Text(rtype),
                Text(str(entry.get("value") or "-")),
                Text(str(entry.get("ttl", "-"))),
                _display(entry.get("priority")),
                Text("PRIVATE" if entry.get("private") else "-", style="sentinel.warning" if entry.get("private") else "sentinel.muted"),
            )
    console.print(table)

    errors = data.get("errors") or {}
    if errors:
        table = _standard_table("DNS query warnings", [("Type", "", True), ("Error", "", False)])
        for rtype, message in errors.items():
            table.add_row(Text(rtype), Text(message))
        console.print(table)
    if data.get("has_private_addresses"):
        warning_panel(
            "Private addresses in public DNS",
            "One or more A/AAAA records point to private or reserved addresses. "
            "This can be intentional split-horizon DNS, but it should be reviewed.",
            console,
        )


def render_tech(data: dict[str, Any], console: Console = default_console) -> None:
    technologies = data.get("technologies") or []
    if not technologies:
        console.print(
            Panel(
                Text("No technology fingerprints were matched."),
                border_style="sentinel.warning",
                box=box.ROUNDED,
            )
        )
        return
    table = _standard_table(
        "Detected technologies (passive evidence only)",
        [
            ("Technology", "sentinel.primary", False),
            ("Category", "", False),
            ("Confidence", "", True),
            ("Version", "", True),
            ("Evidence", "", False),
        ],
    )
    for tech in technologies:
        evidence = "; ".join(tech.get("evidence") or [])
        table.add_row(
            Text(str(tech.get("name") or "-")),
            Text(str(tech.get("category") or "-")),
            severity_badge("info") if tech.get("confidence") == "low" else Text(str(tech.get("confidence", "-")).upper(), style="sentinel.success" if tech.get("confidence") == "high" else "sentinel.warning"),
            _display(tech.get("version")),
            Text(truncate(evidence, 220)),
        )
    console.print(table)
    if data.get("html_truncated"):
        console.print(Text("HTML was truncated before analysis.", style="sentinel.muted"))


def _link_sort(entry: dict[str, Any]) -> tuple[int, str]:
    order = {"broken": 0, "error": 1, "blocked": 2, "redirect": 3, "ok": 4, "skipped": 5, "not_checked": 6}
    return (order.get(entry.get("status", ""), 9), entry.get("url", ""))


def render_links(data: dict[str, Any], console: Console = default_console) -> None:
    summary = data.get("summary") or {}
    metrics = Table.grid(padding=(0, 3))
    metrics.add_column(style="sentinel.muted", justify="right")
    metrics.add_column(style="sentinel.title")
    metrics.add_row("Pages crawled", str(summary.get("pages_crawled", 0)))
    metrics.add_row("Links discovered", str(summary.get("total_discovered", 0)))
    metrics.add_row("Internal / external", f"{summary.get('internal', 0)} / {summary.get('external', 0)}")
    metrics.add_row("Checked", str(summary.get("checked", 0)))
    metrics.add_row("OK / broken", f"{summary.get('ok', 0)} / {summary.get('broken', 0)}")
    metrics.add_row("Blocked / errors", f"{summary.get('blocked', 0)} / {summary.get('errors', 0)}")
    console.print(
        Panel(
            metrics,
            title="[sentinel.title]LINK CHECK SUMMARY[/]",
            border_style="sentinel.border",
            box=box.ROUNDED,
        )
    )
    if not summary.get("external_checking_enabled"):
        console.print(
            Text(
                "External links are listed but were not requested. "
                "Enable external checking only for targets you are authorized to test.",
                style="sentinel.muted",
            )
        )
    if summary.get("discovery_truncated") or summary.get("crawl_stopped_by_limit"):
        warning_panel(
            "Link scanning was bounded",
            "Discovery or crawling hit a configured limit. Increase --max-pages / "
            "--max-links or --max-requests if a broader check is authorized.",
            console,
        )

    table = _standard_table(
        "Links",
        [
            ("Status", "", True),
            ("Code", "", True),
            ("Scope", "", True),
            ("URL", "", False),
            ("Text", "", False),
            ("Time", "", True),
            ("Note", "", False),
        ],
    )
    for entry in sorted(data.get("links") or [], key=_link_sort):
        table.add_row(
            status_badge(entry.get("status", "")),
            _status_code(entry.get("status_code")),
            Text("Internal" if entry.get("internal") else "External"),
            Text(entry.get("url") or "-"),
            Text(truncate(entry.get("text") or "-", 60)),
            Text(human_duration(entry.get("elapsed_ms"))),
            Text(truncate(entry.get("error") or entry.get("note") or "-", 160)),
        )
    console.print(table)


def render_generic(data: dict[str, Any], console: Console = default_console, title: str = "Analysis") -> None:
    score = data.get("score")
    if isinstance(score, (int, float)):
        console.print(Text(f"Score: {int(score)}/100", style=score_style(int(score))))
    skip = {"score","criteria","issues","recommendations","limitations","raw_headers","headers","cookies","external_resources","tracker_indicators","images_missing_alt","urls","groups","sitemaps","public_docs","json_preview","body_preview"}
    rows = []
    for k,v in data.items():
        if k in skip: continue
        if isinstance(v, (dict,list)): continue
        rows.append((k.replace('_',' ').title(), v))
    if rows:
        console.print(_kv_table(title, rows[:20]))
    if isinstance(data.get("issues"), list) and data["issues"]:
        t = _standard_table("Issues", [("Severity","",True),("Priority","",True),("Title","",False),("Detail","",False)])
        for i in data["issues"][:50]:
            if isinstance(i, dict):
                t.add_row(severity_badge(str(i.get('severity','info'))), severity_badge(str(i.get('priority', i.get('severity','info')))), Text(str(i.get('title',''))), Text(truncate(str(i.get('detail','')),180)))
        console.print(t)
    if isinstance(data.get("recommendations"), list) and data["recommendations"]:
        t = _standard_table("Recommendations", [("Severity","",True),("Priority","",True),("Recommendation","",False)])
        for r in data["recommendations"][:50]:
            if isinstance(r, dict):
                t.add_row(severity_badge(str(r.get('severity','info'))), severity_badge(str(r.get('priority',r.get('severity','info')))), Text(str(r.get('recommendation',''))))
        console.print(t)
    if isinstance(data.get("criteria"), list) and data["criteria"]:
        console.print(Text("Criteria: " + ", ".join(str(x) for x in data["criteria"]), style="sentinel.muted"))
    if isinstance(data.get("limitations"), list) and data["limitations"]:
        console.print(Text("Limitations: " + " | ".join(str(x) for x in data["limitations"]), style="sentinel.muted"))

_RENDERERS = {
    "scan": render_scan,
    "ssl": render_ssl,
    "headers": render_headers,
    "dns": render_dns,
    "tech": render_tech,
    "links": render_links,
    "intelligence": lambda d,c=default_console: render_generic(d,c,"Website Intelligence"),
    "performance": lambda d,c=default_console: render_generic(d,c,"Web Performance"),
    "seo": lambda d,c=default_console: render_generic(d,c,"SEO Analyzer"),
    "cookies": lambda d,c=default_console: render_generic(d,c,"Cookie Analyzer"),
    "privacy": lambda d,c=default_console: render_generic(d,c,"Privacy Analyzer"),
    "accessibility": lambda d,c=default_console: render_generic(d,c,"Accessibility Analyzer"),
    "sitemap": lambda d,c=default_console: render_generic(d,c,"Sitemap Analyzer"),
    "robots": lambda d,c=default_console: render_generic(d,c,"Robots Analyzer"),
    "api": lambda d,c=default_console: render_generic(d,c,"API Inspector"),
}


def render_result(result: ModuleResult, console: Console = default_console) -> None:
    if not result.success:
        error_panel(
            f"{result.label} failed",
            result.error or "The module did not return any data.",
            console,
        )
        return
    renderer = _RENDERERS.get(result.module)
    if renderer is None:  # pragma: no cover - defensive
        console.print(Text(str(result.data)))
        return
    try:
        renderer(result.data, console)
    except Exception as exc:  # noqa: BLE001 - never crash while rendering
        error_panel(
            f"Could not render {result.label}",
            f"{exc}. The JSON/HTML report still contains the raw result.",
            console,
        )


def render_module_overview(
    results: list[ModuleResult], console: Console = default_console
) -> None:
    table = _standard_table(
        "Module results",
        [
            ("Module", "sentinel.primary", True),
            ("Status", "", True),
            ("Duration", "", True),
            ("Result", "", False),
        ],
    )
    for result in results:
        if result.success:
            data = result.data
            if result.module == "scan":
                summary = f"HTTP {data.get('status_code')} in {human_duration(data.get('response_ms'))}"
            elif result.module == "ssl":
                summary = (
                    f"Valid, {data.get('validity', {}).get('days_remaining')} days remaining"
                    if data.get("valid")
                    else (data.get("issues") or [{}])[0].get("message", "Certificate issue")
                )
            elif result.module == "headers":
                summary = f"Grade {data.get('grade')} ({data.get('score')}/100)"
            elif result.module == "dns":
                summary = f"{data.get('total_records', 0)} record(s)"
            elif result.module == "tech":
                summary = f"{data.get('detected_count', 0)} technology signal(s)"
            elif result.module == "links":
                link_summary = data.get("summary", {})
                summary = (
                    f"{link_summary.get('broken', 0)} broken of "
                    f"{link_summary.get('checked', 0)} checked"
                )
            else:
                score = data.get('score')
                summary = f"Score {int(score)}/100" if isinstance(score,(int,float)) else "Completed"
            table.add_row(
                Text(result.label),
                status_badge("success"),
                Text(human_duration(result.duration_ms)),
                Text(summary),
            )
        else:
            table.add_row(
                Text(result.label),
                status_badge("error"),
                Text(human_duration(result.duration_ms)),
                Text(truncate(result.error or "Failed", 160)),
            )
    console.print(table)


def render_report_paths(paths: dict[str, Path], console: Console = default_console) -> None:
    if not paths:
        return
    table = Table.grid(padding=(0, 2))
    table.add_column(style="sentinel.muted", justify="right")
    table.add_column(overflow="fold")
    for fmt, path in paths.items():
        table.add_row(fmt.upper(), Text(str(path)))
    console.print(
        Panel(
            table,
            title="[sentinel.success]REPORTS SAVED[/]",
            border_style="sentinel.success",
            box=box.ROUNDED,
        )
    )
