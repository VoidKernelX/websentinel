"""Self-contained HTML report renderer (no external assets, no JavaScript)."""

from __future__ import annotations

from html import escape
from typing import Any, Iterable

from websentinel.utils.formatting import human_bytes, human_duration

_ALLOWED_TONES = {"ok", "warn", "bad", "muted", "info"}


class Safe(str):
    """A string that is already escaped HTML."""


def _e(value: Any) -> str:
    if value is None or value == "":
        return "-"
    return escape(str(value), quote=True)


def _cell(value: Any) -> str:
    return str(value) if isinstance(value, Safe) else _e(value)


def _badge(text: str, tone: str = "muted") -> Safe:
    tone = tone if tone in _ALLOWED_TONES else "muted"
    return Safe(f'<span class="badge {tone}">{_e(text)}</span>')


_STATUS_TONES = {
    "pass": "ok",
    "ok": "ok",
    "success": "ok",
    "valid": "ok",
    "warn": "warn",
    "redirect": "warn",
    "blocked": "warn",
    "fail": "bad",
    "broken": "bad",
    "error": "bad",
    "invalid": "bad",
    "skipped": "muted",
    "not_checked": "muted",
    "info": "info",
}


def _status(value: str) -> Safe:
    return _badge(value.replace("_", " "), _STATUS_TONES.get(value, "muted"))


def _severity(value: str) -> Safe:
    value = (value or "info").lower()
    tone = {"critical": "bad", "high": "bad", "medium": "warn", "low": "info", "info": "muted"}.get(
        value, "muted"
    )
    return _badge(value, tone)


def _table(headers: Iterable[str], rows: Iterable[Iterable[Any]], css: str = "") -> str:
    head = "".join(f"<th>{_e(header)}</th>" for header in headers)
    body_rows = []
    for row in rows:
        body_rows.append(
            "<tr>" + "".join(f"<td>{_cell(cell)}</td>" for cell in row) + "</tr>"
        )
    if not body_rows:
        body_rows.append(
            f'<tr><td colspan="{len(list(headers))}" class="empty">No data</td></tr>'
        )
    return (
        f'<div class="table-wrap"><table class="{css}"><thead><tr>{head}</tr></thead>'
        f"<tbody>{''.join(body_rows)}</tbody></table></div>"
    )


def _kv(rows: Iterable[tuple[str, Any]]) -> str:
    return _table(("Field", "Value"), rows, "kv")


def _card(title: str, body: str, *, subtitle: str = "", anchor: str = "") -> str:
    anchor_attr = f' id="{_e(anchor)}"' if anchor else ""
    sub = f'<p class="card-sub">{_e(subtitle)}</p>' if subtitle else ""
    return (
        f'<section class="card"{anchor_attr}><div class="card-head">'
        f"<div><h2>{_e(title)}</h2>{sub}</div></div>{body}</section>"
    )


def _alert(message: str, tone: str = "warn") -> str:
    tone = tone if tone in {"warn", "bad", "info", "ok"} else "warn"
    return f'<div class="alert {tone}">{_e(message)}</div>'


def _module_status(result: dict[str, Any]) -> Safe:
    return _status("success" if result.get("success") else "error")


def _render_scan(data: dict[str, Any]) -> str:
    rows = [
        ("Requested URL", data.get("requested_url")),
        ("Final URL", data.get("final_url")),
        ("Status code", data.get("status_code")),
        ("Reason", data.get("reason")),
        ("Response time", human_duration(data.get("response_ms"))),
        ("HTTP version", data.get("http_version")),
        ("HTTPS", "Yes" if data.get("https") else "No"),
        ("Server", data.get("server", {}).get("server")),
        ("Content type", data.get("content_type")),
        ("Content length", human_bytes(data.get("content_length"))),
        ("Requests used", data.get("request_count")),
    ]
    parts = [_kv(rows)]
    if data.get("blocked_redirect"):
        parts.append(
            _alert(
                f"Redirect to {data['blocked_redirect']} was not followed: "
                f"{data.get('blocked_reason') or 'blocked by policy'}.",
                "warn",
            )
        )
    redirects = data.get("redirects") or []
    if redirects:
        parts.append("<h3>Redirect chain</h3>")
        parts.append(
            _table(
                ("Status", "From", "To"),
                [
                    (_badge(str(hop.get("status_code")), "warn"), hop.get("url"), hop.get("location"))
                    for hop in redirects
                ],
            )
        )
    probes = data.get("scheme_probes") or []
    if probes:
        parts.append("<h3>HTTP / HTTPS availability</h3>")
        probe_rows = []
        for probe in probes:
            if probe.get("error"):
                probe_rows.append(
                    ("-", probe.get("url"), _status("error"), "-", probe.get("error"))
                )
            else:
                probe_rows.append(
                    (
                        _badge("reachable" if probe.get("reachable") else "unreachable", "ok" if probe.get("reachable") else "bad"),
                        probe.get("url"),
                        probe.get("status_code"),
                        human_duration(probe.get("elapsed_ms")),
                        probe.get("error") or probe.get("final_url"),
                    )
                )
        parts.append(_table(("Availability", "URL", "Code", "Time", "Final URL / error"), probe_rows))
    return "".join(parts)


def _render_ssl(data: dict[str, Any]) -> str:
    cert = data.get("certificate") or {}
    validity = data.get("validity") or {}
    match = data.get("hostname_match") or {}
    parts = []
    if data.get("issues"):
        for issue in data["issues"]:
            parts.append(_alert(issue.get("message", ""), "bad" if issue.get("severity") == "high" else "warn"))
    rows = [
        ("Hostname", data.get("hostname")),
        ("Port", data.get("port")),
        ("Connected IP", data.get("connected_ip")),
        ("TLS version", data.get("tls_version")),
        ("Cipher", (data.get("cipher") or {}).get("name")),
        ("Cipher bits", (data.get("cipher") or {}).get("bits")),
        ("Certificate verified", "Yes" if data.get("verified") else "No"),
        ("Hostname matches", "Yes" if match.get("matches") else "No"),
        ("Valid", "Yes" if data.get("valid") else "No"),
        ("Days remaining", validity.get("days_remaining")),
        ("Checked at", data.get("checked_at")),
    ]
    parts.append(_kv(rows))
    if data.get("verification_error"):
        parts.append(_alert(str(data["verification_error"]), "bad"))
    parts.append("<h3>Certificate</h3>")
    parts.append(
        _kv(
            [
                ("Subject", cert.get("subject_line")),
                ("Issuer", cert.get("issuer_line")),
                ("Serial number", cert.get("serial_number")),
                ("Version", cert.get("version")),
                ("Not before", cert.get("not_before")),
                ("Not after", cert.get("not_after")),
                ("SHA-256 fingerprint", cert.get("fingerprint_sha256")),
                ("Matched name", match.get("matched")),
                ("Match source", match.get("source")),
            ]
        )
    )
    sans = cert.get("subject_alt_names") or []
    if sans:
        chips = "".join(
            f'<span class="chip">{_e(item.get("value"))}</span>' for item in sans
        )
        parts.append('<h3>Subject alternative names</h3><div class="chips">' + chips + "</div>")
    return "".join(parts)


def _render_headers(data: dict[str, Any]) -> str:
    parts = []
    score = int(data.get("score") or 0)
    parts.append(
        f'<div class="scoreline"><div class="score-num">{score}</div>'
        f'<div class="score-meta"><strong>Grade {_e(data.get("grade"))}</strong>'
        f'<div class="bar"><span style="width:{max(0, min(100, score))}%"></span></div>'
        f'<small>{_e(data.get("present"))} passing, {_e(data.get("warnings"))} warning(s), '
        f'{_e(data.get("missing"))} missing</small></div></div>'
    )
    rows = []
    for check in data.get("checks", []):
        detail = []
        if check.get("value"):
            detail.append(f'<div class="hint">Value: {_e(check["value"])}</div>')
        if check.get("note"):
            detail.append(f'<div class="hint">{_e(check["note"])}</div>')
        detail.append(f'<div class="risk">{_e(check.get("risk"))}</div>')
        detail.append(f'<div class="rec">Fix: {_e(check.get("recommendation"))}</div>')
        rows.append(
            (
                _status(check.get("status", "")),
                _severity(check.get("severity", "")),
                check.get("header"),
                Safe("".join(detail)),
            )
        )
    parts.append("<h3>Security header checks</h3>")
    parts.append(_table(("Status", "Severity", "Header", "Finding"), rows, "checks"))
    cookies = data.get("cookies") or []
    if cookies:
        parts.append("<h3>Cookies</h3>")
        parts.append(
            _table(
                ("Name", "Secure", "HttpOnly", "SameSite", "Issues"),
                [
                    (
                        cookie.get("name"),
                        "Yes" if cookie.get("secure") else "No",
                        "Yes" if cookie.get("http_only") else "No",
                        cookie.get("same_site"),
                        ", ".join(cookie.get("issues") or []) or "None",
                    )
                    for cookie in cookies
                ],
            )
        )
    disclosure = data.get("disclosure") or []
    if disclosure:
        parts.append("<h3>Information disclosure</h3>")
        parts.append(
            _table(
                ("Header", "Value", "Severity", "Risk"),
                [
                    (item.get("header"), item.get("value"), _severity(item.get("severity", "info")), item.get("risk"))
                    for item in disclosure
                ],
            )
        )
    raw_headers = data.get("headers") or []
    if raw_headers:
        raw_rows = [(name, value) for name, value in raw_headers]
        parts.append(
            "<details><summary>Raw response headers (" + str(len(raw_rows)) + ")</summary>"
            + _table(("Header", "Value"), raw_rows)
            + "</details>"
        )
    return "".join(parts)


def _render_dns(data: dict[str, Any]) -> str:
    parts = []
    rows = [
        ("Domain", data.get("domain")),
        ("Canonical name", data.get("canonical_name")),
        ("Total records", data.get("total_records")),
        ("Resolver", "System resolver"),
    ]
    parts.append(_kv(rows))
    if data.get("has_private_addresses"):
        parts.append(_alert("One or more A/AAAA records point to private or reserved addresses.", "warn"))
    errors = data.get("errors") or {}
    for rtype, error in errors.items():
        parts.append(_alert(f"{rtype}: {error}", "warn"))
    records = data.get("records") or {}
    for rtype in ("A", "AAAA", "CNAME", "MX", "NS", "TXT"):
        entries = records.get(rtype) or []
        parts.append(f"<h3>{_e(rtype)} records</h3>")
        if not entries:
            parts.append('<p class="muted">No records returned.</p>')
            continue
        parts.append(
            _table(
                ("Value", "TTL", "Priority", "Private"),
                [
                    (
                        entry.get("value"),
                        entry.get("ttl"),
                        entry.get("priority"),
                        "Yes" if entry.get("private") else "No",
                    )
                    for entry in entries
                ],
                "records",
            )
        )
    return "".join(parts)


def _render_tech(data: dict[str, Any]) -> str:
    technologies = data.get("technologies") or []
    parts = [
        _kv(
            [
                ("URL", data.get("url")),
                ("Status code", data.get("status_code")),
                ("Server", data.get("server")),
                ("Detected", data.get("detected_count")),
                ("HTML truncated", "Yes" if data.get("html_truncated") else "No"),
            ]
        )
    ]
    if not technologies:
        parts.append('<p class="muted">No technology fingerprints were matched.</p>')
        return "".join(parts)
    rows = []
    for tech in technologies:
        evidence = "<br>".join(_e(item) for item in tech.get("evidence") or [])
        rows.append(
            (
                tech.get("name"),
                tech.get("category"),
                _badge(tech.get("confidence", ""), "info"),
                tech.get("version"),
                Safe(evidence),
            )
        )
    parts.append(_table(("Technology", "Category", "Confidence", "Version", "Evidence"), rows))
    return "".join(parts)


def _link_sort_key(entry: dict[str, Any]) -> tuple[int, str]:
    order = {
        "broken": 0,
        "error": 1,
        "blocked": 2,
        "redirect": 3,
        "ok": 4,
        "skipped": 5,
        "not_checked": 6,
    }
    return (order.get(entry.get("status", ""), 9), entry.get("url", ""))


def _render_links(data: dict[str, Any]) -> str:
    summary = data.get("summary") or {}
    parts = [
        '<div class="metrics">'
        + "".join(
            f'<div class="metric"><span>{_e(label)}</span><strong>{_e(value)}</strong></div>'
            for label, value in (
                ("Pages crawled", summary.get("pages_crawled")),
                ("Links discovered", summary.get("total_discovered")),
                ("Checked", summary.get("checked")),
                ("OK", summary.get("ok")),
                ("Broken", summary.get("broken")),
                ("Blocked", summary.get("blocked")),
            )
        )
        + "</div>"
    ]
    if not summary.get("external_checking_enabled"):
        parts.append(_alert("External links were listed but not requested (external checking disabled).", "info"))
    if summary.get("discovery_truncated"):
        parts.append(_alert("Link discovery hit the configured safety cap; some links were not recorded.", "warn"))
    if summary.get("crawl_stopped_by_limit"):
        parts.append(_alert("Crawling stopped because the request budget was exhausted.", "warn"))
    rows = []
    for entry in sorted(data.get("links") or [], key=_link_sort_key):
        rows.append(
            (
                _status(entry.get("status", "")),
                entry.get("status_code"),
                "Internal" if entry.get("internal") else "External",
                entry.get("url"),
                entry.get("text"),
                human_duration(entry.get("elapsed_ms")),
                entry.get("error") or entry.get("note"),
            )
        )
    parts.append(_table(("Status", "Code", "Scope", "URL", "Text", "Time", "Note"), rows, "links"))
    pages = data.get("pages") or []
    if pages:
        parts.append("<details><summary>Crawled pages (" + str(len(pages)) + ")</summary>")
        parts.append(
            _table(
                ("URL", "Status", "Links found", "Time", "Error"),
                [
                    (
                        page.get("url"),
                        page.get("status_code"),
                        page.get("links_found"),
                        human_duration(page.get("elapsed_ms")),
                        page.get("error"),
                    )
                    for page in pages
                ],
            )
        )
        parts.append("</details>")
    return "".join(parts)


_RENDERERS = {
    "scan": _render_scan,
    "ssl": _render_ssl,
    "headers": _render_headers,
    "dns": _render_dns,
    "tech": _render_tech,
    "links": _render_links,
}



def _render_generic(data: dict[str, Any]) -> str:
    parts = []
    score = data.get("score")
    if isinstance(score, (int,float)):
        s=int(max(0,min(100,score)))
        parts.append(f'<div class="scoreline"><div class="score-num">{s}</div><div class="score-meta"><strong>Module score</strong><div class="bar"><span style="width:{s}%"></span></div></div></div>')
    rows=[]
    skip={'score','criteria','issues','recommendations','limitations'}
    for k,v in data.items():
        if k in skip: continue
        if isinstance(v,(dict,list)): continue
        rows.append((k.replace('_',' ').title(), v))
    if rows: parts.append(_kv(rows[:25]))
    issues=data.get('issues') or []
    if issues:
        parts.append('<h3>Issues</h3>')
        parts.append(_table(('Severity','Priority','Title','Detail','Recommendation'), [(_severity(str(i.get('severity','info'))), _severity(str(i.get('priority',i.get('severity','info')))), i.get('title',''), i.get('detail',''), i.get('recommendation','')) for i in issues if isinstance(i,dict)]))
    recs=data.get('recommendations') or []
    if recs:
        parts.append('<h3>Recommendations</h3>')
        parts.append(_table(('Severity','Priority','Recommendation'), [(_severity(str(r.get('severity','info'))), _severity(str(r.get('priority',r.get('severity','info')))), r.get('recommendation','')) for r in recs if isinstance(r,dict)]))
    criteria=data.get('criteria') or []
    if criteria: parts.append('<p class="muted"><strong>Criteria:</strong> '+', '.join(_e(c) for c in criteria)+'</p>')
    lim=data.get('limitations') or []
    if lim: parts.append('<p class="muted"><strong>Limitations:</strong> '+ ' | '.join(_e(x) for x in lim)+'</p>')
    return ''.join(parts)

def _render_module(result: dict[str, Any]) -> str:
    module = result.get("module", "")
    label = result.get("label") or module.title()
    head = (
        f'<div class="module-status">{_module_status(result)}'
        f'<span class="muted">{human_duration(result.get("duration_ms"))}</span></div>'
    )
    if not result.get("success"):
        body = _alert(result.get("error") or "Module failed.", "bad")
    else:
        renderer = _RENDERERS.get(module)
        try:
            body = renderer(result.get("data") or {}) if renderer else _render_generic(result.get("data") or {})
        except Exception as exc:  # noqa: BLE001 - a report must still be produced
            body = _alert(f"Could not render module data: {exc}", "bad")
    anchor = f"module-{module}"
    return (
        f'<section class="card" id="{_e(anchor)}"><div class="card-head"><div>'
        f"<h2>{_e(label)}</h2></div>{head}</div>{body}</section>"
    )


def render_html(report: dict[str, Any]) -> str:
    """Render a complete, standalone HTML report."""

    summary = report.get("summary") or {}
    modules = summary.get("modules") or []
    results = report.get("results") or {}
    counts = summary.get("finding_counts") or {}
    recommendations = summary.get("recommendations") or []
    grade = summary.get("grade") or "-"
    score = int(summary.get("score") or 0)
    score = max(0, min(100, score))

    module_rows = []
    for module in modules:
        module_rows.append(
            (
                f'<a href="#module-{_e(module.get("module"))}">{_e(module.get("label"))}</a>',
                _status("success" if module.get("success") else "error"),
                human_duration(module.get("duration_ms")),
                module.get("summary"),
            )
        )
    summary_table = _table(("Module", "Status", "Duration", "Result"), module_rows)

    recommendation_rows = []
    for item in recommendations:
        recommendation_rows.append(
            (
                _severity(item.get("severity", "info")),
                item.get("module", ""),
                item.get("recommendation", ""),
            )
        )
    if not recommendation_rows:
        recommendation_rows.append(
            (_badge("none", "ok"), "-", "No prioritized recommendations were generated.")
        )
    recommendation_table = _table(
        ("Severity", "Module", "Recommendation"), recommendation_rows
    )

    finding_chips = "".join(
        f'<span class="finding {_e(key)}">{_e(key)}: {_e(value)}</span>'
        for key, value in counts.items()
        if value
    ) or '<span class="muted">No scored findings</span>'

    scores = summary.get("scores") or {}
    score_cards = ''.join(f'<div class="stat"><span>{_e(k.title())}</span><strong>{_e(v)}/100</strong></div>' for k,v in scores.items() if k!='overall')
    overview = f"""
    <section class="overview">
      <div class="score-card">
        <div class="score-label">Overall health</div>
        <div class="score-big">{score}</div>
        <div class="grade">Grade {_e(grade)}</div>
        <div class="bar"><span style="width:{score}%"></span></div>
      </div>
      <div class="stat"><span>Target</span><strong class="wrap">{_e(report.get("target"))}</strong></div>
      <div class="stat"><span>Generated</span><strong>{_e(report.get("generated_at"))}</strong></div>
      <div class="stat"><span>Scan type</span><strong>{_e(report.get("scan_type"))}</strong></div>
      <div class="stat"><span>Modules</span><strong>{_e(summary.get("modules_successful"))} / {_e(summary.get("modules_total"))} succeeded</strong></div>
      {score_cards}
    </section>
    <div class="findings">{finding_chips}</div>
    """

    order = ("scan","intelligence","headers","ssl","dns","tech","performance","seo","cookies","privacy","accessibility","links","sitemap","robots","api")
    module_sections = "".join(_render_module(results[key]) for key in order if key in results)
    module_sections += "".join(_render_module(results[key]) for key in results if key not in order)

    generator = report.get("generator") or {}
    appendix = _kv(
        [
            ("Generator", f"{generator.get('name')} {generator.get('version')}"),
            ("Project", generator.get("url")),
            ("Schema version", report.get("schema_version")),
            ("Report duration", human_duration(report.get("duration_ms"))),
            ("Authorization", report.get("authorization_notice")),
            ("Disclaimer", report.get("disclaimer")),
        ]
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>WebSentinel Report - {_e(report.get("target"))}</title>
<style>
:root {{
  --bg:#06111f; --bg2:#0a1929; --panel:#0d1e33; --panel2:#102542;
  --line:#1d3a5c; --text:#e8f3ff; --muted:#8aa7c6; --accent:#22d3ee;
  --accent2:#3b82f6; --good:#34d399; --warn:#fbbf24; --bad:#f87171; --info:#93c5fd;
}}
* {{ box-sizing:border-box; }}
html {{ scroll-behavior:smooth; }}
body {{
  margin:0; background:linear-gradient(180deg, var(--bg) 0%, var(--bg2) 100%);
  color:var(--text); font-family:"Segoe UI", system-ui, -apple-system, Roboto, Arial, sans-serif;
  font-size:15px; line-height:1.6;
}}
a {{ color:var(--accent); text-decoration:none; }}
a:hover {{ text-decoration:underline; }}
.wrap {{ overflow-wrap:anywhere; word-break:break-word; }}
header.hero {{
  padding:42px 28px 30px; border-bottom:1px solid var(--line);
  background:radial-gradient(1000px 400px at 10% -20%, rgba(34,211,238,.18), transparent),
             radial-gradient(800px 400px at 90% 0%, rgba(59,130,246,.16), transparent);
}}
.hero-inner {{ max-width:1120px; margin:0 auto; }}
.brand {{ color:var(--accent); font-weight:800; letter-spacing:.22em; font-size:13px; }}
h1 {{ margin:10px 0 6px; font-size:32px; line-height:1.2; letter-spacing:-.02em; }}
.hero .target {{ margin:0; color:var(--muted); font-size:16px; overflow-wrap:anywhere; }}
.hero-meta {{ display:flex; flex-wrap:wrap; gap:8px; margin-top:18px; }}
.hero-meta span {{ background:rgba(34,211,238,.08); border:1px solid var(--line); border-radius:999px; padding:4px 11px; font-size:12px; color:var(--muted); }}
main {{ max-width:1120px; margin:0 auto; padding:26px 28px 60px; }}
.overview {{ display:grid; grid-template-columns:1.2fr 1fr 1fr; gap:14px; margin-bottom:18px; }}
.score-card, .stat, .card {{ background:linear-gradient(180deg, var(--panel), var(--panel2)); border:1px solid var(--line); border-radius:14px; }}
.score-card {{ padding:20px; grid-row:span 2; }}
.score-label {{ color:var(--muted); text-transform:uppercase; letter-spacing:.12em; font-size:11px; }}
.score-big {{ font-size:54px; font-weight:800; line-height:1.05; color:var(--accent); }}
.grade {{ font-weight:700; color:var(--text); margin-bottom:14px; }}
.stat {{ padding:16px 18px; display:flex; flex-direction:column; gap:3px; }}
.stat span {{ color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:.08em; }}
.stat strong {{ font-size:14px; font-weight:600; }}
.bar {{ height:8px; border-radius:999px; background:#071526; overflow:hidden; border:1px solid var(--line); }}
.bar span {{ display:block; height:100%; background:linear-gradient(90deg, var(--accent2), var(--accent)); }}
.findings {{ display:flex; flex-wrap:wrap; gap:8px; margin:6px 0 22px; }}
.finding {{ border:1px solid var(--line); border-radius:999px; padding:4px 12px; font-size:12px; color:var(--muted); background:rgba(255,255,255,.02); }}
.finding.critical, .finding.high {{ border-color:rgba(248,113,113,.5); color:#fecaca; }}
.finding.medium {{ border-color:rgba(251,191,36,.45); color:#fde68a; }}
.finding.low, .finding.info {{ border-color:rgba(147,197,253,.35); color:#bfdbfe; }}
.card {{ padding:0; margin:18px 0; overflow:hidden; }}
.card-head {{ display:flex; justify-content:space-between; align-items:flex-start; gap:20px; padding:18px 20px; border-bottom:1px solid var(--line); background:rgba(255,255,255,.015); }}
.card h2 {{ margin:0; font-size:19px; letter-spacing:-.01em; }}
.card-sub {{ margin:3px 0 0; color:var(--muted); font-size:13px; }}
.card > *:not(.card-head) {{ margin-left:20px; margin-right:20px; }}
.card > h3 {{ margin-top:20px; margin-bottom:8px; font-size:14px; color:var(--accent); text-transform:uppercase; letter-spacing:.08em; }}
.card > .table-wrap, .card > .kv, .card > details, .card > .metrics, .card > .scoreline, .card > .chips, .card > p, .card > .alert {{ margin-bottom:18px; }}
.module-status {{ display:flex; align-items:center; gap:10px; white-space:nowrap; font-size:12px; }}
.table-wrap {{ overflow-x:auto; border:1px solid var(--line); border-radius:10px; }}
table {{ width:100%; border-collapse:collapse; font-size:13.5px; }}
th {{ text-align:left; background:rgba(34,211,238,.05); color:var(--muted); font-size:11px; letter-spacing:.08em; text-transform:uppercase; padding:10px 12px; border-bottom:1px solid var(--line); }}
td {{ padding:10px 12px; border-bottom:1px solid rgba(29,58,92,.6); vertical-align:top; overflow-wrap:anywhere; }}
tr:last-child td {{ border-bottom:none; }}
tbody tr:hover {{ background:rgba(34,211,238,.03); }}
table.kv td:first-child {{ width:210px; color:var(--muted); }}
table.checks td:nth-child(1), table.checks td:nth-child(2) {{ white-space:nowrap; }}
.empty, .muted {{ color:var(--muted); }}
.badge {{ display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px; font-weight:700; letter-spacing:.05em; text-transform:uppercase; border:1px solid transparent; }}
.badge.ok {{ background:rgba(52,211,153,.12); color:var(--good); border-color:rgba(52,211,153,.35); }}
.badge.warn {{ background:rgba(251,191,36,.12); color:var(--warn); border-color:rgba(251,191,36,.35); }}
.badge.bad {{ background:rgba(248,113,113,.12); color:var(--bad); border-color:rgba(248,113,113,.35); }}
.badge.info {{ background:rgba(147,197,253,.12); color:var(--info); border-color:rgba(147,197,253,.35); }}
.badge.muted {{ background:rgba(138,167,198,.1); color:var(--muted); border-color:rgba(138,167,198,.25); }}
.alert {{ padding:11px 14px; border-radius:10px; border:1px solid var(--line); background:rgba(34,211,238,.05); }}
.alert.warn {{ border-color:rgba(251,191,36,.4); background:rgba(251,191,36,.07); color:#fde68a; }}
.alert.bad {{ border-color:rgba(248,113,113,.4); background:rgba(248,113,113,.07); color:#fecaca; }}
.alert.info {{ border-color:rgba(147,197,253,.35); background:rgba(147,197,253,.06); color:#dbeafe; }}
.alert.ok {{ border-color:rgba(52,211,153,.4); background:rgba(52,211,153,.07); color:#bbf7d0; }}
.hint {{ color:var(--muted); font-size:12.5px; margin-top:3px; }}
.risk {{ color:#cbd5e1; font-size:12.5px; margin-top:6px; }}
.rec {{ color:var(--accent); font-size:12.5px; margin-top:3px; }}
.scoreline {{ display:flex; gap:18px; align-items:center; padding:16px 0 4px; }}
.score-num {{ font-size:40px; font-weight:800; color:var(--accent); line-height:1; }}
.score-meta {{ flex:1; max-width:420px; }}
.score-meta small {{ color:var(--muted); }}
.chips {{ display:flex; flex-wrap:wrap; gap:6px; }}
.chip {{ border:1px solid var(--line); background:rgba(255,255,255,.02); border-radius:6px; padding:2px 8px; font-size:12px; }}
.metrics {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(130px,1fr)); gap:10px; }}
.metric {{ border:1px solid var(--line); border-radius:10px; padding:10px 12px; background:rgba(255,255,255,.015); }}
.metric span {{ display:block; color:var(--muted); font-size:11px; text-transform:uppercase; letter-spacing:.08em; }}
.metric strong {{ font-size:18px; }}
details {{ border:1px solid var(--line); border-radius:10px; padding:10px 14px; }}
summary {{ cursor:pointer; color:var(--accent); }}
footer {{ max-width:1120px; margin:0 auto; padding:0 28px 50px; color:var(--muted); font-size:12.5px; }}
footer hr {{ border:none; border-top:1px solid var(--line); margin:20px 0; }}
.notice {{ border-left:3px solid var(--warn); padding-left:12px; }}
@media (max-width:800px) {{
  .overview {{ grid-template-columns:1fr; }}
  .score-card {{ grid-row:auto; }}
  h1 {{ font-size:26px; }}
  main, header.hero, footer {{ padding-left:16px; padding-right:16px; }}
}}
@media print {{
  body {{ background:#fff; color:#111; }}
  header.hero, .card, .stat, .score-card {{ background:#fff; border-color:#ccc; }}
  .card, .score-card, .stat {{ break-inside:avoid; }}
  a {{ color:#111; }}
}}
</style>
</head>
<body>
<header class="hero"><div class="hero-inner">
  <div class="brand">WEBSENTINEL CLI</div>
  <h1>Web Security Diagnostic Report</h1>
  <p class="target wrap">{_e(report.get("target"))}</p>
  <div class="hero-meta">
    <span>Generated {_e(report.get("generated_at"))}</span>
    <span>Schema v{_e(report.get("schema_version"))}</span>
    <span>Authorized targets only</span>
  </div>
</div></header>
<main>
  {overview}
  <section class="card"><div class="card-head"><div><h2>Executive summary</h2>
  <p class="card-sub">Module outcomes and a quick health score.</p></div></div>
  {summary_table}
  <h3>Prioritized recommendations</h3>
  {recommendation_table}
  </section>
  {module_sections}
  <section class="card"><div class="card-head"><div><h2>Report metadata</h2></div></div>
  {appendix}
  </section>
</main>
<footer>
  <hr>
  <p class="notice">{_e(report.get("authorization_notice"))}</p>
  <p>{_e(report.get("disclaimer"))}</p>
  <p>Generated by {_e(generator.get("name"))} {_e(generator.get("version"))} - {_e(generator.get("url"))}</p>
</footer>
</body>
</html>
"""
