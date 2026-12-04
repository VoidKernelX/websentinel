"""Interactive terminal menu."""

from __future__ import annotations

import time
import webbrowser
from pathlib import Path
from typing import Any, Callable

from rich import box
from rich.progress import BarColumn, Progress, SpinnerColumn, TaskProgressColumn, TextColumn, TimeElapsedColumn
from rich.prompt import Confirm, Prompt
from rich.table import Table
from rich.text import Text

from websentinel.authorization import ensure_authorization
from websentinel.config import SETTING_SPECS, Settings, coerce_setting, config_path
from websentinel.core.errors import ConfigurationError, ReportError, WebSentinelError
from websentinel.management.batch import load_targets, run_batch
from websentinel.management.compare import compare_reports, load_report_ref
from websentinel.management.export import export_history_csv, export_report as export_report_file
from websentinel.management.history import add_history_entry, clear_history, list_history
from websentinel.management.plugins import install_plugin, list_plugins as pl_list, set_plugin_enabled
from websentinel.management.watchlist import add_target as wl_add, list_watchlist, remove_target as wl_remove, watch as wl_watch
from websentinel.report.builder import build_report
from websentinel.report.storage import list_reports
from websentinel.services import persist_report, run_full_scan, run_single
from websentinel.ui.components import error, error_panel, info, info_panel, main_menu_panel, module_label, module_rule, print_banner, success, summary_panel, warning
from websentinel.ui.render import render_module_overview, render_report_paths, render_result
from websentinel.ui.theme import console
from websentinel.utils.formatting import human_bytes
from websentinel.utils.validators import normalize_domain, normalize_target


def _ask(prompt: str, default: str = "") -> str:
    return Prompt.ask(prompt, default=default, show_default=bool(default), console=console).strip()


def _ask_target(prompt: str, validator: Callable[[str], str]) -> str | None:
    while True:
        raw = _ask(prompt)
        if not raw:
            return None
        try:
            return validator(raw)
        except WebSentinelError as exc:
            error(str(exc), console)


def _save(paths: dict[str, Path], report: dict[str, Any], settings: Settings) -> None:
    if paths:
        render_report_paths(paths, console)
        try:
            add_history_entry(settings, report, paths)
        except Exception:
            pass


def _run_module(module: str, prompt: str, validator: Callable[[str], str], settings: Settings) -> None:
    target = _ask_target(prompt, validator)
    if not target or not ensure_authorization(settings):
        return
    started = time.perf_counter()
    with console.status(Text(f"Running {module_label(module)}..."), spinner="dots"):
        result = run_single(module, target, settings)
    duration = int((time.perf_counter() - started) * 1000)
    module_rule(module_label(module), target, console)
    render_result(result, console)
    report = build_report(target, [result], scan_type=module, duration_ms=duration)
    if Confirm.ask("Save report (JSON/HTML)?", default=False, console=console):
        try:
            paths = persist_report(report, settings, formats=("json", "html"))
            _save(paths, report, settings)
        except ReportError as exc:
            error_panel("Report", str(exc), console)
    else:
        try:
            add_history_entry(settings, report, {})
        except Exception:
            pass


def _full(settings: Settings) -> None:
    target = _ask_target("Target URL", lambda v: normalize_target(v).url)
    if not target or not ensure_authorization(settings):
        return
    progress = Progress(SpinnerColumn(style="sentinel.accent"), TextColumn("[progress.description]{task.description}"), BarColumn(bar_width=28), TaskProgressColumn(), TimeElapsedColumn(), console=console, transient=True)
    task = progress.add_task("Starting full diagnostic...", total=15)
    def on_module(module, phase, index, total):
        if phase == "start": progress.update(task, description=f"{module_label(module)} ({index}/{total})")
        else: progress.advance(task)
    started = time.perf_counter()
    with progress:
        results = run_full_scan(target, settings, on_module=on_module)
    duration = int((time.perf_counter() - started) * 1000)
    report = build_report(target, results, scan_type="full", duration_ms=duration)
    module_rule("Full Diagnostic", target, console)
    s = report["summary"]
    summary_panel(target, int(s["score"]), str(s["grade"]), s["finding_counts"].items(), console)
    render_module_overview(results, console)
    for r in results:
        module_rule(r.label, None, console)
        render_result(r, console)
    try:
        paths = persist_report(report, settings, formats=("json", "html"))
        _save(paths, report, settings)
    except ReportError as exc:
        error_panel("Report", str(exc), console)


def _batch(settings: Settings) -> None:
    file_path = _ask("TXT/CSV file path")
    if not file_path:
        return
    if not ensure_authorization(settings):
        return
    try:
        targets = load_targets(file_path)
    except Exception as exc:
        error_panel("Batch", str(exc), console); return
    if not targets:
        warning("No targets found.", console); return
    def runner(t, s):
        res = run_full_scan(t, s)
        rep = build_report(t, res, scan_type="full", duration_ms=sum(r.duration_ms for r in res))
        paths = persist_report(rep, s, formats=("json", "html"))
        add_history_entry(s, rep, paths)
        return rep
    info(f"Running batch for {len(targets)} targets...", console)
    result = run_batch(targets, settings, runner, on_progress=lambda d,t,st,s: info(f"[{d}/{t}] {st} {s}", console))
    success(f"Batch complete: {result['successful']}/{result['total']}", console)


def _history(settings: Settings) -> None:
    entries = list_history(settings, limit=30)
    if not entries:
        info_panel("History", "No history entries.", console); return
    t = Table(title="History", box=box.SIMPLE_HEAD)
    t.add_column("ID", style="sentinel.muted"); t.add_column("Date"); t.add_column("Target", overflow="fold"); t.add_column("Score", justify="right")
    for e in entries:
        t.add_row(str(e.get("id")), str(e.get("generated_at")), str(e.get("target")), str(e.get("score")))
    console.print(t)
    if Confirm.ask("Clear history?", default=False, console=console):
        n = clear_history(settings)
        success(f"Cleared {n} entries.", console)


def _compare(settings: Settings) -> None:
    a = _ask("First report path or history ID/index")
    b = _ask("Second report path or history ID/index")
    if not a or not b: return
    try:
        cmp = compare_reports(load_report_ref(settings, a), load_report_ref(settings, b))
    except Exception as exc:
        error_panel("Compare", str(exc), console); return
    t = Table(title="Compare", box=box.SIMPLE_HEAD)
    t.add_column("Category"); t.add_column("A", justify="right"); t.add_column("B", justify="right"); t.add_column("Delta", justify="right")
    for k,v in (cmp.get("scores") or {}).items():
        d=v["delta"]
        t.add_row(k, str(v["a"]), str(v["b"]), Text(f"{d:+d}", style="sentinel.success" if d>0 else ("sentinel.error" if d<0 else "sentinel.muted")))
    console.print(t)


def _watchlist(settings: Settings) -> None:
    action = _ask("Action: list/add/remove/run", "list").lower()
    if action == "add":
        url = _ask("Target URL"); 
        if url: success(f"Added {wl_add(settings,url)['url']}", console)
    elif action == "remove":
        url = _ask("Target URL"); 
        if url: success("Removed" if wl_remove(settings,url) else "Not found", console)
    elif action == "run":
        if not ensure_authorization(settings): return
        def check(url, s):
            res = [run_single("scan", url, s)]
            return build_report(url, res, scan_type="watch", duration_ms=sum(r.duration_ms for r in res))
        info("Watch active. Ctrl+C to stop.", console)
        try:
            wl_watch(settings, check, iterations=1 if not Confirm.ask("Continuous watch?", default=False, console=console) else None,
                     on_result=lambda r: console.print(Text(f"{r.get('checked_at')} {r.get('url')} score={r.get('score')} {'CHANGED' if r.get('changed') else ''} {r.get('error','')}", style="sentinel.warning" if r.get('changed') or r.get('error') else "sentinel.muted")))
        except KeyboardInterrupt:
            info("Watch stopped.", console)
    else:
        items = list_watchlist(settings)
        if not items: info_panel("Watchlist", "Empty.", console)
        else:
            for i in items: console.print(Text(f"- {i.get('url')}"))


def _plugins(settings: Settings) -> None:
    action = _ask("Action: list/install/enable/disable", "list").lower()
    if action == "install":
        p=_ask("Plugin .py path"); 
        if p: success(f"Installed {install_plugin(settings,p).get('id')}", console)
    elif action == "enable":
        p=_ask("Plugin ID"); 
        if p: success(f"Enabled {set_plugin_enabled(settings,p,True).get('id')}", console)
    elif action == "disable":
        p=_ask("Plugin ID"); 
        if p: success(f"Disabled {set_plugin_enabled(settings,p,False).get('id')}", console)
    else:
        items = pl_list(settings)
        if not items: info_panel("Plugins","No plugins installed.", console); return
        t = Table(title="Plugins", box=box.SIMPLE_HEAD)
        t.add_column("ID"); t.add_column("Name"); t.add_column("Enabled"); t.add_column("Path", overflow="fold")
        for p in items: t.add_row(str(p.get('id')), str(p.get('name')), 'yes' if p.get('enabled') else 'no', str(p.get('path')))
        console.print(t)


def _settings_menu(settings: Settings) -> Settings:
    while True:
        t = Table(title="Settings", box=box.SIMPLE_HEAD)
        t.add_column("#", justify="right"); t.add_column("Key"); t.add_column("Value", overflow="fold")
        for i, spec in enumerate(SETTING_SPECS, 1):
            v = getattr(settings, spec.key)
            t.add_row(str(i), spec.key, str(v))
        console.print(t)
        choice = _ask("Setting number to change, r reset, Enter back")
        if not choice: return settings
        if choice.lower() == 'r':
            if Confirm.ask("Reset all settings?", default=False, console=console):
                settings = Settings(); settings.save(); success("Reset.", console)
            continue
        if not choice.isdigit() or not 1 <= int(choice) <= len(SETTING_SPECS):
            error("Invalid selection.", console); continue
        spec = SETTING_SPECS[int(choice)-1]
        cur = getattr(settings, spec.key)
        if spec.kind == 'bool':
            val = Confirm.ask(spec.label, default=bool(cur), console=console)
        else:
            raw = _ask(spec.label, str(cur))
            try: val = coerce_setting(spec.key, raw)
            except Exception as exc: error(str(exc), console); continue
        setattr(settings, spec.key, val)
        settings.save(); success(f"Saved {spec.key}", console)


def _export(settings: Settings) -> None:
    ref = _ask("Report path or history ID/index (blank for history CSV)")
    if not ref:
        out = _ask("History CSV output path", str(settings.report_path / "history.csv"))
        p = export_history_csv(list_history(settings, limit=500), out)
        success(f"Exported {p}", console); return
    try:
        report = load_report_ref(settings, ref)
    except Exception as exc:
        error_panel("Export", str(exc), console); return
    fmt = _ask("Format: json/html/csv/all", "all").lower()
    formats = ("json","html","csv") if fmt == "all" else (fmt,)
    try:
        paths = export_report_file(report, settings, formats=formats)
        render_report_paths(paths, console)
    except Exception as exc:
        error_panel("Export", str(exc), console)


def _reports(settings: Settings) -> None:
    reports = list_reports(settings.report_path)
    if not reports:
        info_panel("Reports", f"No reports in {settings.report_path}", console); return
    t = Table(title="Reports", box=box.SIMPLE_HEAD)
    t.add_column("#", justify="right"); t.add_column("Name", overflow="fold"); t.add_column("Format"); t.add_column("Size", justify="right")
    for i,r in enumerate(reports,1): t.add_row(str(i), r['name'], r['format'].upper(), human_bytes(r['size']))
    console.print(t)
    choice = _ask("Open number, or Enter to return")
    if choice.isdigit() and 1 <= int(choice) <= len(reports):
        p = Path(reports[int(choice)-1]['path'])
        try: webbrowser.open(p.resolve().as_uri()); success(f"Opened {p}", console)
        except Exception as exc: warning(str(exc), console)


def run_menu(settings: Settings) -> int:
    print_banner(console)
    handlers = {
        "01": lambda: _run_module("scan","Target URL or hostname", lambda v: normalize_target(v).url, settings),
        "02": lambda: _run_module("intelligence","Target URL or hostname", lambda v: normalize_target(v).url, settings),
        "03": lambda: _run_module("headers","Target URL", lambda v: normalize_target(v).url, settings),
        "04": lambda: _run_module("ssl","Hostname or URL", lambda v: normalize_target(v).url, settings),
        "05": lambda: _run_module("dns","Domain name", normalize_domain, settings),
        "06": lambda: _run_module("tech","Target URL", lambda v: normalize_target(v).url, settings),
        "07": lambda: _run_module("performance","Target URL", lambda v: normalize_target(v).url, settings),
        "08": lambda: _run_module("seo","Target URL", lambda v: normalize_target(v).url, settings),
        "09": lambda: _run_module("cookies","Target URL", lambda v: normalize_target(v).url, settings),
        "10": lambda: _run_module("privacy","Target URL", lambda v: normalize_target(v).url, settings),
        "11": lambda: _run_module("accessibility","Target URL", lambda v: normalize_target(v).url, settings),
        "12": lambda: _run_module("links","Starting URL", lambda v: normalize_target(v).url, settings),
        "13": lambda: _run_module("sitemap","Target URL", lambda v: normalize_target(v).url, settings),
        "14": lambda: _run_module("robots","Target URL", lambda v: normalize_target(v).url, settings),
        "15": lambda: _run_module("api","API endpoint URL", lambda v: normalize_target(v).url, settings),
        "16": lambda: _full(settings),
        "17": lambda: _batch(settings),
        "18": lambda: _history(settings),
        "19": lambda: _compare(settings),
        "20": lambda: _watchlist(settings),
        "21": lambda: _plugins(settings),
        "22": lambda: _settings_menu(settings),
        "23": lambda: _export(settings),
    }
    while True:
        console.print(main_menu_panel(console))
        try:
            choice = Prompt.ask("Select an option", default="00", console=console).strip().zfill(2)
        except (KeyboardInterrupt, EOFError):
            console.print(); info("Session closed.", console); return 130
        if choice in {"00", "0"}:
            success("WebSentinel closed.", console); return 0
        handler = handlers.get(choice)
        if not handler:
            error("Invalid option.", console); continue
        try:
            handler()
        except KeyboardInterrupt:
            console.print(); info("Action cancelled.", console)
        except WebSentinelError as exc:
            error_panel("WebSentinel error", str(exc), console)
        except Exception as exc:  # noqa: BLE001
            error_panel("Unexpected error", f"{type(exc).__name__}: {exc}", console)
