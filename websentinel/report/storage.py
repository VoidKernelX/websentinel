"""Atomic report storage and a small report catalogue."""

from __future__ import annotations

import csv
import io
import json
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlsplit

from websentinel.core.errors import ReportError
from websentinel.report.html_report import render_html

_FORMATS = {"json", "html", "csv"}


def _atomic_write(path: Path, content: str) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(content)
            os.replace(tmp_name, path)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
    except OSError as exc:
        raise ReportError(f"Could not write report to {path}: {exc}") from exc


def write_json(report: dict[str, Any], path: str | Path) -> Path:
    target = Path(path).expanduser()
    try:
        payload = json.dumps(report, indent=2, ensure_ascii=False)
    except (TypeError, ValueError) as exc:
        raise ReportError(f"Report is not JSON serialisable: {exc}") from exc
    _atomic_write(target, payload + "\n")
    return target


def write_html(report: dict[str, Any], path: str | Path) -> Path:
    target = Path(path).expanduser()
    try:
        payload = render_html(report)
    except Exception as exc:  # noqa: BLE001
        raise ReportError(f"Could not render the HTML report: {exc}") from exc
    _atomic_write(target, payload)
    return target


def render_csv(report: dict[str, Any]) -> str:
    out = io.StringIO()
    w = csv.writer(out)
    summary = report.get("summary") or {}
    scores = summary.get("scores") or {}
    w.writerow(["section", "key", "value", "module", "severity", "priority", "detail"])
    w.writerow(["meta", "target", report.get("target"), "", "", "", ""])
    w.writerow(["meta", "generated_at", report.get("generated_at"), "", "", "", ""])
    w.writerow(["meta", "scan_type", report.get("scan_type"), "", "", "", ""])
    w.writerow(["score", "overall", summary.get("score"), "", "", "", f"grade={summary.get('grade')}"])
    for k, v in scores.items():
        w.writerow(["score", k, v, "", "", "", ""])
    for m in summary.get("modules") or []:
        w.writerow(["module", m.get("module"), m.get("score", ""), m.get("module"), "ok" if m.get("success") else "error", "", m.get("summary", "")])
    for r in summary.get("recommendations") or []:
        w.writerow(["recommendation", "", r.get("recommendation", ""), r.get("module", ""), r.get("severity", ""), r.get("priority", ""), ""])
    for mod_name, res in (report.get("results") or {}).items():
        data = (res or {}).get("data") or {}
        for issue in data.get("issues") or []:
            if isinstance(issue, dict):
                w.writerow(["issue", issue.get("title", ""), issue.get("recommendation", ""), mod_name, issue.get("severity", ""), issue.get("priority", ""), issue.get("detail", "")])
    return out.getvalue()


def write_csv(report: dict[str, Any], path: str | Path) -> Path:
    target = Path(path).expanduser()
    _atomic_write(target, render_csv(report))
    return target


def _slug(value: str) -> str:
    text = value.strip()
    if "://" not in text:
        text = "//" + text
    try:
        host = urlsplit(text).hostname or "report"
    except ValueError:
        host = "report"
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", host).strip("._-")
    return (cleaned or "report")[:80]


def _timestamp(value: str | None) -> str:
    if value:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc).strftime("%Y%m%d_%H%M%S")
        except ValueError:
            pass
    return datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")


def _unique_base(directory: Path, stem: str, extensions: Iterable[str]) -> Path:
    attempts = 0
    while True:
        suffix = "" if attempts == 0 else f"_{attempts + 1}"
        candidate = directory / f"{stem}{suffix}"
        if not any(Path(f"{candidate}.{ext}").exists() for ext in extensions):
            return candidate
        attempts += 1


def save_report(
    report: dict[str, Any],
    directory: str | Path,
    *,
    formats: tuple[str, ...] = ("json", "html"),
    json_path: str | Path | None = None,
    html_path: str | Path | None = None,
    csv_path: str | Path | None = None,
) -> dict[str, Path]:
    requested = [fmt for fmt in formats if fmt in _FORMATS]
    if not requested:
        raise ReportError("No valid report format was requested.")
    directory = Path(directory).expanduser()
    if json_path is not None or html_path is not None or csv_path is not None:
        targets: dict[str, Path] = {}
        default_name = f"websentinel_{_slug(report.get('target', 'report'))}_{_timestamp(report.get('generated_at'))}"
        for fmt, explicit in (("json", json_path), ("html", html_path), ("csv", csv_path)):
            if fmt in requested:
                targets[fmt] = Path(explicit).expanduser() if explicit is not None else directory / f"{default_name}.{fmt}"
        resolved = [p.resolve() for p in targets.values()]
        if len(set(resolved)) != len(resolved):
            raise ReportError("Report paths must be different.")
        if "json" in targets: write_json(report, targets["json"])
        if "html" in targets: write_html(report, targets["html"])
        if "csv" in targets: write_csv(report, targets["csv"])
        return targets

    try:
        directory.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise ReportError(f"Could not create report directory {directory}: {exc}") from exc
    stem = f"websentinel_{_slug(report.get('target', 'report'))}_{_timestamp(report.get('generated_at'))}"
    base = _unique_base(directory, stem, requested)
    targets = {fmt: Path(f"{base}.{fmt}") for fmt in requested}
    if "json" in targets: write_json(report, targets["json"])
    if "html" in targets: write_html(report, targets["html"])
    if "csv" in targets: write_csv(report, targets["csv"])
    return targets


def list_reports(directory: str | Path) -> list[dict[str, Any]]:
    directory = Path(directory).expanduser()
    if not directory.is_dir():
        return []
    reports: list[dict[str, Any]] = []
    try:
        entries = list(directory.iterdir())
    except OSError:
        return []
    for path in entries:
        if not path.is_file() or path.suffix.lower() not in {".json", ".html", ".csv"}:
            continue
        try:
            stat = path.stat()
        except OSError:
            continue
        reports.append({
            "path": str(path),
            "name": path.name,
            "format": path.suffix.lower().lstrip("."),
            "size": stat.st_size,
            "modified": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(timespec="seconds"),
            "modified_ts": stat.st_mtime,
        })
    reports.sort(key=lambda item: item["modified_ts"], reverse=True)
    return reports


def _ensure_inside(directory: Path, path: Path) -> Path:
    directory = directory.expanduser().resolve()
    resolved = path.expanduser().resolve()
    if resolved != directory and directory not in resolved.parents:
        raise ReportError("Refusing to access a file outside the report directory.")
    return resolved


def resolve_report(directory: str | Path, name_or_path: str | Path) -> Path:
    directory = Path(directory).expanduser()
    candidate = Path(name_or_path).expanduser()
    if not candidate.is_absolute():
        candidate = directory / candidate
    resolved = _ensure_inside(directory, candidate)
    if not resolved.is_file():
        raise ReportError(f"Report not found: {resolved}")
    if resolved.suffix.lower() not in {".json", ".html", ".csv"}:
        raise ReportError("Only .json, .html and .csv reports can be opened.")
    return resolved


def delete_report(directory: str | Path, name_or_path: str | Path) -> Path:
    target = resolve_report(directory, name_or_path)
    try:
        target.unlink()
    except OSError as exc:
        raise ReportError(f"Could not delete {target}: {exc}") from exc
    return target
