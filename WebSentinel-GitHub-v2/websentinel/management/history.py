"""Local scan history."""
from __future__ import annotations
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from websentinel.config import Settings, ensure_directories

def _history_file(settings: Settings) -> Path:
    ensure_directories()
    return settings.history_path / 'history.json'

def load_history(settings: Settings) -> list[dict[str, Any]]:
    path = _history_file(settings)
    if not path.exists(): return []
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
        return data if isinstance(data, list) else []
    except Exception:
        return []

def save_history(settings: Settings, entries: list[dict[str, Any]]) -> None:
    path = _history_file(settings)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix('.tmp')
    tmp.write_text(json.dumps(entries, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    tmp.replace(path)

def add_history_entry(settings: Settings, report: dict[str, Any], paths: dict[str, Any] | None = None) -> dict[str, Any]:
    entries = load_history(settings)
    summary = report.get('summary') or {}
    entry = {'id': f"h_{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S%f')}", 'generated_at': report.get('generated_at'), 'target': report.get('target'), 'scan_type': report.get('scan_type'), 'score': summary.get('score'), 'grade': summary.get('grade'), 'scores': summary.get('scores', {}), 'modules_successful': summary.get('modules_successful'), 'modules_failed': summary.get('modules_failed'), 'paths': {k:str(v) for k,v in (paths or {}).items()}, 'report': report}
    entries.insert(0, entry)
    entries = entries[:500]
    save_history(settings, entries)
    return entry

def list_history(settings: Settings, limit: int = 50) -> list[dict[str, Any]]:
    entries = load_history(settings)
    out=[]
    for e in entries[:limit]:
        item=dict(e); item.pop('report',None); out.append(item)
    return out

def get_history_entry(settings: Settings, entry_id: str) -> dict[str, Any] | None:
    for e in load_history(settings):
        if str(e.get('id')) == str(entry_id): return e
    return None

def clear_history(settings: Settings) -> int:
    entries = load_history(settings); n=len(entries); save_history(settings, []); return n
