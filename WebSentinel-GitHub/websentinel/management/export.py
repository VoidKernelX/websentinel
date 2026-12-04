"""Export center."""
from __future__ import annotations
import csv
from pathlib import Path
from typing import Any
from websentinel.report.storage import save_report
from websentinel.config import Settings

def export_report(report: dict[str, Any], settings: Settings, *, formats: tuple[str,...], out_dir: str|Path|None=None) -> dict[str,Path]:
    directory=Path(out_dir).expanduser() if out_dir else settings.report_path
    return save_report(report, directory, formats=formats)

def export_history_csv(entries: list[dict[str, Any]], path: str|Path) -> Path:
    p=Path(path).expanduser(); p.parent.mkdir(parents=True, exist_ok=True)
    fields=['id','generated_at','target','scan_type','score','grade','modules_successful','modules_failed']
    with p.open('w',encoding='utf-8',newline='') as f:
        wcsv=csv.DictWriter(f, fieldnames=fields); wcsv.writeheader()
        for e in entries: wcsv.writerow({k:e.get(k,'') for k in fields})
    return p
