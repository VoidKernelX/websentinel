"""Compare two scan reports."""
from __future__ import annotations
import json
from pathlib import Path
from typing import Any
from websentinel.core.errors import ReportError
from websentinel.management.history import get_history_entry, load_history
from websentinel.config import Settings

def load_report_ref(settings: Settings, ref: str) -> dict[str, Any]:
    entry = get_history_entry(settings, ref)
    if entry and isinstance(entry.get('report'), dict): return entry['report']
    if ref.isdigit():
        entries=load_history(settings); idx=int(ref)-1
        if 0 <= idx < len(entries) and isinstance(entries[idx].get('report'), dict): return entries[idx]['report']
    p = Path(ref).expanduser()
    if not p.exists():
        p2 = settings.report_path / ref
        if p2.exists(): p=p2
    if not p.exists(): raise ReportError(f'Report reference not found: {ref}')
    try: data=json.loads(p.read_text(encoding='utf-8'))
    except Exception as exc: raise ReportError(f'Could not read report {p}: {exc}') from exc
    if not isinstance(data, dict): raise ReportError(f'Report {p} is not a JSON object')
    return data

def compare_reports(a: dict[str, Any], b: dict[str, Any]) -> dict[str, Any]:
    sa=a.get('summary') or {}; sb=b.get('summary') or {}
    scores_a=sa.get('scores') or {}; scores_b=sb.get('scores') or {}
    cats=sorted(set(scores_a.keys())|set(scores_b.keys())|{'overall'})
    score_diff={}
    for c in cats:
        va=scores_a.get(c, sa.get('score') if c=='overall' else None)
        vb=scores_b.get(c, sb.get('score') if c=='overall' else None)
        if isinstance(va,(int,float)) and isinstance(vb,(int,float)):
            score_diff[c]={'a':int(va),'b':int(vb),'delta':int(vb)-int(va)}
    map_a={m.get('module'):m for m in (sa.get('modules') or []) if isinstance(m,dict)}
    map_b={m.get('module'):m for m in (sb.get('modules') or []) if isinstance(m,dict)}
    modules=[]
    for mod in sorted(set(map_a)|set(map_b)):
        ma=map_a.get(mod,{}); mb=map_b.get(mod,{})
        modules.append({'module':mod,'a_status':'ok' if ma.get('success') else ('missing' if not ma else 'error'),'b_status':'ok' if mb.get('success') else ('missing' if not mb else 'error'),'a_summary':ma.get('summary'),'b_summary':mb.get('summary')})
    rec_a={str(r.get('recommendation','')).strip().lower() for r in (sa.get('recommendations') or []) if isinstance(r,dict)}
    rec_b={str(r.get('recommendation','')).strip().lower() for r in (sb.get('recommendations') or []) if isinstance(r,dict)}
    return {'a':{'target':a.get('target'),'generated_at':a.get('generated_at'),'scan_type':a.get('scan_type')},'b':{'target':b.get('target'),'generated_at':b.get('generated_at'),'scan_type':b.get('scan_type')},'scores':score_diff,'modules':modules,'recommendations_added':sorted([r for r in rec_b-rec_a if r])[:100],'recommendations_resolved':sorted([r for r in rec_a-rec_b if r])[:100]}
