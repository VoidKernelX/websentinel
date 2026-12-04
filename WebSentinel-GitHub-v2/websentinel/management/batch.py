"""Batch scanning from TXT/CSV files."""
from __future__ import annotations
import csv
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Callable
from websentinel.config import Settings
from websentinel.core.errors import ConfigurationError
from websentinel.utils.validators import normalize_target

def load_targets(path: str | Path) -> list[str]:
    p=Path(path).expanduser()
    if not p.exists(): raise ConfigurationError(f'Batch file not found: {p}')
    targets=[]
    if p.suffix.lower()=='.csv':
        with p.open('r',encoding='utf-8-sig',newline='') as f:
            for row in csv.reader(f):
                if not row: continue
                cell=row[0].strip()
                if not cell or cell.lower() in {'target','url','domain','targets'}: continue
                targets.append(cell)
    else:
        for line in p.read_text(encoding='utf-8',errors='replace').splitlines():
            line=line.strip()
            if not line or line.startswith('#'): continue
            targets.append(line)
    seen=set(); out=[]
    for t in targets:
        try: n=normalize_target(t).url
        except Exception: n=t
        if n in seen: continue
        seen.add(n); out.append(n)
    return out

def run_batch(targets: list[str], settings: Settings, runner: Callable[[str,Settings], dict[str,Any]], *, concurrency: int | None=None, on_progress: Callable[[int,int,str,str],None] | None=None) -> dict[str,Any]:
    conc=max(1,min(int(concurrency or settings.batch_concurrency),10))
    total=len(targets); results=[]; done=0
    with ThreadPoolExecutor(max_workers=conc) as ex:
        futs={ex.submit(runner,t,settings):t for t in targets}
        for fut in as_completed(futs):
            t=futs[fut]
            try: res=fut.result(); status='ok'
            except Exception as exc: res={'target':t,'error':str(exc),'summary':{'score':0,'grade':'F'}}; status='error'
            done+=1; results.append(res)
            if on_progress:
                try: on_progress(done,total,t,status)
                except Exception: pass
    order={t:i for i,t in enumerate(targets)}
    results.sort(key=lambda r: order.get(str(r.get('target')),10**9))
    ok=sum(1 for r in results if not r.get('error'))
    return {'total':total,'successful':ok,'failed':total-ok,'concurrency':conc,'results':results}
