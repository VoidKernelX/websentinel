"""Watchlist for authorized targets."""
from __future__ import annotations
import json, time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from websentinel.config import Settings, ensure_directories
from websentinel.core.errors import ConfigurationError
from websentinel.utils.validators import normalize_target

def _file(settings: Settings) -> Path:
    ensure_directories(); return settings.watchlist_file

def load_watchlist(settings: Settings) -> list[dict[str, Any]]:
    p=_file(settings)
    if not p.exists(): return []
    try:
        data=json.loads(p.read_text(encoding='utf-8'))
        return data if isinstance(data,list) else []
    except Exception: return []

def save_watchlist(settings: Settings, items: list[dict[str, Any]]) -> None:
    p=_file(settings); p.parent.mkdir(parents=True, exist_ok=True)
    tmp=p.with_suffix('.tmp'); tmp.write_text(json.dumps(items,indent=2,ensure_ascii=False)+'\n',encoding='utf-8'); tmp.replace(p)

def add_target(settings: Settings, target: str) -> dict[str, Any]:
    url=normalize_target(target).url
    items=load_watchlist(settings)
    for it in items:
        if it.get('url')==url: return it
    entry={'url':url,'added_at':datetime.now(timezone.utc).isoformat(timespec='seconds'),'enabled':True}
    items.append(entry); save_watchlist(settings,items); return entry

def remove_target(settings: Settings, target: str) -> bool:
    url=normalize_target(target).url
    items=load_watchlist(settings)
    new=[i for i in items if i.get('url')!=url]
    if len(new)==len(items): return False
    save_watchlist(settings,new); return True

def list_watchlist(settings: Settings) -> list[dict[str, Any]]:
    return load_watchlist(settings)

def watch(settings: Settings, check: Callable[[str,Settings],dict[str,Any]], *, interval:int|None=None, iterations:int|None=None, on_result:Callable[[dict[str,Any]],None]|None=None) -> list[dict[str,Any]]:
    interval=max(10,min(int(interval or settings.watch_interval),3600))
    items=[i for i in load_watchlist(settings) if i.get('enabled',True)]
    if not items: raise ConfigurationError('Watchlist is empty. Add authorized targets first.')
    history={}; results=[]; count=0
    while True:
        for it in items:
            url=it['url']
            try:
                report=check(url,settings); summary=report.get('summary') or {}
                snap={'url':url,'checked_at':datetime.now(timezone.utc).isoformat(timespec='seconds'),'score':summary.get('score'),'grade':summary.get('grade'),'ok':True}
            except Exception as exc:
                snap={'url':url,'checked_at':datetime.now(timezone.utc).isoformat(timespec='seconds'),'error':str(exc),'ok':False}
            prev=history.get(url)
            snap['changed']=bool(prev and (prev.get('score')!=snap.get('score') or prev.get('ok')!=snap.get('ok') or prev.get('error')!=snap.get('error')))
            history[url]=snap; results.append(snap)
            if on_result:
                try: on_result(snap)
                except Exception: pass
        count+=1
        if iterations is not None and count>=iterations: break
        time.sleep(interval)
    return results
