"""Simple explicit plugin manager."""
from __future__ import annotations
import importlib.util, json, shutil
from pathlib import Path
from typing import Any
from websentinel.config import Settings, ensure_directories
from websentinel.core.errors import ConfigurationError

def _state_file(settings: Settings) -> Path:
    ensure_directories(); return settings.plugins_path / 'plugins.json'

def _load_state(settings: Settings) -> dict[str,Any]:
    p=_state_file(settings)
    if not p.exists(): return {'plugins':{}}
    try:
        data=json.loads(p.read_text(encoding='utf-8'))
        if isinstance(data,dict) and isinstance(data.get('plugins'),dict): return data
    except Exception: pass
    return {'plugins':{}}

def _save_state(settings: Settings, state: dict[str,Any]) -> None:
    p=_state_file(settings); p.parent.mkdir(parents=True, exist_ok=True)
    tmp=p.with_suffix('.tmp'); tmp.write_text(json.dumps(state,indent=2,ensure_ascii=False)+'\n',encoding='utf-8'); tmp.replace(p)

def list_plugins(settings: Settings) -> list[dict[str, Any]]:
    ensure_directories(); state=_load_state(settings); plugins=state.get('plugins',{})
    for f in settings.plugins_path.glob('*.py'):
        pid=f.stem
        if pid.startswith('_'): continue
        if pid not in plugins:
            plugins[pid]={'id':pid,'name':pid,'version':'unknown','description':'Discovered plugin file (not enabled)','path':str(f),'enabled':False,'installed':False}
        else:
            plugins[pid].setdefault('path',str(f)); plugins[pid].setdefault('installed',True)
    out=[]
    for pid,meta in plugins.items():
        p=Path(meta.get('path', settings.plugins_path / f'{pid}.py'))
        out.append({'id':pid,'name':meta.get('name',pid),'version':meta.get('version','unknown'),'description':meta.get('description',''),'path':str(p),'enabled':bool(meta.get('enabled',False)),'installed':bool(meta.get('installed',False)) or p.exists(),'exists':p.exists()})
    out.sort(key=lambda x:x['id']); return out

def install_plugin(settings: Settings, source: str) -> dict[str, Any]:
    ensure_directories(); src=Path(source).expanduser()
    if not src.exists() or not src.is_file(): raise ConfigurationError(f'Plugin file not found: {src}')
    if src.suffix.lower()!='.py': raise ConfigurationError('Only .py plugin files are supported')
    pid=src.stem
    if pid.startswith('_'): raise ConfigurationError('Plugin name cannot start with underscore')
    dest=settings.plugins_path/src.name
    if src.resolve()!=dest.resolve(): shutil.copy2(src,dest)
    meta={'id':pid,'name':pid,'version':'unknown','description':'Installed plugin','path':str(dest),'enabled':False,'installed':True}
    try:
        spec=importlib.util.spec_from_file_location(f'websentinel_plugin_{pid}',dest)
        if spec and spec.loader:
            mod=importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
            pm=getattr(mod,'PLUGIN_META',None)
            if isinstance(pm,dict):
                meta['name']=str(pm.get('name',meta['name'])); meta['version']=str(pm.get('version',meta['version'])); meta['description']=str(pm.get('description',meta['description']))
    except Exception: pass
    state=_load_state(settings); state.setdefault('plugins',{})[pid]=meta; _save_state(settings,state); return meta

def set_plugin_enabled(settings: Settings, plugin_id: str, enabled: bool) -> dict[str, Any]:
    state=_load_state(settings); plugins=state.setdefault('plugins',{})
    if plugin_id not in plugins:
        p=settings.plugins_path/f'{plugin_id}.py'
        if not p.exists(): raise ConfigurationError(f'Plugin not found: {plugin_id}')
        plugins[plugin_id]={'id':plugin_id,'name':plugin_id,'version':'unknown','description':'Discovered plugin','path':str(p),'enabled':False,'installed':True}
    plugins[plugin_id]['enabled']=bool(enabled); plugins[plugin_id]['installed']=True
    _save_state(settings,state); return plugins[plugin_id]

def load_enabled_plugins(settings: Settings) -> list[dict[str, Any]]:
    if not settings.plugins_enabled: return []
    loaded=[]
    for p in list_plugins(settings):
        if not p.get('enabled') or not p.get('exists'): continue
        path=Path(p['path'])
        try:
            spec=importlib.util.spec_from_file_location(f"websentinel_plugin_{p['id']}", path)
            if not spec or not spec.loader: continue
            mod=importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
            loaded.append({'id':p['id'],'module':mod,'meta':p})
        except Exception as exc:
            loaded.append({'id':p['id'],'error':str(exc),'meta':p})
    return loaded
