"""Robots.txt analysis."""

from __future__ import annotations

from typing import Any
from urllib.parse import urljoin

from websentinel.core.http import SafeHttpClient
from websentinel.modules._base import clamp_score, make_issue, normalize_recommendations
from websentinel.utils.validators import normalize_target


def _parse_robots(text: str) -> dict[str, Any]:
    groups=[]; current=None; sitemaps=[]
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith('#'): continue
        if '#' in line: line=line.split('#',1)[0].strip()
        if ':' not in line: continue
        k,v = line.split(':',1)
        key=k.strip().lower(); val=v.strip()
        if key == 'user-agent':
            current={"user_agent":val,"allow":[],"disallow":[],"crawl_delay":None,"other":[]}
            groups.append(current)
        elif key == 'sitemap':
            sitemaps.append(val)
        elif current is None:
            continue
        elif key == 'allow': current['allow'].append(val)
        elif key == 'disallow': current['disallow'].append(val)
        elif key == 'crawl-delay': current['crawl_delay']=val
        else: current['other'].append({key:val})
    return {"groups":groups,"sitemaps":sitemaps}


def analyze_robots(url: str, client: SafeHttpClient) -> dict[str, Any]:
    target = normalize_target(url)
    base = f"{target.scheme}://{target.hostname}"
    if (target.scheme=='http' and target.port!=80) or (target.scheme=='https' and target.port!=443):
        base += f":{target.port}"
    robots_url = urljoin(base + '/', 'robots.txt')
    issues=[]; recs=[]
    try:
        r = client.get(robots_url)
        resp = r.response
        try:
            body, truncated = client.read_text(r, max_bytes=500_000, truncate=True, close=True)
        finally:
            try: resp.close()
            except Exception: pass
    except Exception as exc:  # noqa: BLE001
        issues.append(make_issue('low','robots.txt not reachable',str(exc),'Ensure robots.txt is accessible if needed.'))
        return {"url":target.url,"robots_url":robots_url,"found":False,"error":str(exc),"groups":[],"sitemaps":[],"score":50,"criteria":["robots.txt availability","User-agent rules","Sitemap references"],"issues":issues,"recommendations":normalize_recommendations([{"severity":"low","priority":"low","module":"robots","recommendation":"Provide a robots.txt if you need to communicate crawl rules."}]),"limitations":["Only /robots.txt at origin root is checked."]}
    if resp.status_code >= 400:
        issues.append(make_issue('low','robots.txt missing',f'robots.txt returned HTTP {resp.status_code}.','Add robots.txt if you want to declare crawl rules/sitemaps.'))
        return {"url":target.url,"robots_url":robots_url,"found":False,"status_code":resp.status_code,"groups":[],"sitemaps":[],"score":60,"criteria":["robots.txt availability","User-agent rules","Sitemap references"],"issues":issues,"recommendations":normalize_recommendations([{"severity":"low","priority":"low","module":"robots","recommendation":"Consider adding robots.txt with sitemap references and crawl directives."}]),"limitations":["Only /robots.txt at origin root is checked."]}
    parsed=_parse_robots(body)
    score=100
    if not parsed['groups']:
        score -= 10
        issues.append(make_issue('low','No user-agent groups','robots.txt has no User-agent groups.','Add User-agent rules as appropriate.'))
    if not parsed['sitemaps']:
        score -= 5
        recs.append({"severity":"info","priority":"info","module":"robots","recommendation":"Consider adding Sitemap directives to robots.txt."})
    for g in parsed['groups']:
        if g['user_agent']=='*' and '/' in [d.strip() for d in g['disallow']]:
            issues.append(make_issue('info','Broad disallow for all agents','User-agent * disallows /.','Confirm this is intentional; it blocks all crawlers.'))
    return {"url":target.url,"robots_url":r.url,"found":True,"status_code":resp.status_code,"groups":parsed['groups'],"sitemaps":parsed['sitemaps'],"raw_length":len(body),"truncated":truncated,"score":clamp_score(score),"criteria":["robots.txt availability","User-agent groups","Allow/Disallow rules","Sitemap references"],"issues":issues,"recommendations":normalize_recommendations(recs),"limitations":["Parses common directives; does not fully emulate every crawler-specific extension."]}
