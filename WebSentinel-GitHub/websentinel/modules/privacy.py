"""Passive privacy/external resource analysis."""

from __future__ import annotations

from typing import Any
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup

from websentinel.core.http import SafeHttpClient
from websentinel.modules._base import clamp_score, make_issue, normalize_recommendations

_TRACKER_HINTS = ["google-analytics.com","googletagmanager.com","doubleclick.net","facebook.net","connect.facebook.net","hotjar.com","clarity.ms","segment.io","mixpanel.com","matomo","plausible.io","tiktok.com","linkedin.com/px","snap.licdn.com"]


def _host(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()


def _is_external(base_host: str, url: str) -> bool:
    h = _host(url); b = base_host.lower()
    return bool(h and h != b and h != "www." + b and b != "www." + h)


def analyze_privacy(url: str, client: SafeHttpClient) -> dict[str, Any]:
    result = client.get(url)
    response = result.response
    try:
        body, _ = client.read_text(result, max_bytes=client.settings.max_response_bytes, truncate=True, close=True)
    finally:
        try: response.close()
        except Exception: pass
    soup = BeautifulSoup(body, "html.parser")
    base_host = urlsplit(result.url).hostname or ""
    externals = []
    for tag, attr in [("script","src"),("img","src"),("iframe","src"),("link","href"),("object","data")]:
        for el in soup.find_all(tag):
            v = el.get(attr)
            if not v: continue
            absu = urljoin(result.url, str(v))
            if absu.startswith("data:") or not absu.startswith("http"): continue
            if _is_external(base_host, absu):
                externals.append({"type": tag, "url": absu, "host": _host(absu)})
    seen=set(); uniq=[]
    for e in externals:
        if e["url"] in seen: continue
        seen.add(e["url"]); uniq.append(e)
    third_party_hosts = sorted({e["host"] for e in uniq if e["host"]})
    trackers = []
    for e in uniq:
        u = e["url"].lower()
        if any(h in u for h in _TRACKER_HINTS):
            trackers.append(e)
    issues=[]; recs=[]; score=100
    if trackers:
        score -= min(40, 10*len(trackers))
        issues.append(make_issue("medium","Potential tracking indicators",f"Found {len(trackers)} external resource(s) matching common tracker patterns.","Review third-party scripts for necessity, consent, and data minimization."))
        recs.append({"severity":"medium","priority":"medium","module":"privacy","recommendation":"Review third-party tracking scripts and ensure proper consent/privacy controls."})
    if len(third_party_hosts) > 10:
        score -= 10
        issues.append(make_issue("low","Many third-party hosts",f"Resources load from {len(third_party_hosts)} third-party hosts.","Reduce third-party dependencies where possible."))
        recs.append({"severity":"low","priority":"low","module":"privacy","recommendation":"Minimize third-party hosts and document their data processing purpose."})
    if len(uniq) > 30:
        score -= 10
        issues.append(make_issue("low","Many external resources",f"Found {len(uniq)} external resources.","Audit external resources for privacy impact."))
    return {"url":result.url,"status_code":response.status_code,"external_resource_count":len(uniq),"third_party_hosts":third_party_hosts[:100],"third_party_host_count":len(third_party_hosts),"tracker_indicators":trackers[:50],"tracker_indicator_count":len(trackers),"external_resources":uniq[:100],"score":clamp_score(score),"criteria":["Third-party hosts","Common tracker pattern indicators","External resource volume"],"issues":issues,"recommendations":normalize_recommendations(recs),"limitations":["Passive heuristic analysis; matching a tracker pattern does not prove unlawful tracking.","Does not inspect runtime network behavior or cookies set by scripts after execution."]}
