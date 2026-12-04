"""Sitemap discovery and basic validation."""

from __future__ import annotations

from typing import Any
from urllib.parse import urljoin
import xml.etree.ElementTree as ET

from websentinel.core.http import SafeHttpClient
from websentinel.modules._base import clamp_score, make_issue, normalize_recommendations
from websentinel.utils.validators import normalize_target


def _local_name(tag: str) -> str:
    return tag.split("}", 1)[-1].lower()


def analyze_sitemap(url: str, client: SafeHttpClient) -> dict[str, Any]:
    target = normalize_target(url)
    base = f"{target.scheme}://{target.hostname}"
    if (target.scheme == "http" and target.port != 80) or (target.scheme == "https" and target.port != 443):
        base += f":{target.port}"
    candidates = [urljoin(base + "/", "sitemap.xml"), urljoin(base + "/", "sitemap_index.xml")]
    found = None
    errors = []
    for c in candidates:
        try:
            r = client.get(c)
            resp = r.response
            try:
                body, truncated = client.read_text(r, max_bytes=client.settings.max_response_bytes, truncate=True, close=True)
            finally:
                try: resp.close()
                except Exception: pass
            if resp.status_code < 400 and body.strip():
                found = {"url": r.url, "status_code": resp.status_code, "body": body, "truncated": truncated}
                break
            errors.append({"url": c, "status_code": resp.status_code})
        except Exception as exc:  # noqa: BLE001
            errors.append({"url": c, "error": str(exc)})
    issues=[]; recs=[]
    if not found:
        issues.append(make_issue("medium","Sitemap not found","No sitemap.xml/sitemap_index.xml found at common locations.","Provide a sitemap.xml and reference it in robots.txt."))
        recs.append({"severity":"medium","priority":"medium","module":"sitemap","recommendation":"Publish a sitemap.xml at a standard location and reference it in robots.txt."})
        return {"url":target.url,"sitemap_found":False,"candidates":candidates,"errors":errors,"urls":[],"url_count":0,"sitemap_type":None,"score":50,"criteria":["Sitemap discovery","XML structure","URL entries"],"issues":issues,"recommendations":normalize_recommendations(recs),"limitations":["Only common sitemap locations are checked.","Does not crawl all nested sitemap indexes beyond basic parsing."]}
    body = found["body"]
    urls=[]; sitemap_type="unknown"; parse_error=None
    try:
        root = ET.fromstring(body)
        name = _local_name(root.tag)
        if name == "urlset":
            sitemap_type="urlset"
            for loc in root.iter():
                if _local_name(loc.tag) == "loc" and loc.text: urls.append(loc.text.strip())
        elif name == "sitemapindex":
            sitemap_type="sitemapindex"
            for loc in root.iter():
                if _local_name(loc.tag) == "loc" and loc.text: urls.append(loc.text.strip())
        else:
            sitemap_type=name
    except Exception as exc:  # noqa: BLE001
        parse_error=str(exc)
        issues.append(make_issue("medium","Sitemap XML parse error",f"Could not parse sitemap XML: {exc}","Ensure sitemap is well-formed XML."))
        recs.append({"severity":"medium","priority":"medium","module":"sitemap","recommendation":"Fix sitemap XML structure and validate it."})
    seen=set(); uniq=[]
    for u in urls:
        if u in seen: continue
        seen.add(u); uniq.append(u)
    score=100
    if parse_error: score -= 40
    if found and not uniq and not parse_error:
        score -= 20
        issues.append(make_issue("low","Sitemap has no URLs","Sitemap parsed but no <loc> entries were found.","Add URL entries to the sitemap."))
    return {"url":target.url,"sitemap_found":True,"sitemap_url":found["url"],"status_code":found["status_code"],"sitemap_type":sitemap_type,"urls":uniq[:200],"url_count":len(uniq),"truncated":found["truncated"],"parse_error":parse_error,"score":clamp_score(score),"criteria":["Sitemap discovery","XML parseability","URL entries presence"],"issues":issues,"recommendations":normalize_recommendations(recs),"limitations":["Only common sitemap locations checked.","Nested sitemap indexes are not fully crawled; only parsed at top level."]}
