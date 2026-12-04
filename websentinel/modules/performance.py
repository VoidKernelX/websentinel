"""Passive web performance analysis."""

from __future__ import annotations

from time import perf_counter
from typing import Any
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup

from websentinel.core.http import SafeHttpClient
from websentinel.modules._base import clamp_score, make_issue, normalize_recommendations


def _is_external(base_host: str, url: str) -> bool:
    host = (urlsplit(url).hostname or "").lower()
    b = base_host.lower()
    return bool(host and host != b and host != "www." + b and b != "www." + host)


def analyze_performance(url: str, client: SafeHttpClient) -> dict[str, Any]:
    start = perf_counter()
    result = client.get(url)
    response = result.response
    try:
        body, truncated = client.read_text(result, max_bytes=client.settings.max_response_bytes, truncate=True, close=True)
    finally:
        try:
            response.close()
        except Exception:
            pass
    total_ms = (perf_counter() - start) * 1000
    soup = BeautifulSoup(body, "html.parser")
    base_host = urlsplit(result.url).hostname or ""
    resources = []
    for tag, attr in [("img", "src"), ("script", "src"), ("link", "href"), ("iframe", "src"), ("source", "src"), ("video", "src"), ("audio", "src")]:
        for el in soup.find_all(tag):
            v = el.get(attr)
            if not v:
                continue
            absu = urljoin(result.url, str(v))
            if absu.startswith("data:"):
                continue
            resources.append({"type": tag, "url": absu, "external": _is_external(base_host, absu)})
    seen = set()
    uniq = []
    for r in resources:
        if r["url"] in seen:
            continue
        seen.add(r["url"])
        uniq.append(r)
    external = [r for r in uniq if r["external"]]
    by_type: dict[str, int] = {}
    for r in uniq:
        by_type[r["type"]] = by_type.get(r["type"], 0) + 1
    size = len(body.encode("utf-8", errors="replace"))
    issues = []
    recs = []
    score = 100
    if result.response_ms > 3000:
        score -= 30
        issues.append(make_issue("high", "Slow response time", f"Response took {result.response_ms:.0f} ms.", "Optimize server response, caching, and backend processing."))
        recs.append({"severity": "high", "priority": "high", "module": "performance", "recommendation": "Reduce initial response time below 3 seconds."})
    elif result.response_ms > 1500:
        score -= 15
        issues.append(make_issue("medium", "Moderate response time", f"Response took {result.response_ms:.0f} ms.", "Investigate caching, compression, and backend latency."))
        recs.append({"severity": "medium", "priority": "medium", "module": "performance", "recommendation": "Improve response time; target under 1.5 seconds where possible."})
    if size > 1_000_000:
        score -= 20
        issues.append(make_issue("medium", "Large HTML response", f"HTML size is {size} bytes.", "Reduce HTML size, inline assets, and unused markup."))
        recs.append({"severity": "medium", "priority": "medium", "module": "performance", "recommendation": "Reduce HTML payload size and defer non-critical content."})
    elif size > 300_000:
        score -= 10
        issues.append(make_issue("low", "HTML could be smaller", f"HTML size is {size} bytes.", "Review template bloat and inline scripts/styles."))
    if len(uniq) > 100:
        score -= 20
        issues.append(make_issue("medium", "Many page resources", f"Found {len(uniq)} referenced resources.", "Reduce resource count, bundle assets, and lazy-load where appropriate."))
        recs.append({"severity": "medium", "priority": "medium", "module": "performance", "recommendation": "Reduce total number of page resources."})
    elif len(uniq) > 50:
        score -= 10
    if len(external) > 20:
        score -= 10
        issues.append(make_issue("low", "Many external resources", f"Found {len(external)} external resources.", "Limit third-party resources and self-host critical assets when possible."))
        recs.append({"severity": "low", "priority": "low", "module": "performance", "recommendation": "Audit external resources for performance and reliability impact."})
    compression = response.headers.get("Content-Encoding")
    if not compression:
        score -= 5
        recs.append({"severity": "low", "priority": "low", "module": "performance", "recommendation": "Enable compression (gzip/brotli) for text responses."})
    cache = response.headers.get("Cache-Control")
    if not cache:
        score -= 5
        recs.append({"severity": "low", "priority": "low", "module": "performance", "recommendation": "Define Cache-Control headers for cacheable resources."})
    return {"url": result.url, "status_code": response.status_code, "response_ms": round(result.response_ms, 2), "total_analysis_ms": round(total_ms, 2), "html_bytes": size, "html_truncated": truncated, "resource_count": len(uniq), "external_resource_count": len(external), "resources_by_type": by_type, "external_resources": [r["url"] for r in external[:50]], "compression": compression, "cache_control": cache, "score": clamp_score(score), "criteria": ["Response time", "HTML payload size", "Resource count", "External resources", "Compression/cache headers presence"], "issues": issues, "recommendations": normalize_recommendations(recs), "limitations": ["Passive analysis based on initial HTML only; does not execute JavaScript or measure real browser rendering.", "Resource sizes/loads are not fully fetched to respect safety limits."]}
