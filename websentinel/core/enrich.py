"""Normalize module outputs to the standard WebSentinel result shape."""

from __future__ import annotations

from typing import Any

from websentinel.modules._base import normalize_recommendations


_DEFAULT_LIMITATIONS = {
    "scan": ["Passive HTTP checks only; no exploitation or authentication bypass.", "Results reflect the observed response at scan time."],
    "ssl": ["TLS inspection is passive and based on the negotiated connection.", "Does not perform vulnerability exploitation or full cipher-suite auditing."],
    "headers": ["Header analysis is based on the observed response headers.", "A missing header is not always a confirmed vulnerability; context matters."],
    "dns": ["DNS results depend on the configured resolver and public DNS state.", "Does not perform zone transfer or intrusive DNS attacks."],
    "tech": ["Passive fingerprinting only; versions and technologies may be hidden or misidentified.", "Confidence levels indicate evidence strength, not certainty."],
    "links": ["Bounded crawl/check; not all site links may be discovered.", "External link checking is opt-in and subject to safety limits."],
    "intelligence": ["Public information only; RDAP/metadata may be incomplete."],
    "performance": ["Passive initial-response analysis only; no real browser rendering."],
    "seo": ["Basic HTML checks only; not a complete SEO audit."],
    "cookies": ["Only cookies set in observed HTTP responses are analyzed."],
    "privacy": ["Heuristic indicator detection; not legal compliance assessment."],
    "accessibility": ["Basic passive checks; not a full WCAG audit."],
    "sitemap": ["Only common sitemap locations and top-level parsing are checked."],
    "robots": ["Only /robots.txt is parsed; crawler behavior may vary."],
    "api": ["Only GET inspection of provided endpoint; no auth/fuzzing/mutation."],
}

_CRITERIA = {
    "scan": ["Availability", "HTTP status", "Redirect behavior", "Server response metadata"],
    "ssl": ["Certificate validity", "Hostname match", "Expiration", "TLS protocol/cipher"],
    "headers": ["HTTPS/HSTS", "CSP/framing", "MIME/referrer/permissions", "Cookie flags", "Information disclosure"],
    "dns": ["A/AAAA/MX/NS/TXT/CNAME presence", "Lookup errors", "Private address exposure"],
    "tech": ["HTTP headers", "Cookies", "HTML/asset markers", "Confidence classification"],
    "links": ["Link discovery", "HTTP status classification", "Internal/external scope", "Safety limits"],
}


def _normalize_issue(issue: Any, module: str) -> dict[str, Any] | None:
    if not isinstance(issue, dict):
        return None
    sev = str(issue.get("severity", "info"))
    title = str(issue.get("title") or issue.get("message") or issue.get("recommendation") or "Issue")
    detail = str(issue.get("detail") or issue.get("risk") or issue.get("message") or title)
    rec = str(issue.get("recommendation") or issue.get("fix") or "Review and remediate this finding.")
    priority = str(issue.get("priority") or sev)
    return {"severity": sev, "priority": priority, "title": title, "detail": detail, "recommendation": rec, "module": module}


def enrich_module_data(module: str, data: dict[str, Any]) -> dict[str, Any]:
    out = dict(data)
    if "criteria" not in out:
        out["criteria"] = list(_CRITERIA.get(module, ["Module-specific checks"]))
    if "limitations" not in out:
        out["limitations"] = list(_DEFAULT_LIMITATIONS.get(module, ["Passive analysis only."]))
    recs = out.get("recommendations")
    norm_recs = []
    if isinstance(recs, list):
        for r in recs:
            if isinstance(r, dict):
                item = dict(r)
                item.setdefault("module", module)
                item.setdefault("priority", item.get("severity", "info"))
                norm_recs.append(item)
            elif isinstance(r, str):
                norm_recs.append({"severity": "info", "priority": "info", "module": module, "recommendation": r})
    if not norm_recs and module == "headers":
        for c in out.get("checks", []) or []:
            if isinstance(c, dict) and c.get("status") in {"fail", "warn"}:
                norm_recs.append({"severity": c.get("severity", "medium"), "priority": c.get("severity", "medium"), "module": "headers", "recommendation": str(c.get("recommendation") or "")})
    if not norm_recs:
        for i in out.get("issues", []) or []:
            ni = _normalize_issue(i, module)
            if ni and ni.get("recommendation"):
                norm_recs.append({"severity": ni["severity"], "priority": ni["priority"], "module": module, "recommendation": ni["recommendation"]})
    out["recommendations"] = normalize_recommendations(norm_recs)

    issues = out.get("issues")
    norm_issues = []
    if isinstance(issues, list):
        for i in issues:
            ni = _normalize_issue(i, module)
            if ni:
                norm_issues.append(ni)
    if not norm_issues and module == "headers":
        for c in out.get("checks", []) or []:
            if isinstance(c, dict) and c.get("status") in {"fail", "warn"}:
                norm_issues.append({"severity": c.get("severity", "medium"), "priority": c.get("severity", "medium"), "title": f"Header: {c.get('header')}", "detail": str(c.get("risk") or c.get("note") or "Header check failed/warned."), "recommendation": str(c.get("recommendation") or ""), "module": "headers"})
        for d in out.get("disclosure", []) or []:
            if isinstance(d, dict):
                norm_issues.append({"severity": d.get("severity", "low"), "priority": d.get("severity", "low"), "title": f"Information disclosure: {d.get('header')}", "detail": str(d.get("risk") or ""), "recommendation": str(d.get("recommendation") or ""), "module": "headers"})
    out["issues"] = norm_issues

    if "score" not in out:
        s = 100
        for i in norm_issues:
            sev = i.get("severity")
            s -= {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 1}.get(sev, 2)
        out["score"] = max(0, min(100, s))
    try:
        out["score"] = max(0, min(100, int(round(float(out["score"])))))
    except Exception:
        out["score"] = 0
    return out
