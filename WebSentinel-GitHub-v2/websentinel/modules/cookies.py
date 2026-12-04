"""Cookie security analysis."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from websentinel.core.http import SafeHttpClient
from websentinel.modules._base import clamp_score, make_issue, normalize_recommendations


def _parse_set_cookie(raw: str, https: bool) -> dict[str, Any]:
    parts = [p.strip() for p in raw.split(";") if p.strip()]
    name = parts[0].split("=", 1)[0].strip() if parts else "(unnamed)"
    attrs = {}
    for p in parts[1:]:
        k, sep, v = p.partition("=")
        attrs[k.strip().lower()] = v.strip() if sep else None
    secure = "secure" in attrs
    httponly = "httponly" in attrs
    samesite = attrs.get("samesite")
    issues = []
    if https and not secure:
        issues.append("Missing Secure flag")
    if not httponly:
        issues.append("Missing HttpOnly flag")
    if not samesite:
        issues.append("Missing SameSite attribute")
    elif str(samesite).lower() == "none" and not secure:
        issues.append("SameSite=None without Secure")
    return {"name": name, "secure": secure, "httponly": httponly, "samesite": samesite, "expires": attrs.get("expires"), "max_age": attrs.get("max-age"), "domain": attrs.get("domain"), "path": attrs.get("path"), "issues": issues}


def analyze_cookies(url: str, client: SafeHttpClient) -> dict[str, Any]:
    result = client.get(url)
    response = result.response
    try:
        try:
            raw = response.raw.headers.getlist("Set-Cookie")
        except Exception:
            raw = [response.headers.get("Set-Cookie")] if response.headers.get("Set-Cookie") else []
    finally:
        response.close()
    https = urlsplit(result.url).scheme == "https"
    cookies = [_parse_set_cookie(c, https) for c in raw if c]
    issues = []
    recs = []
    score = 100
    if not cookies:
        return {"url": result.url, "status_code": response.status_code, "cookies": [], "cookie_count": 0, "score": 100, "criteria": ["Secure flag", "HttpOnly flag", "SameSite attribute", "SameSite=None requires Secure"], "issues": [], "recommendations": [{"severity": "info", "priority": "info", "module": "cookies", "recommendation": "No cookies were set by the initial response; verify cookie behavior on authenticated flows separately."}], "limitations": ["Only cookies set by the initial response are analyzed.", "Authenticated or JavaScript-set cookies are not observed."]}
    for c in cookies:
        for i in c["issues"]:
            sev = "medium" if "Secure" in i or "SameSite=None" in i else "low"
            issues.append(make_issue(sev, f"Cookie {c['name']}: {i}", f"Cookie \"{c['name']}\" has configuration issue: {i}.", f"Update cookie \"{c['name']}\" to include appropriate security attributes."))
    total = len(cookies) * 4
    bad = sum(1 for c in cookies for _ in c["issues"])
    score = clamp_score(100 - (bad / max(1, total)) * 100)
    if any("Missing Secure" in i for c in cookies for i in c["issues"]):
        recs.append({"severity": "high", "priority": "high", "module": "cookies", "recommendation": "Set Secure on cookies used over HTTPS."})
    if any("Missing HttpOnly" in i for c in cookies for i in c["issues"]):
        recs.append({"severity": "medium", "priority": "medium", "module": "cookies", "recommendation": "Set HttpOnly on cookies not required by client-side scripts."})
    if any("SameSite" in i for c in cookies for i in c["issues"]):
        recs.append({"severity": "medium", "priority": "medium", "module": "cookies", "recommendation": "Set an explicit SameSite attribute (Lax/Strict/None+Secure as appropriate)."})
    return {"url": result.url, "status_code": response.status_code, "https": https, "cookies": cookies, "cookie_count": len(cookies), "score": score, "criteria": ["Secure flag on HTTPS", "HttpOnly flag", "SameSite attribute", "SameSite=None requires Secure"], "issues": issues, "recommendations": normalize_recommendations(recs), "limitations": ["Only Set-Cookie headers from the initial response are analyzed.", "Cookie purpose/sensitivity cannot be fully inferred passively."]}
