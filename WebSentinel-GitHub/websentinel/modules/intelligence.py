"""Website intelligence: public domain/page/server signals and RDAP."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from websentinel.core.errors import WebSentinelError
from websentinel.core.http import SafeHttpClient
from websentinel.modules._base import clamp_score, make_issue, normalize_recommendations
from websentinel.utils.validators import normalize_domain, normalize_target


def _rdap_lookup(domain: str, client: SafeHttpClient) -> dict[str, Any]:
    url = f"https://rdap.org/domain/{domain}"
    try:
        result = client.get(url, follow_redirects=True, redirect_scope="public")
        response = result.response
        try:
            content_type = (response.headers.get("Content-Type") or "").lower()
            body, _ = client.read_text(result, max_bytes=500_000, truncate=True, close=True)
        except Exception:
            response.close()
            raise
        if response.status_code >= 400:
            return {"available": False, "status_code": response.status_code, "error": f"RDAP returned HTTP {response.status_code}"}
        data = None
        if "json" in content_type or body.lstrip().startswith("{"):
            import json
            try:
                data = json.loads(body)
            except Exception:
                data = None
        if not isinstance(data, dict):
            return {"available": False, "status_code": response.status_code, "error": "RDAP response was not JSON"}
        events = []
        for ev in data.get("events") or []:
            if isinstance(ev, dict):
                events.append({"action": ev.get("eventAction"), "date": ev.get("eventDate")})
        nameservers = []
        for ns in data.get("nameservers") or []:
            if isinstance(ns, dict):
                name = ns.get("ldhName") or ns.get("unicodeName")
                if name:
                    nameservers.append(str(name))
        statuses = [str(s) for s in (data.get("status") or []) if s]
        entities = []
        for ent in data.get("entities") or []:
            if isinstance(ent, dict):
                roles = [str(r) for r in (ent.get("roles") or [])]
                handle = ent.get("handle")
                name = None
                vcard = ent.get("vcardArray")
                if isinstance(vcard, list) and len(vcard) == 2 and isinstance(vcard[1], list):
                    for item in vcard[1]:
                        if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                            name = item[3]
                            break
                entities.append({"handle": handle, "roles": roles, "name": name})
        return {"available": True, "status_code": response.status_code, "source": result.url, "handle": data.get("handle"), "ldhName": data.get("ldhName"), "unicodeName": data.get("unicodeName"), "statuses": statuses, "events": events, "nameservers": nameservers, "entities": entities[:20]}
    except WebSentinelError as exc:
        return {"available": False, "error": str(exc)}
    except Exception as exc:  # noqa: BLE001
        return {"available": False, "error": f"RDAP lookup failed: {exc}"}


def analyze_intelligence(url: str, client: SafeHttpClient) -> dict[str, Any]:
    target = normalize_target(url)
    try:
        domain = normalize_domain(target.hostname)
    except Exception:
        domain = target.hostname
    result = client.get(target.url)
    response = result.response
    try:
        headers = response.headers
        body, truncated = client.read_text(result, max_bytes=client.settings.max_response_bytes, truncate=True, close=True)
    finally:
        try:
            response.close()
        except Exception:
            pass

    title = None
    description = None
    try:
        from bs4 import BeautifulSoup
        soup = BeautifulSoup(body, "html.parser")
        t = soup.find("title")
        title = t.get_text(" ", strip=True)[:300] if t else None
        m = soup.find("meta", attrs={"name": lambda v: str(v).lower() == "description"})
        if m and m.get("content"):
            description = str(m.get("content")).strip()[:500]
    except Exception:
        pass

    rdap = _rdap_lookup(domain, client)
    redirects = [h.to_dict() for h in result.redirects]
    issues = []
    recs = []
    if response.status_code >= 400:
        issues.append(make_issue("medium", "HTTP error status", f"Final response returned HTTP {response.status_code}.", "Verify the target URL and server-side availability."))
        recs.append({"severity": "medium", "priority": "medium", "module": "intelligence", "recommendation": "Investigate the non-success HTTP response for the main page."})
    if result.blocked_redirect:
        issues.append(make_issue("low", "Redirect blocked by safety policy", str(result.blocked_reason), "Review redirect target; only allow external redirects for authorized targets."))
    if not rdap.get("available"):
        recs.append({"severity": "info", "priority": "info", "module": "intelligence", "recommendation": "RDAP data was unavailable; verify domain registration through an authorized registrar/source if needed."})

    score = 100
    if response.status_code >= 500:
        score -= 40
    elif response.status_code >= 400:
        score -= 25
    if result.blocked_redirect:
        score -= 5
    score = clamp_score(score)

    return {
        "url": result.url,
        "requested_url": target.url,
        "domain": domain,
        "status_code": response.status_code,
        "reason": response.reason,
        "final_url": result.url,
        "redirects": redirects,
        "blocked_redirect": result.blocked_redirect,
        "blocked_reason": result.blocked_reason,
        "server": {"server": headers.get("Server"), "powered_by": headers.get("X-Powered-By"), "via": headers.get("Via"), "date": headers.get("Date")},
        "page": {"title": title, "meta_description": description, "content_type": headers.get("Content-Type"), "content_length": headers.get("Content-Length"), "truncated": truncated},
        "rdap": rdap,
        "score": score,
        "criteria": ["HTTP response status and reachability", "Redirect chain and safety policy blocks", "Public RDAP/domain metadata availability", "Basic page metadata presence"],
        "issues": issues,
        "recommendations": normalize_recommendations(recs),
        "limitations": ["RDAP data depends on public RDAP endpoints and may be incomplete or rate-limited.", "Page metadata is extracted from the initial HTML response only.", "No intrusive probing or authenticated access is performed."],
    }
