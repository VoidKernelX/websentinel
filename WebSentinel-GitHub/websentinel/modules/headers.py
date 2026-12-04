"""HTTP security headers analysis with risk explanations and scoring."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from websentinel.core.http import SafeHttpClient

_HSTS_MIN_AGE = 15_552_000  # 180 days
_ACCEPTABLE_REFERRER = {
    "no-referrer",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
}
_WEAK_REFERRER = {"origin", "no-referrer-when-downgrade"}
_DISCLOSURE_HEADERS = (
    "Server",
    "X-Powered-By",
    "X-AspNet-Version",
    "X-AspNetMvc-Version",
    "X-Generator",
    "X-Drupal-Cache",
    "X-Debug-Token",
    "X-Runtime",
)


def _header_value(headers: Any, name: str) -> str | None:
    value = headers.get(name)
    if value is None:
        return None
    value = value.strip()
    return value or None


def _parse_hsts(value: str | None) -> dict[str, Any]:
    result: dict[str, Any] = {
        "max_age": None,
        "include_subdomains": False,
        "preload": False,
        "valid": False,
    }
    if not value:
        return result
    parts = [part.strip() for part in value.split(";") if part.strip()]
    for part in parts:
        key, _, raw = part.partition("=")
        key = key.strip().lower()
        if key == "max-age":
            try:
                result["max_age"] = int(raw.strip().strip('"'))
                result["valid"] = result["max_age"] >= 0
            except ValueError:
                result["valid"] = False
        elif key == "includesubdomains":
            result["include_subdomains"] = True
        elif key == "preload":
            result["preload"] = True
    return result


def _check(
    identifier: str,
    header: str,
    weight: int,
    severity: str,
    *,
    earned: float,
    value: str | None,
    risk: str,
    recommendation: str,
    status: str | None = None,
    note: str | None = None,
) -> dict[str, Any]:
    if status is None:
        if earned >= weight:
            status = "pass"
        elif earned > 0:
            status = "warn"
        else:
            status = "fail"
    return {
        "id": identifier,
        "header": header,
        "status": status,
        "severity": severity,
        "weight": weight,
        "earned": round(earned, 2),
        "value": value,
        "risk": risk,
        "recommendation": recommendation,
        "note": note,
    }


def _parse_cookies(raw_values: list[str], https: bool) -> list[dict[str, Any]]:
    cookies: list[dict[str, Any]] = []
    for raw in raw_values:
        pieces = [piece.strip() for piece in raw.split(";") if piece.strip()]
        if not pieces:
            continue
        name = pieces[0].split("=", 1)[0].strip() or "(unnamed)"
        attributes: dict[str, str | None] = {}
        for piece in pieces[1:]:
            key, separator, value = piece.partition("=")
            attributes[key.strip().lower()] = value.strip() if separator else None
        secure = "secure" in attributes
        http_only = "httponly" in attributes
        same_site = attributes.get("samesite")
        issues: list[str] = []
        if https and not secure:
            issues.append("Missing Secure flag")
        if not http_only:
            issues.append("Missing HttpOnly flag")
        if not same_site:
            issues.append("Missing SameSite attribute")
        elif str(same_site).strip().lower() == "none" and not secure:
            issues.append("SameSite=None without Secure")
        cookies.append(
            {
                "name": name,
                "secure": secure,
                "http_only": http_only,
                "same_site": same_site,
                "issues": issues,
            }
        )
    return cookies


def analyze_headers(url: str, client: SafeHttpClient) -> dict[str, Any]:
    """Inspect security headers, cookies and information disclosure."""

    result = client.get(url)
    response = result.response
    try:
        headers = response.headers
        final_scheme = urlsplit(result.url).scheme
        is_https = final_scheme == "https"
        checks: list[dict[str, Any]] = []

        # 1. Transport ------------------------------------------------------
        checks.append(
            _check(
                "https",
                "HTTPS",
                20,
                "high",
                earned=20 if is_https else 0,
                value=result.url if is_https else None,
                risk=(
                    "Traffic sent over plain HTTP can be read or modified by anyone "
                    "on the network path, including credentials and session cookies."
                ),
                recommendation=(
                    "Serve the site exclusively over HTTPS and redirect all HTTP "
                    "requests to the HTTPS origin."
                ),
            )
        )

        # 2. HSTS -----------------------------------------------------------
        hsts_value = _header_value(headers, "Strict-Transport-Security")
        hsts = _parse_hsts(hsts_value)
        if not is_https:
            hsts_earned = 0.0
            hsts_note = "HSTS is only effective when the site is served over HTTPS."
        elif hsts_value is None:
            hsts_earned = 0.0
            hsts_note = None
        elif not hsts["valid"] or hsts["max_age"] is None:
            hsts_earned = 2.5
            hsts_note = "The max-age directive is missing or invalid."
        elif hsts["max_age"] >= _HSTS_MIN_AGE:
            hsts_earned = 10.0
            hsts_note = None
        else:
            hsts_earned = 5.0
            hsts_note = "max-age is below the recommended 180 days."
        checks.append(
            _check(
                "hsts",
                "Strict-Transport-Security",
                10,
                "high",
                earned=hsts_earned,
                value=hsts_value,
                risk=(
                    "Without HSTS, browsers may still attempt HTTP first and expose "
                    "users to SSL-stripping and downgrade attacks."
                ),
                recommendation=(
                    "Send Strict-Transport-Security with max-age of at least 15552000 "
                    "seconds; add includeSubDomains once every subdomain supports HTTPS."
                ),
                note=hsts_note,
            )
        )

        # 3. CSP ------------------------------------------------------------
        csp = _header_value(headers, "Content-Security-Policy")
        csp_ro = _header_value(headers, "Content-Security-Policy-Report-Only")
        csp_note = None
        if csp:
            lowered = csp.lower()
            weak_markers = [token for token in ("unsafe-inline", "unsafe-eval") if token in lowered]
            if weak_markers:
                csp_earned = 9.0
                csp_note = "Policy contains " + ", ".join(weak_markers) + "."
            else:
                csp_earned = 15.0
        elif csp_ro:
            csp_earned = 5.0
            csp_note = "Only a report-only policy is present; it does not block content."
        else:
            csp_earned = 0.0
            csp_note = None
        checks.append(
            _check(
                "csp",
                "Content-Security-Policy",
                15,
                "high",
                earned=csp_earned,
                value=csp or csp_ro,
                risk=(
                    "A missing Content-Security-Policy removes a key defense-in-depth "
                    "control against cross-site scripting and content injection."
                ),
                recommendation=(
                    "Deploy a restrictive Content-Security-Policy (nonce or hash based, "
                    "avoiding unsafe-inline and unsafe-eval) after testing in report-only mode."
                ),
                note=csp_note,
            )
        )

        # 4. Clickjacking ---------------------------------------------------
        xfo = _header_value(headers, "X-Frame-Options")
        frame_ancestors = bool(csp and "frame-ancestors" in csp.lower())
        xfo_note = None
        if xfo and xfo.strip().lower() in {"deny", "sameorigin"}:
            xfo_earned = 10.0
        elif frame_ancestors:
            xfo_earned = 10.0
            xfo_note = "Framing is restricted by CSP frame-ancestors."
        elif xfo:
            xfo_earned = 4.0
            xfo_note = "The header uses a deprecated or invalid value."
        else:
            xfo_earned = 0.0
        checks.append(
            _check(
                "x-frame-options",
                "X-Frame-Options",
                10,
                "medium",
                earned=xfo_earned,
                value=xfo,
                risk=(
                    "Without framing restrictions, the site can be embedded in a "
                    "malicious page to trick users into unintended clicks (clickjacking)."
                ),
                recommendation=(
                    "Send X-Frame-Options: DENY or SAMEORIGIN, or enforce CSP "
                    "frame-ancestors."
                ),
                note=xfo_note,
            )
        )

        # 5. MIME sniffing --------------------------------------------------
        xcto = _header_value(headers, "X-Content-Type-Options")
        xcto_earned = 10.0 if xcto and xcto.strip().lower() == "nosniff" else 0.0
        checks.append(
            _check(
                "x-content-type-options",
                "X-Content-Type-Options",
                10,
                "medium",
                earned=xcto_earned,
                value=xcto,
                risk=(
                    "Browsers may guess a response's type and execute data that was "
                    "not intended to be executable (MIME confusion)."
                ),
                recommendation="Send X-Content-Type-Options: nosniff.",
            )
        )

        # 6. Referrer -------------------------------------------------------
        referrer = _header_value(headers, "Referrer-Policy")
        referrer_note = None
        if referrer and referrer.strip().lower() in _ACCEPTABLE_REFERRER:
            referrer_earned = 5.0
        elif referrer and referrer.strip().lower() in _WEAK_REFERRER:
            referrer_earned = 2.5
            referrer_note = "The policy leaks full URLs to other origins."
        else:
            referrer_earned = 0.0
        checks.append(
            _check(
                "referrer-policy",
                "Referrer-Policy",
                5,
                "low",
                earned=referrer_earned,
                value=referrer,
                risk=(
                    "URLs, including tokens or internal paths, can leak to third "
                    "parties through the Referer header."
                ),
                recommendation=(
                    "Use Referrer-Policy: strict-origin-when-cross-origin, "
                    "same-origin or no-referrer."
                ),
                note=referrer_note,
            )
        )

        # 7. Permissions / feature policy ----------------------------------
        permissions = _header_value(headers, "Permissions-Policy")
        feature_policy = _header_value(headers, "Feature-Policy")
        permissions_note = None
        if permissions:
            permissions_earned = 5.0
        elif feature_policy:
            permissions_earned = 2.5
            permissions_note = "Feature-Policy is deprecated; use Permissions-Policy."
        else:
            permissions_earned = 0.0
        checks.append(
            _check(
                "permissions-policy",
                "Permissions-Policy",
                5,
                "low",
                earned=permissions_earned,
                value=permissions or feature_policy,
                risk=(
                    "Powerful browser features (camera, microphone, geolocation) remain "
                    "available to embedded content if not restricted."
                ),
                recommendation=(
                    "Send a Permissions-Policy that explicitly disables features the "
                    "site does not use."
                ),
                note=permissions_note,
            )
        )

        # 8. Cross-origin isolation ----------------------------------------
        isolation_rules = (
            ("Cross-Origin-Opener-Policy", "coop", 5, "medium"),
            ("Cross-Origin-Resource-Policy", "corp", 5, "low"),
            ("Cross-Origin-Embedder-Policy", "coep", 5, "low"),
        )
        for header_name, identifier, weight, severity in isolation_rules:
            value = _header_value(headers, header_name)
            isolation_note = None
            if value:
                earned = float(weight)
                if header_name == "Cross-Origin-Opener-Policy" and value.lower() == "unsafe-none":
                    earned = weight / 2
                    isolation_note = "unsafe-none provides no isolation."
                elif header_name == "Cross-Origin-Embedder-Policy" and value.lower() == "unsafe-none":
                    earned = weight / 2
                    isolation_note = "unsafe-none provides no isolation."
            else:
                earned = 0.0
            checks.append(
                _check(
                    identifier,
                    header_name,
                    weight,
                    severity,
                    earned=earned,
                    value=value,
                    risk=(
                        "Missing cross-origin isolation headers can expose the site to "
                        "cross-window attacks or unwanted resource embedding."
                    ),
                    recommendation=f"Evaluate and send an appropriate {header_name} value.",
                    note=isolation_note,
                )
            )

        # 9. Cookies --------------------------------------------------------
        try:
            raw_cookies = response.raw.headers.getlist("Set-Cookie")
        except AttributeError:  # pragma: no cover - non-standard response providers
            raw_cookies = (
                [response.headers.get("Set-Cookie")] if response.headers.get("Set-Cookie") else []
            )
        cookies = _parse_cookies([c for c in raw_cookies if c], is_https)
        if not cookies:
            cookie_earned = 10.0
            cookie_status = "pass"
            cookie_note = "No cookies were set on this response."
        else:
            violations = sum(len(cookie["issues"]) for cookie in cookies)
            possible = len(cookies) * 3
            cookie_earned = round(10.0 * max(0.0, 1 - violations / possible), 2)
            cookie_status = None
            cookie_note = (
                f"{len(cookies)} cookie(s) analysed; {violations} flag issue(s) found."
            )
        checks.append(
            _check(
                "cookies",
                "Set-Cookie flags",
                10,
                "medium",
                earned=cookie_earned,
                value=f"{len(cookies)} cookie(s)" if cookies else None,
                risk=(
                    "Cookies without Secure, HttpOnly and SameSite flags can be "
                    "intercepted, read by scripts, or sent in cross-site requests."
                ),
                recommendation=(
                    "Set Secure, HttpOnly and SameSite (Lax or Strict) on session "
                    "and authentication cookies."
                ),
                status=cookie_status,
                note=cookie_note,
            )
        )

        # 10. Information disclosure (not scored) ---------------------------
        disclosure: list[dict[str, Any]] = []
        for header_name in _DISCLOSURE_HEADERS:
            value = _header_value(headers, header_name)
            if value:
                disclosure.append(
                    {
                        "header": header_name,
                        "value": value,
                        "severity": "low" if header_name != "Server" else "info",
                        "risk": (
                            "Version and product details help attackers match known "
                            "vulnerabilities to this deployment."
                        ),
                        "recommendation": (
                            "Remove unnecessary product/version headers at the server "
                            "or reverse-proxy layer."
                        ),
                    }
                )

        score = int(round(sum(check["earned"] for check in checks)))
        score = max(0, min(100, score))
        grade = _grade_for(score)
        present = sum(1 for check in checks if check["status"] == "pass")
        missing = sum(1 for check in checks if check["status"] == "fail")

        return {
            "url": result.url,
            "requested_url": url,
            "status_code": response.status_code,
            "https": is_https,
            "headers": [[name, value] for name, value in response.headers.items()],
            "checks": checks,
            "cookies": cookies,
            "disclosure": disclosure,
            "score": score,
            "grade": grade,
            "present": present,
            "missing": missing,
            "warnings": sum(1 for check in checks if check["status"] == "warn"),
            "redirected": bool(result.redirects),
            "blocked_redirect": result.blocked_redirect,
        }
    finally:
        response.close()


def _grade_for(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 50:
        return "D"
    return "F"
