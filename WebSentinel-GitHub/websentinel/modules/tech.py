"""Passive technology fingerprinting from publicly observable responses.

No probing, forced paths, exploit checks or intrusive requests are performed.
"""

from __future__ import annotations

import re
from typing import Any

from bs4 import BeautifulSoup

from websentinel.core.http import SafeHttpClient
from websentinel.utils.formatting import truncate

_CONFIDENCE_RANK = {"high": 0, "medium": 1, "low": 2}

_HEADER_RULES: tuple[tuple[str, re.Pattern[str], str, str, str], ...] = (
    ("Server", re.compile(r"\bnginx(?:/([\w.\-]+))?", re.I), "Nginx", "Web Server", "high"),
    ("Server", re.compile(r"\bapache(?:/([\w.\-]+))?", re.I), "Apache HTTP Server", "Web Server", "high"),
    ("Server", re.compile(r"microsoft-iis(?:/([\w.\-]+))?", re.I), "Microsoft IIS", "Web Server", "high"),
    ("Server", re.compile(r"\blitespeed\b", re.I), "LiteSpeed", "Web Server", "high"),
    ("Server", re.compile(r"\bopenresty(?:/([\w.\-]+))?", re.I), "OpenResty", "Web Server", "high"),
    ("Server", re.compile(r"\bcaddy\b", re.I), "Caddy", "Web Server", "high"),
    ("Server", re.compile(r"\benvoy\b", re.I), "Envoy", "Proxy", "high"),
    ("Server", re.compile(r"\bgunicorn(?:/([\w.\-]+))?", re.I), "Gunicorn", "WSGI Server", "high"),
    ("Server", re.compile(r"\bwerkzeug(?:/([\w.\-]+))?", re.I), "Werkzeug", "WSGI Server", "high"),
    ("Server", re.compile(r"\buvicorn\b", re.I), "Uvicorn", "ASGI Server", "high"),
    ("Server", re.compile(r"cloudflare", re.I), "Cloudflare", "CDN", "high"),
    ("Server", re.compile(r"amazons3", re.I), "Amazon S3", "Cloud Storage", "high"),
    ("Server", re.compile(r"github\.com", re.I), "GitHub Pages", "Static Hosting", "high"),
    ("Server", re.compile(r"\bjetty(?:\(([\w.\-]+)\))?", re.I), "Eclipse Jetty", "Java Server", "high"),
    ("Server", re.compile(r"\b(?:apache-coyote|tomcat)(?:/([\w.\-]+))?", re.I), "Apache Tomcat", "Java Server", "high"),
    ("X-Powered-By", re.compile(r"\bPHP(?:/([\w.\-]+))?", re.I), "PHP", "Programming Language", "high"),
    ("X-Powered-By", re.compile(r"\bASP\.NET\b", re.I), "ASP.NET", "Web Framework", "high"),
    ("X-Powered-By", re.compile(r"\bExpress\b", re.I), "Express", "Web Framework", "high"),
    ("X-Powered-By", re.compile(r"\bNext\.js\b", re.I), "Next.js", "Web Framework", "high"),
    ("X-Powered-By", re.compile(r"\bServlet(?:/([\w.\-]+))?", re.I), "Java Servlet", "Java Server", "high"),
    ("X-Powered-By", re.compile(r"\bPleskLin\b", re.I), "Plesk", "Control Panel", "high"),
    ("X-AspNet-Version", re.compile(r"([\w.\-]+)"), "ASP.NET", "Web Framework", "high"),
    ("X-AspNetMvc-Version", re.compile(r"([\w.\-]+)"), "ASP.NET MVC", "Web Framework", "high"),
    ("X-Drupal-Cache", re.compile(r"."), "Drupal", "CMS", "high"),
    ("X-Shopify-Stage", re.compile(r"."), "Shopify", "E-commerce", "high"),
    ("X-Nextjs-Cache", re.compile(r"."), "Next.js", "Web Framework", "high"),
    ("X-Varnish", re.compile(r"."), "Varnish Cache", "Cache", "high"),
    ("Cf-Ray", re.compile(r"."), "Cloudflare", "CDN", "high"),
    ("X-Amz-Cf-Id", re.compile(r"."), "Amazon CloudFront", "CDN", "high"),
    ("X-Served-By", re.compile(r"."), "Fastly", "CDN", "medium"),
    ("X-Fastly-Request-Id", re.compile(r"."), "Fastly", "CDN", "high"),
)

_COOKIE_RULES: tuple[tuple[str, str, str, str], ...] = (
    ("phpsessid", "PHP", "Programming Language", "high"),
    ("jsessionid", "Java Servlet", "Java Server", "high"),
    ("asp.net_sessionid", "ASP.NET", "Web Framework", "high"),
    ("laravel_session", "Laravel", "Web Framework", "high"),
    ("xsrf-token", "Laravel", "Web Framework", "medium"),
    ("wordpress_", "WordPress", "CMS", "high"),
    ("wp-settings", "WordPress", "CMS", "medium"),
    ("_shopify_s", "Shopify", "E-commerce", "high"),
    ("connect.sid", "Express Session", "Web Framework", "medium"),
    ("ci_session", "CodeIgniter", "Web Framework", "high"),
    ("csrftoken", "Django", "Web Framework", "medium"),
    ("awsalb", "AWS Application Load Balancer", "Cloud Infrastructure", "high"),
    ("__cf_bm", "Cloudflare", "CDN", "high"),
    ("incap_ses", "Imperva", "WAF", "high"),
    ("visid_incap", "Imperva", "WAF", "high"),
    ("_gh_sess", "GitHub Pages", "Static Hosting", "medium"),
)

_HTML_MARKERS: tuple[tuple[re.Pattern[str], str, str, str], ...] = (
    (re.compile(r"wp-content|wp-includes|wp-json", re.I), "WordPress", "CMS", "high"),
    (re.compile(r"/_next/static/|__NEXT_DATA__", re.I), "Next.js", "Web Framework", "high"),
    (re.compile(r"/_nuxt/|__NUXT__", re.I), "Nuxt", "Web Framework", "high"),
    (re.compile(r"ng-version=[\"']([\w.\-]+)[\"']", re.I), "Angular", "Web Framework", "high"),
    (re.compile(r"\bng-app\b", re.I), "AngularJS", "Web Framework", "medium"),
    (re.compile(r"data-reactroot|react-dom|_reactListening", re.I), "React", "JavaScript Library", "high"),
    (re.compile(r"vue(?:\.min)?\.js|data-v-[0-9a-f]{6,}", re.I), "Vue.js", "JavaScript Library", "medium"),
    (re.compile(r"drupalSettings|sites/default/files", re.I), "Drupal", "CMS", "high"),
    (re.compile(r"/media/system/js/|Joomla!", re.I), "Joomla", "CMS", "medium"),
    (re.compile(r"cdn\.shopify\.com|Shopify\.theme", re.I), "Shopify", "E-commerce", "high"),
    (re.compile(r"static/version[\w.\-]+/frontend|Magento", re.I), "Magento", "E-commerce", "medium"),
    (re.compile(r"woocommerce", re.I), "WooCommerce", "E-commerce", "high"),
    (re.compile(r"elementor", re.I), "Elementor", "Page Builder", "medium"),
    (re.compile(r"cdn\.jsdelivr\.net|cdnjs\.cloudflare\.com", re.I), "Public CDN", "CDN", "low"),
    (re.compile(r"googletagmanager\.com/gtm\.js", re.I), "Google Tag Manager", "Analytics", "high"),
    (re.compile(r"google-analytics\.com/analytics\.js|gtag/js\?id=", re.I), "Google Analytics", "Analytics", "high"),
    (re.compile(r"connect\.facebook\.net/.+/fbevents\.js", re.I), "Meta Pixel", "Analytics", "high"),
    (re.compile(r"static\.hotjar\.com", re.I), "Hotjar", "Analytics", "high"),
    (re.compile(r"gatsby-", re.I), "Gatsby", "Static Site Generator", "medium"),
    (re.compile(r"astro-island", re.I), "Astro", "Static Site Generator", "high"),
    (re.compile(r"hx-(?:get|post|boost)=|htmx(?:\.min)?\.js", re.I), "htmx", "JavaScript Library", "medium"),
    (re.compile(r"x-data=|alpinejs", re.I), "Alpine.js", "JavaScript Library", "medium"),
    (re.compile(r"google\.com/recaptcha|gstatic\.com/recaptcha", re.I), "Google reCAPTCHA", "Security", "high"),
)

_ASSET_RULES: tuple[tuple[re.Pattern[str], str, str], ...] = (
    (re.compile(r"jquery[.\-]([\d.]+)(?:\.min)?\.js", re.I), "jQuery", "JavaScript Library"),
    (re.compile(r"bootstrap[.\-]([\d.]+)(?:\.min)?\.(?:css|js)", re.I), "Bootstrap", "CSS Framework"),
    (re.compile(r"@angular/core@([\d.]+)", re.I), "Angular", "Web Framework"),
    (re.compile(r"react(?:-dom)?@([\d.]+)", re.I), "React", "JavaScript Library"),
    (re.compile(r"vue@([\d.]+)", re.I), "Vue.js", "JavaScript Library"),
    (re.compile(r"font-awesome(?:/([\d.]+))?", re.I), "Font Awesome", "UI Library"),
)


def _add(
    found: dict[str, dict[str, Any]],
    name: str,
    category: str,
    confidence: str,
    evidence: str,
    version: str | None = None,
) -> None:
    key = name.casefold()
    entry = found.get(key)
    if entry is None:
        found[key] = {
            "name": name,
            "category": category,
            "confidence": confidence,
            "version": version,
            "evidence": [truncate(evidence, 220)],
        }
        return
    if evidence and truncate(evidence, 220) not in entry["evidence"]:
        entry["evidence"].append(truncate(evidence, 220))
    if _CONFIDENCE_RANK.get(confidence, 9) < _CONFIDENCE_RANK.get(
        entry["confidence"], 9
    ):
        entry["confidence"] = confidence
    if version and not entry.get("version"):
        entry["version"] = version


def _extract_generator(soup: BeautifulSoup, found: dict[str, dict[str, Any]]) -> None:
    for meta in soup.find_all("meta", attrs={"name": re.compile(r"^generator$", re.I)}):
        content = (meta.get("content") or "").strip()
        if not content:
            continue
        lowered = content.lower()
        version_match = re.search(r"([\d]+(?:\.[\d]+)+)", content)
        version = version_match.group(1) if version_match else None
        known = (
            ("wordpress", "WordPress", "CMS"),
            ("drupal", "Drupal", "CMS"),
            ("joomla", "Joomla", "CMS"),
            ("hugo", "Hugo", "Static Site Generator"),
            ("jekyll", "Jekyll", "Static Site Generator"),
            ("gatsby", "Gatsby", "Static Site Generator"),
            ("next.js", "Next.js", "Web Framework"),
            ("nuxt", "Nuxt", "Web Framework"),
            ("astro", "Astro", "Static Site Generator"),
            ("ghost", "Ghost", "CMS"),
            ("typo3", "TYPO3", "CMS"),
            ("shopify", "Shopify", "E-commerce"),
        )
        for token, name, category in known:
            if token in lowered:
                _add(found, name, category, "high", f"Meta generator: {content}", version)
                break
        else:
            generic = content.split("(")[0].strip() or content
            _add(
                found,
                truncate(generic, 60),
                "CMS / Generator",
                "medium",
                f"Meta generator: {content}",
                version,
            )


def _scan_markup(html: str, soup: BeautifulSoup, found: dict[str, dict[str, Any]]) -> None:
    _extract_generator(soup, found)

    for pattern, name, category, confidence in _HTML_MARKERS:
        match = pattern.search(html)
        if match:
            version = None
            if match.lastindex:
                candidate = match.group(1)
                if candidate and re.fullmatch(r"[\d.]+", candidate):
                    version = candidate
            _add(
                found,
                name,
                category,
                confidence,
                f"HTML marker: {match.group(0)[:120]}",
                version,
            )

    for element in soup.find_all(["script", "link"]):
        asset_url = element.get("src") or element.get("href") or ""
        if not asset_url:
            continue
        for pattern, name, category in _ASSET_RULES:
            match = pattern.search(asset_url)
            if match:
                version = match.group(1) if match.lastindex else None
                _add(
                    found,
                    name,
                    category,
                    "high" if version else "medium",
                    f"Asset URL: {asset_url[:180]}",
                    version,
                )

    wp_version = re.search(
        r"wp-includes/[^\"'?]+\?ver=([\d.]+)", html, re.I
    )
    if wp_version:
        _add(
            found,
            "WordPress",
            "CMS",
            "high",
            f"WordPress asset version: {wp_version.group(1)}",
            wp_version.group(1),
        )


def detect_technologies(url: str, client: SafeHttpClient) -> dict[str, Any]:
    result = client.get(url)
    response = result.response
    headers = response.headers
    status_code = response.status_code
    try:
        try:
            raw_cookies = response.raw.headers.getlist("Set-Cookie")
        except AttributeError:  # pragma: no cover
            raw_cookies = (
                [headers.get("Set-Cookie")] if headers.get("Set-Cookie") else []
            )
        html, truncated = client.read_text(
            result, max_bytes=client.settings.max_response_bytes, truncate=True
        )
    finally:
        response.close()

    soup = BeautifulSoup(html, "html.parser")
    found: dict[str, dict[str, Any]] = {}

    for header_name, pattern, name, category, confidence in _HEADER_RULES:
        value = headers.get(header_name)
        if not value:
            continue
        match = pattern.search(value)
        if not match:
            continue
        version = None
        if match.lastindex:
            candidate = match.group(1)
            if candidate:
                version = candidate
        _add(found, name, category, confidence, f"{header_name}: {value}", version)

    via = headers.get("Via")
    if via:
        if "cloudfront" in via.lower():
            _add(found, "Amazon CloudFront", "CDN", "high", f"Via: {via}")
        if "varnish" in via.lower():
            _add(found, "Varnish Cache", "Cache", "high", f"Via: {via}")
        if "squid" in via.lower():
            _add(found, "Squid", "Proxy", "medium", f"Via: {via}")

    for cookie in raw_cookies:
        if not cookie:
            continue
        cookie_name = cookie.split("=", 1)[0].strip().lower()
        for token, name, category, confidence in _COOKIE_RULES:
            if cookie_name == token or cookie_name.startswith(token):
                _add(
                    found,
                    name,
                    category,
                    confidence,
                    f"Cookie: {cookie_name}",
                )

    _scan_markup(html, soup, found)

    technologies = sorted(
        found.values(),
        key=lambda item: (
            _CONFIDENCE_RANK.get(item["confidence"], 9),
            item["category"],
            item["name"],
        ),
    )
    return {
        "url": result.url,
        "requested_url": url,
        "status_code": status_code,
        "technologies": technologies,
        "detected_count": len(technologies),
        "server": headers.get("Server"),
        "html_truncated": truncated,
        "blocked_redirect": result.blocked_redirect,
    }
