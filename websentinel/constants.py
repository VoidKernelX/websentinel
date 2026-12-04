"""Application-wide constants."""

from __future__ import annotations

from websentinel import __app_name__, __url__, __version__

APP_NAME = __app_name__
VERSION = __version__
PROJECT_URL = __url__
USER_AGENT = (
    f"WebSentinel/{VERSION} "
    f"(+{PROJECT_URL}; authorized web security diagnostics)"
)
SCHEMA_VERSION = 2

AUTHORIZATION_NOTICE = (
    "WebSentinel performs non-intrusive, read-only HTTP/TLS/DNS checks. "
    "Use it only on websites you own or have explicit written permission to test. "
    "Scanning third-party systems without authorization may violate laws and terms of service. "
    "This tool does not exploit vulnerabilities, brute force credentials, bypass "
    "authentication, scan ports, or perform denial-of-service attacks."
)

DISCLAIMER = (
    "Results are based on publicly observable information at the time of the scan and "
    "may be incomplete or change over time. This report is not a security certification "
    "and does not replace a manual penetration test performed under a formal engagement."
)

#: Hard safety ceilings. User settings can lower but never exceed these values.
MAX_TIMEOUT = 120
MAX_REQUESTS = 2000
MAX_REDIRECTS = 20
MAX_RESPONSE_BYTES = 20_000_000
MAX_PAGES = 50
MAX_LINKS = 500
MAX_DELAY = 10.0
MAX_BATCH_TARGETS = 200
MAX_CONCURRENCY = 10
MAX_WATCH_INTERVAL = 3600

#: Module identifiers used in results and reports.
MODULES = (
    "scan", "intelligence", "headers", "ssl", "dns", "tech", "performance",
    "seo", "cookies", "privacy", "accessibility", "links", "sitemap", "robots", "api",
)

MODULE_LABELS = {
    "scan": "Website Scanner",
    "intelligence": "Website Intelligence",
    "headers": "Security Headers",
    "ssl": "SSL/TLS Analyzer",
    "dns": "DNS Intelligence",
    "tech": "Technology Fingerprint",
    "performance": "Web Performance",
    "seo": "SEO Analyzer",
    "cookies": "Cookie Analyzer",
    "privacy": "Privacy Analyzer",
    "accessibility": "Accessibility Analyzer",
    "links": "Broken Links",
    "sitemap": "Sitemap Analyzer",
    "robots": "Robots Analyzer",
    "api": "API Inspector",
    "full": "Full Diagnostic",
}

MODULE_ALIASES = {
    "website-intelligence": "intelligence",
    "intel": "intelligence",
    "security": "headers",
    "security-headers": "headers",
    "tls": "ssl",
    "perf": "performance",
    "a11y": "accessibility",
    "broken-links": "links",
    "sitemap-analyzer": "sitemap",
    "robots-analyzer": "robots",
    "api-inspector": "api",
}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

TLS_MIN_VERSION = "TLSv1.2"
DEFAULT_HTTPS_PORT = 443
DEFAULT_HTTP_PORT = 80

SCORE_CATEGORIES = ("security", "performance", "seo", "privacy", "accessibility")
