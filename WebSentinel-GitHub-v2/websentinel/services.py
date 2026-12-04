"""Application services shared by the CLI and the interactive menu."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Callable

from websentinel.config import Settings
from websentinel.constants import MODULE_ALIASES
from websentinel.core.http import SafeHttpClient
from websentinel.core.models import ModuleResult
from websentinel.core.runner import run_module
from websentinel.modules.accessibility import analyze_accessibility
from websentinel.modules.api import analyze_api
from websentinel.modules.cookies import analyze_cookies
from websentinel.modules.dns import analyze_dns
from websentinel.modules.headers import analyze_headers
from websentinel.modules.intelligence import analyze_intelligence
from websentinel.modules.links import check_links
from websentinel.modules.performance import analyze_performance
from websentinel.modules.privacy import analyze_privacy
from websentinel.modules.robots import analyze_robots
from websentinel.modules.scanner import scan_website
from websentinel.modules.seo import analyze_seo
from websentinel.modules.sitemap import analyze_sitemap
from websentinel.modules.ssl import analyze_ssl
from websentinel.modules.tech import detect_technologies
from websentinel.report.storage import save_report

logger = logging.getLogger(__name__)

ModuleCallback = Callable[[str, str, int, int], None]

ALL_MODULES = (
    "scan", "intelligence", "headers", "ssl", "dns", "tech", "performance",
    "seo", "cookies", "privacy", "accessibility", "links", "sitemap", "robots", "api",
)


def normalize_module_name(module: str) -> str:
    m = (module or "").strip().lower().replace("_", "-")
    m = MODULE_ALIASES.get(m, m)
    return m


def create_client(settings: Settings, *, max_requests: int | None = None, allow_external_redirects: bool = False) -> SafeHttpClient:
    return SafeHttpClient(settings, max_requests=max_requests, redirect_scope="public" if allow_external_redirects else "same-site")


def run_single(module: str, target: str, settings: Settings, *, probe_schemes: bool = True, check_external: bool | None = None, max_pages: int | None = None, max_links: int | None = None, allow_external_redirects: bool = False, on_progress: Callable[[str, int, int], None] | None = None) -> ModuleResult:
    module = normalize_module_name(module)
    if module == "ssl":
        return run_module("ssl", target, analyze_ssl, target, settings)
    if module == "dns":
        return run_module("dns", target, analyze_dns, target, settings)
    with create_client(settings, allow_external_redirects=allow_external_redirects) as client:
        if module == "scan":
            return run_module("scan", target, scan_website, target, client, probe_schemes=probe_schemes)
        if module == "intelligence":
            return run_module("intelligence", target, analyze_intelligence, target, client)
        if module == "headers":
            return run_module("headers", target, analyze_headers, target, client)
        if module == "tech":
            return run_module("tech", target, detect_technologies, target, client)
        if module == "performance":
            return run_module("performance", target, analyze_performance, target, client)
        if module == "seo":
            return run_module("seo", target, analyze_seo, target, client)
        if module == "cookies":
            return run_module("cookies", target, analyze_cookies, target, client)
        if module == "privacy":
            return run_module("privacy", target, analyze_privacy, target, client)
        if module == "accessibility":
            return run_module("accessibility", target, analyze_accessibility, target, client)
        if module == "links":
            return run_module("links", target, check_links, target, client, settings=settings, check_external=check_external, max_pages=max_pages, max_links=max_links, on_progress=on_progress)
        if module == "sitemap":
            return run_module("sitemap", target, analyze_sitemap, target, client)
        if module == "robots":
            return run_module("robots", target, analyze_robots, target, client)
        if module == "api":
            return run_module("api", target, analyze_api, target, client)
    raise ValueError(f"Unknown module: {module}")


def run_full_scan(target: str, settings: Settings, *, probe_schemes: bool = True, allow_external_redirects: bool = False, on_module: ModuleCallback | None = None, on_link_progress: Callable[[str, int, int], None] | None = None, modules: tuple[str, ...] | None = None) -> list[ModuleResult]:
    modules = modules or ALL_MODULES
    total = len(modules)
    results: list[ModuleResult] = []
    with create_client(settings, allow_external_redirects=allow_external_redirects) as client:
        for index, module in enumerate(modules, start=1):
            if on_module: on_module(module, "start", index, total)
            if module == "scan":
                result = run_module("scan", target, scan_website, target, client, probe_schemes=probe_schemes)
            elif module == "intelligence":
                result = run_module("intelligence", target, analyze_intelligence, target, client)
            elif module == "ssl":
                result = run_module("ssl", target, analyze_ssl, target, settings)
            elif module == "headers":
                result = run_module("headers", target, analyze_headers, target, client)
            elif module == "dns":
                result = run_module("dns", target, analyze_dns, target, settings)
            elif module == "tech":
                result = run_module("tech", target, detect_technologies, target, client)
            elif module == "performance":
                result = run_module("performance", target, analyze_performance, target, client)
            elif module == "seo":
                result = run_module("seo", target, analyze_seo, target, client)
            elif module == "cookies":
                result = run_module("cookies", target, analyze_cookies, target, client)
            elif module == "privacy":
                result = run_module("privacy", target, analyze_privacy, target, client)
            elif module == "accessibility":
                result = run_module("accessibility", target, analyze_accessibility, target, client)
            elif module == "links":
                result = run_module("links", target, check_links, target, client, settings=settings, on_progress=on_link_progress)
            elif module == "sitemap":
                result = run_module("sitemap", target, analyze_sitemap, target, client)
            elif module == "robots":
                result = run_module("robots", target, analyze_robots, target, client)
            elif module == "api":
                result = run_module("api", target, analyze_api, target, client)
            else:
                result = ModuleResult(module=module, target=target, success=False, started_at="", duration_ms=0, error=f"Unknown module: {module}", error_type="ValueError")
            results.append(result)
            logger.info("Module %s: %s (%d ms)", module, "ok" if result.success else result.error, result.duration_ms)
            if on_module: on_module(module, "end", index, total)
    return results


def persist_report(report: dict[str, Any], settings: Settings, *, formats: tuple[str, ...] = ("json", "html"), json_path: str | Path | None = None, html_path: str | Path | None = None, csv_path: str | Path | None = None) -> dict[str, Path]:
    return save_report(report, settings.report_path, formats=formats, json_path=json_path, html_path=html_path, csv_path=csv_path)
