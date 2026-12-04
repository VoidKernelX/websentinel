"""Bounded internal/external link checking.

External verification is opt-in: by default only links on the same site are
requested. Crawling is breadth-first and capped by page and link limits.
"""

from __future__ import annotations

import logging
from collections import deque
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup

from websentinel.core.errors import (
    NetworkError,
    RequestLimitExceeded,
    TargetValidationError,
    UnsafeTargetError,
    WebSentinelError,
)
from websentinel.core.http import SafeHttpClient
from websentinel.utils.formatting import truncate
from websentinel.utils.validators import (
    defragment,
    is_same_site,
    normalize_target,
)

logger = logging.getLogger(__name__)

ProgressCallback = Callable[[str, int, int], None]

_IGNORED_SCHEMES = (
    "mailto:",
    "tel:",
    "sms:",
    "javascript:",
    "data:",
    "file:",
    "ftp:",
    "ftps:",
    "ws:",
    "wss:",
)
_PAGE_EXTENSIONS = {
    "html",
    "htm",
    "xhtml",
    "shtml",
    "php",
    "asp",
    "aspx",
    "jsp",
    "jspx",
    "cgi",
    "pl",
}


def _progress(callback: ProgressCallback | None, phase: str, current: int, total: int) -> None:
    if callback is None:
        return
    try:
        callback(phase, current, total)
    except Exception:  # noqa: BLE001 - UI callbacks must not break analysis
        logger.debug("Progress callback failed", exc_info=True)


def _looks_like_page(url: str) -> bool:
    path = urlsplit(url).path
    last = path.rsplit("/", 1)[-1].lower()
    if "." not in last:
        return True
    extension = last.rsplit(".", 1)[1]
    return extension in _PAGE_EXTENSIONS


def _is_html(content_type: str) -> bool:
    lowered = (content_type or "").lower()
    return not lowered or "html" in lowered or "xml" in lowered


def _classify_status(status_code: int | None) -> str:
    if status_code is None:
        return "error"
    if 200 <= status_code < 300:
        return "ok"
    if 300 <= status_code < 400:
        return "redirect"
    return "broken"


def _anchor_links(soup: BeautifulSoup, base_url: str) -> list[tuple[str, str]]:
    """Return unique (absolute URL, anchor text) pairs from a page."""

    seen: set[str] = set()
    links: list[tuple[str, str]] = []
    for anchor in soup.find_all("a", href=True):
        href = str(anchor.get("href") or "").strip()
        if not href or href.lower().startswith(_IGNORED_SCHEMES):
            continue
        if href.startswith("#"):
            continue
        absolute = urljoin(base_url, href)
        parts = urlsplit(absolute)
        if parts.scheme.lower() not in {"http", "https"} or not parts.netloc:
            continue
        if parts.username is not None or parts.password is not None:
            continue
        absolute = defragment(absolute)
        if not absolute or absolute in seen:
            continue
        seen.add(absolute)
        text = truncate(anchor.get_text(" ", strip=True) or "(no text)", 140)
        links.append((absolute, text))
    return links


def check_links(
    url: str,
    client: SafeHttpClient,
    *,
    settings: Any | None = None,
    check_external: bool | None = None,
    max_pages: int | None = None,
    max_links: int | None = None,
    on_progress: ProgressCallback | None = None,
) -> dict[str, Any]:
    settings = settings or client.settings
    external = (
        bool(settings.check_external_links)
        if check_external is None
        else bool(check_external)
    )
    page_limit = max(1, min(int(max_pages if max_pages is not None else settings.max_pages), 50))
    link_limit = max(1, min(int(max_links if max_links is not None else settings.max_links), 500))
    discovery_limit = min(5000, max(200, link_limit * 5))
    started_requests = client.used_requests

    start_result = client.get(url)
    start_response = start_result.response
    start_status = start_response.status_code
    start_final = start_result.url
    if start_status >= 400:
        start_response.close()
        raise NetworkError(
            f"The starting page returned HTTP {start_status} ({start_response.reason})."
        )
    start_html, start_truncated = client.read_text(
        start_result, max_bytes=settings.max_response_bytes, truncate=True
    )
    start_target = normalize_target(start_result.url)

    pages: list[dict[str, Any]] = []
    page_by_url: dict[str, dict[str, Any]] = {}
    start_norm = defragment(start_result.url)
    pages.append(
        {
            "url": start_norm,
            "final_url": start_final,
            "status_code": start_status,
            "links_found": 0,
            "elapsed_ms": round(start_result.response_ms, 2),
            "truncated": start_truncated,
            "error": None,
        }
    )
    page_by_url[start_norm] = pages[0]
    page_by_url[defragment(url)] = pages[0]

    links: dict[str, dict[str, Any]] = {}
    unsafe_links: dict[str, str] = {}
    discovery_truncated = False

    def register(absolute_url: str, text: str, source_url: str) -> str | None:
        nonlocal discovery_truncated
        if len(links) >= discovery_limit:
            discovery_truncated = True
            return None
        try:
            normalized = normalize_target(absolute_url).url
        except UnsafeTargetError as exc:
            normalized = defragment(absolute_url)
            unsafe_links.setdefault(normalized, str(exc))
        except TargetValidationError:
            return None

        link_host = urlsplit(normalized).hostname or ""
        internal = is_same_site(start_target.hostname, link_host)
        entry = links.get(normalized)
        if entry is None:
            entry = {
                "url": normalized,
                "text": text,
                "internal": internal,
                "source_url": source_url,
                "occurrences": 1,
                "status": None,
                "status_code": None,
                "final_url": None,
                "elapsed_ms": None,
                "error": None,
                "note": None,
            }
            links[normalized] = entry
        else:
            entry["occurrences"] += 1
        return normalized

    def collect(html: str, base_url: str, source_url: str) -> int:
        soup = BeautifulSoup(html, "html.parser")
        found = 0
        for absolute, text in _anchor_links(soup, base_url):
            if register(absolute, text, source_url) is not None:
                found += 1
        return found

    pages[0]["links_found"] = collect(start_html, start_result.url, start_norm)
    _progress(on_progress, "crawl", 1, page_limit)

    visited_pages = {start_norm, defragment(start_final)}
    queue: deque[str] = deque()
    for link_url, entry in links.items():
        if (
            entry["internal"]
            and link_url not in visited_pages
            and link_url not in unsafe_links
            and _looks_like_page(link_url)
        ):
            queue.append(link_url)
            visited_pages.add(link_url)

    crawl_stopped = False
    while queue and len(pages) < page_limit:
        page_url = queue.popleft()
        try:
            page_result = client.get(page_url)
        except RequestLimitExceeded as exc:
            crawl_stopped = True
            logger.info("Crawl stopped by request limit: %s", exc)
            break
        except WebSentinelError as exc:
            record = {
                "url": page_url,
                "final_url": None,
                "status_code": None,
                "links_found": 0,
                "elapsed_ms": None,
                "truncated": False,
                "error": str(exc),
            }
            pages.append(record)
            page_by_url[page_url] = record
            continue

        response = page_result.response
        status_code = response.status_code
        content_type = response.headers.get("Content-Type", "")
        page_final = page_result.url
        try:
            if status_code < 400 and _is_html(content_type):
                html, truncated = client.read_text(
                    page_result, max_bytes=settings.max_response_bytes, truncate=True
                )
                links_found = collect(html, page_final, page_url)
            else:
                truncated = False
                links_found = 0
                response.close()
        except WebSentinelError as exc:
            truncated = False
            links_found = 0
            record = {
                "url": page_url,
                "final_url": page_final,
                "status_code": status_code,
                "links_found": 0,
                "elapsed_ms": round(page_result.response_ms, 2),
                "truncated": False,
                "error": str(exc),
            }
            pages.append(record)
            page_by_url[page_url] = record
            continue

        record = {
            "url": page_url,
            "final_url": page_final,
            "status_code": status_code,
            "links_found": links_found,
            "elapsed_ms": round(page_result.response_ms, 2),
            "truncated": truncated,
            "error": None,
        }
        pages.append(record)
        page_by_url[page_url] = record
        page_by_url[defragment(page_final)] = record
        visited_pages.add(defragment(page_final))
        _progress(on_progress, "crawl", len(pages), page_limit)

        for link_url, entry in links.items():
            if (
                entry["internal"]
                and link_url not in visited_pages
                and link_url not in unsafe_links
                and _looks_like_page(link_url)
            ):
                queue.append(link_url)
                visited_pages.add(link_url)

    # -- verification phase -------------------------------------------------
    internal_links = [entry for entry in links.values() if entry["internal"]]
    external_links = [entry for entry in links.values() if not entry["internal"]]
    checkable = internal_links + (external_links if external else [])
    limited = checkable[:link_limit]
    limited_urls = {entry["url"] for entry in limited}
    total_to_check = len(limited)
    checked = 0

    for entry in links.values():
        if entry["url"] in unsafe_links:
            entry["status"] = "blocked"
            entry["error"] = unsafe_links[entry["url"]]
            entry["note"] = "Refused by target safety policy"
            continue
        if not entry["internal"] and not external:
            entry["status"] = "not_checked"
            entry["note"] = "External link checking is disabled"
            continue
        if entry["url"] not in limited_urls:
            entry["status"] = "skipped"
            entry["note"] = f"Maximum link limit ({link_limit}) reached"
            continue

        cached = page_by_url.get(defragment(entry["url"]))
        if cached and cached["status_code"] is not None:
            entry["status"] = _classify_status(cached["status_code"])
            entry["status_code"] = cached["status_code"]
            entry["final_url"] = cached.get("final_url")
            entry["elapsed_ms"] = cached.get("elapsed_ms")
            entry["note"] = "Reused crawl result"
            checked += 1
            _progress(on_progress, "check", checked, total_to_check)
            continue

        try:
            link_result = client.get(
                entry["url"],
                redirect_scope="same-site" if entry["internal"] else "public",
            )
            response = link_result.response
            try:
                entry["status_code"] = response.status_code
                entry["final_url"] = link_result.url
                entry["elapsed_ms"] = round(link_result.response_ms, 2)
                if link_result.blocked_redirect:
                    entry["status"] = "blocked"
                    entry["error"] = (
                        link_result.blocked_reason
                        or f"Redirect to {link_result.blocked_redirect} was not followed"
                    )
                else:
                    entry["status"] = _classify_status(response.status_code)
            finally:
                response.close()
        except RequestLimitExceeded as exc:
            entry["status"] = "skipped"
            entry["error"] = str(exc)
            for remaining in limited:
                if remaining["status"] is None:
                    remaining["status"] = "skipped"
                    remaining["error"] = "Request limit reached"
            break
        except WebSentinelError as exc:
            entry["status"] = "error"
            entry["error"] = str(exc)
        checked += 1
        _progress(on_progress, "check", checked, total_to_check)

    for entry in links.values():
        if entry["status"] is None:
            entry["status"] = "skipped"

    link_list = list(links.values())
    summary = {
        "total_discovered": len(link_list),
        "internal": len(internal_links),
        "external": len(external_links),
        "checkable": len(checkable),
        "checked": sum(
            1
            for entry in link_list
            if entry["status"] in {"ok", "broken", "redirect", "blocked", "error"}
        ),
        "ok": sum(1 for entry in link_list if entry["status"] == "ok"),
        "broken": sum(1 for entry in link_list if entry["status"] == "broken"),
        "redirect": sum(1 for entry in link_list if entry["status"] == "redirect"),
        "blocked": sum(1 for entry in link_list if entry["status"] == "blocked"),
        "errors": sum(1 for entry in link_list if entry["status"] == "error"),
        "skipped": sum(1 for entry in link_list if entry["status"] == "skipped"),
        "not_checked": sum(1 for entry in link_list if entry["status"] == "not_checked"),
        "pages_crawled": len(pages),
        "requests_used": client.used_requests - started_requests,
        "discovery_truncated": discovery_truncated,
        "crawl_stopped_by_limit": crawl_stopped,
        "external_checking_enabled": external,
    }
    return {
        "start_url": normalize_target(url).url,
        "final_url": start_final,
        "status_code": start_status,
        "pages": pages,
        "links": link_list,
        "summary": summary,
        "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
