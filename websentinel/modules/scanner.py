"""Website availability scanner."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from websentinel.core.errors import WebSentinelError
from websentinel.core.http import SafeHttpClient
from websentinel.utils.validators import normalize_target

_HTTP_VERSIONS = {9: "HTTP/0.9", 10: "HTTP/1.0", 11: "HTTP/1.1", 20: "HTTP/2"}


def _http_version(response: Any) -> str | None:
    raw = getattr(response, "raw", None)
    version = getattr(raw, "version", None)
    return _HTTP_VERSIONS.get(version, f"HTTP/{version}" if version else None)


def _probe(url: str, client: SafeHttpClient) -> dict[str, Any]:
    try:
        result = client.get(url)
        response = result.response
        try:
            return {
                "url": url,
                "reachable": True,
                "status_code": response.status_code,
                "reason": response.reason,
                "final_url": result.url,
                "elapsed_ms": round(result.response_ms, 2),
                "redirected": bool(result.redirects),
                "blocked_redirect": result.blocked_redirect,
                "blocked_reason": result.blocked_reason,
                "error": None,
            }
        finally:
            response.close()
    except WebSentinelError as exc:
        return {
            "url": url,
            "reachable": False,
            "status_code": None,
            "reason": None,
            "final_url": None,
            "elapsed_ms": None,
            "redirected": False,
            "blocked_redirect": None,
            "blocked_reason": None,
            "error": str(exc),
        }


def _scheme_probes(url: str, client: SafeHttpClient) -> list[dict[str, Any]]:
    target = normalize_target(url)
    host = f"[{target.hostname}]" if ":" in target.hostname else target.hostname
    default_port = 443 if target.scheme == "https" else 80
    port = "" if target.port == default_port else f":{target.port}"
    base = f"{host}{port}"
    probes: list[dict[str, Any]] = []
    for scheme in ("http", "https"):
        probe = _probe(f"{scheme}://{base}/", client)
        probes.append(probe)
        if client.remaining_requests <= 0:
            break
    return probes


def scan_website(
    url: str,
    client: SafeHttpClient,
    *,
    probe_schemes: bool = True,
) -> dict[str, Any]:
    """Check availability, response time, redirects and server headers."""

    result = client.get(url)
    response = result.response
    try:
        headers = response.headers
        content_length_raw = headers.get("Content-Length")
        try:
            content_length = int(content_length_raw) if content_length_raw else None
        except ValueError:
            content_length = None

        data: dict[str, Any] = {
            "requested_url": normalize_target(url).url,
            "final_url": result.url,
            "reachable": True,
            "ok": 200 <= response.status_code < 400,
            "status_code": response.status_code,
            "reason": response.reason,
            "response_ms": round(result.response_ms, 2),
            "elapsed_ms": round(result.elapsed_ms, 2),
            "request_count": result.request_count,
            "http_version": _http_version(response),
            "https": urlsplit(result.url).scheme == "https",
            "redirects": [hop.to_dict() for hop in result.redirects],
            "blocked_redirect": result.blocked_redirect,
            "blocked_reason": result.blocked_reason,
            "server": {
                "server": headers.get("Server"),
                "x_powered_by": headers.get("X-Powered-By"),
                "via": headers.get("Via"),
                "date": headers.get("Date"),
                "cache_control": headers.get("Cache-Control"),
            },
            "content_type": headers.get("Content-Type"),
            "content_length": content_length,
            "content_encoding": headers.get("Content-Encoding"),
            "scheme_probes": [],
            "final_scheme": urlsplit(result.url).scheme,
        }
    finally:
        response.close()

    if probe_schemes:
        try:
            data["scheme_probes"] = _scheme_probes(url, client)
        except WebSentinelError as exc:
            data["scheme_probes"] = [
                {
                    "url": None,
                    "reachable": False,
                    "status_code": None,
                    "reason": None,
                    "final_url": None,
                    "elapsed_ms": None,
                    "redirected": False,
                    "blocked_redirect": None,
                    "blocked_reason": None,
                    "error": str(exc),
                }
            ]
    return data
