"""Shared fixtures: isolated config directory and a local HTTP test site."""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

import pytest

from websentinel.config import Settings
from websentinel.core.http import SafeHttpClient

HOME_HTML = """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Home</title>
<meta name="generator" content="WordPress 6.4.2">
<script src="/static/jquery-3.7.1.min.js"></script>
</head>
<body>
<a href="/ok">Working link</a>
<a href="/missing">Broken link</a>
<a href="/page2">Second page</a>
<a href="/redirect">Same-site redirect</a>
<a href="/cross">Cross-site redirect</a>
<a href="#fragment">Fragment</a>
<a href="mailto:test@example.com">Email</a>
<a href="http://external.example/outside">External link</a>
</body>
</html>
"""

PAGE2_HTML = """<!doctype html>
<html><body>
<a href="/ok">Working again</a>
<a href="/missing">Broken again</a>
<a href="/deep/page3">Third page</a>
</body></html>
"""

TECH_HTML = """<!doctype html>
<html><head>
<meta name="generator" content="WordPress 6.4.2">
<script src="/assets/jquery-3.7.1.min.js"></script>
</head><body>tech</body></html>
"""

SECURITY_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "geolocation=(), camera=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cross-Origin-Embedder-Policy": "require-corp",
    "Set-Cookie": ["session=abc123; Secure; HttpOnly; SameSite=Lax"],
}


@dataclass
class LocalSite:
    """Handle for the test server and the requests it received."""

    url: str
    httpd: ThreadingHTTPServer
    requests: list[tuple[str, str, dict[str, str]]] = field(default_factory=list)

    def header(self, name: str) -> str | None:
        for _method, _path, headers in reversed(self.requests):
            if name.lower() in headers:
                return headers[name.lower()]
        return None


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A003
        pass

    # -- response helpers ---------------------------------------------------
    def _send(
        self,
        status: int,
        body: bytes = b"",
        *,
        headers: dict[str, Any] | None = None,
        content_type: str = "text/html; charset=utf-8",
    ) -> None:
        headers = dict(headers or {})
        self.send_response_only(status)
        self.send_header("Server", str(headers.pop("Server", "TestServer/1.0")))
        self.send_header("Date", self.date_time_string())
        self.send_header("Content-Type", content_type)
        for key, value in headers.items():
            if isinstance(value, (list, tuple)):
                for item in value:
                    self.send_header(key, str(item))
            else:
                self.send_header(key, str(value))
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD" and body:
            self.wfile.write(body)
        self.close_connection = True

    def _html(self, status: int, text: str, **kwargs: Any) -> None:
        self._send(status, text.encode("utf-8"), **kwargs)

    def _record(self) -> None:
        headers = {key.lower(): value for key, value in self.headers.items()}
        self.server.requests.append((self.command, self.path, headers))  # type: ignore[attr-defined]

    # -- routes -------------------------------------------------------------
    def do_HEAD(self) -> None:  # noqa: N802
        self.do_GET()

    def do_GET(self) -> None:  # noqa: N802
        self._record()
        path = urlsplit(self.path).path

        if path == "/":
            self._html(200, HOME_HTML)
        elif path == "/ok":
            self._html(200, "<html><body>ok</body></html>", headers={"X-Test": "yes"})
        elif path == "/page2":
            self._html(200, PAGE2_HTML)
        elif path == "/deep/page3":
            self._html(200, "<html><body>deep</body></html>")
        elif path == "/missing":
            self._html(404, "<html><body>not found</body></html>")
        elif path == "/redirect":
            self._send(302, headers={"Location": "/ok"})
        elif path == "/cross":
            self._send(302, headers={"Location": "http://example.com/"})
        elif path == "/loop":
            self._send(302, headers={"Location": "/loop"})
        elif path == "/headers":
            self._html(200, "<html><body>headers</body></html>", headers=SECURITY_HEADERS)
        elif path == "/tech":
            self._html(
                200,
                TECH_HTML,
                headers={
                    "Server": "nginx/1.25.3",
                    "X-Powered-By": "PHP/8.2.1",
                    "Set-Cookie": "PHPSESSID=abc; HttpOnly",
                },
            )
        elif path == "/large":
            self._send(200, b"x" * 5000, content_type="text/plain; charset=utf-8")
        elif path == "/json":
            payload = json.dumps({"headers": {k.lower(): v for k, v in self.headers.items()}})
            self._send(200, payload.encode("utf-8"), content_type="application/json")
        else:
            self._html(404, "<html><body>unknown</body></html>")


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    """Keep every test away from the real per-user configuration."""

    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("WEBSENTINEL_HOME", str(home))
    return home


@pytest.fixture
def local_site():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    httpd.daemon_threads = True
    httpd.requests = []  # type: ignore[attr-defined]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    host, port = httpd.server_address[:2]
    site = LocalSite(url=f"http://{host}:{port}", httpd=httpd, requests=httpd.requests)  # type: ignore[arg-type]
    try:
        yield site
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


@pytest.fixture
def settings():
    return Settings(
        timeout=5.0,
        request_delay=0.0,
        max_requests=200,
        max_response_bytes=200_000,
        verify_tls=True,
    )


@pytest.fixture
def client(settings):
    with SafeHttpClient(settings, allow_private=True) as safe_client:
        yield safe_client
