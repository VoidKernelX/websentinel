"""Safe HTTP client.

Design goals:

* every request (including each redirect hop) is validated against the
  public-address policy;
* DNS is re-checked at socket-connection time to reduce rebinding risk;
* requests are paced and capped by a shared budget;
* redirects are followed manually so cross-site destinations can be blocked;
* bodies are read with a hard size limit.
"""

from __future__ import annotations

import logging
import socket
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin

import requests
import urllib3
from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.poolmanager import PoolManager, SSL_KEYWORDS

from websentinel.config import Settings
from websentinel.core.errors import (
    NetworkError,
    TargetValidationError,
    UnsafeTargetError,
)
from websentinel.utils.ratelimit import RateLimiter, RequestBudget
from websentinel.utils.validators import (
    ValidatedTarget,
    is_public_ip,
    is_same_site,
    validate_target,
)

logger = logging.getLogger(__name__)

_DEFAULT_BLOCKSIZE = 16384
_SOCKET_OPTIONS = [(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)]


class _BlockedAddressError(OSError):
    """Raised at connection time when DNS points at a non-public address."""


# ---------------------------------------------------------------------------
# Socket-level public-address guard
# ---------------------------------------------------------------------------


def _open_public_socket(
    host: str,
    port: int,
    timeout: float | None,
    source_address: tuple[str, int] | None,
    socket_options: Any,
    allow_private: bool,
) -> socket.socket:
    infos = socket.getaddrinfo(
        host,
        port,
        family=socket.AF_UNSPEC,
        type=socket.SOCK_STREAM,
        proto=socket.IPPROTO_TCP,
    )
    unique: list[tuple[int, int, int, tuple[Any, ...]]] = []
    seen: set[tuple[int, tuple[Any, ...]]] = set()
    for family, socktype, proto, _canon, sockaddr in infos:
        key = (family, sockaddr)
        if key not in seen:
            seen.add(key)
            unique.append((family, socktype, proto, sockaddr))

    if not unique:
        raise socket.gaierror(f"No addresses found for {host}")

    if not allow_private:
        blocked = sorted(
            {
                str(sockaddr[0])
                for _family, _socktype, _proto, sockaddr in unique
                if not is_public_ip(str(sockaddr[0]))
            }
        )
        if blocked:
            raise _BlockedAddressError(
                f"Refusing to connect to non-public address(es) for {host!r}: "
                + ", ".join(blocked)
            )

    last_error: OSError | None = None
    for family, socktype, proto, sockaddr in unique:
        sock = socket.socket(family, socktype, proto)
        try:
            for option in socket_options or _SOCKET_OPTIONS:
                sock.setsockopt(*option)
            if source_address:
                sock.bind(source_address)
            if timeout is not None:
                sock.settimeout(timeout)
            sock.connect(sockaddr)
            return sock
        except OSError as exc:  # includes socket.timeout
            last_error = exc
            sock.close()
    if last_error is not None:
        raise last_error
    raise OSError(f"Could not connect to {host}:{port}")


def _connection_class(base: type, allow_private: bool) -> type:
    """Build a urllib3 connection class that applies the address guard."""

    class GuardedConnection(base):  # type: ignore[misc, valid-type]
        def _new_conn(self) -> socket.socket:
            host = getattr(self, "_dns_host", None) or self.host
            try:
                return _open_public_socket(
                    host,
                    self.port,
                    self.timeout,
                    self.source_address,
                    self.socket_options,
                    allow_private,
                )
            except socket.gaierror as exc:
                raise urllib3.exceptions.NameResolutionError(
                    self.host, self, exc
                ) from exc
            except socket.timeout as exc:
                raise urllib3.exceptions.ConnectTimeoutError(
                    self,
                    f"Connection to {self.host}:{self.port} timed out "
                    f"(connect timeout={self.timeout})",
                ) from exc
            except OSError as exc:
                raise urllib3.exceptions.NewConnectionError(self, str(exc)) from exc

    GuardedConnection.__name__ = f"Guarded{base.__name__}"
    return GuardedConnection


class _GuardedPoolManager(PoolManager):
    def __init__(self, *, allow_private: bool, **kwargs: Any) -> None:
        self._allow_private = allow_private
        super().__init__(**kwargs)

    def _new_pool(  # type: ignore[override]
        self,
        scheme: str,
        host: str,
        port: int,
        request_context: dict[str, Any] | None = None,
    ) -> HTTPConnectionPool:
        if scheme not in self.pool_classes_by_scheme:
            return super()._new_pool(scheme, host, port, request_context)
        if request_context is None:
            request_context = self.connection_pool_kw.copy()
        else:
            request_context = request_context.copy()
        if request_context.get("blocksize") is None:
            request_context["blocksize"] = _DEFAULT_BLOCKSIZE
        for key in ("scheme", "host", "port"):
            request_context.pop(key, None)
        if scheme == "http":
            for key in SSL_KEYWORDS:
                request_context.pop(key, None)
            base: type = HTTPConnection
            pool_cls: type = HTTPConnectionPool
        else:
            base = HTTPSConnection
            pool_cls = HTTPSConnectionPool
        request_context.pop("connection_class", None)
        pool = pool_cls(host, port, **request_context)
        # urllib3 pools instantiate ``ConnectionCls`` for each socket. Override
        # it on the instance so both HTTP and HTTPS pools use the address guard
        # while keeping normal SNI and certificate verification behaviour.
        pool.ConnectionCls = _connection_class(base, self._allow_private)  # type: ignore[assignment]
        return pool  # type: ignore[return-value]


class GuardedHTTPAdapter(HTTPAdapter):
    """Requests adapter backed by the guarded pool manager."""

    def __init__(self, *, allow_private: bool = False, **kwargs: Any) -> None:
        self._allow_private = allow_private
        super().__init__(**kwargs)

    def init_poolmanager(
        self,
        connections: int,
        maxsize: int,
        block: bool = False,
        **pool_kwargs: Any,
    ) -> None:
        self._pool_connections = connections
        self._pool_maxsize = maxsize
        self._pool_block = block
        self.poolmanager = _GuardedPoolManager(
            allow_private=self._allow_private,
            num_pools=connections,
            maxsize=maxsize,
            block=block,
            **pool_kwargs,
        )


# ---------------------------------------------------------------------------
# Result objects
# ---------------------------------------------------------------------------


@dataclass
class RedirectHop:
    url: str
    status_code: int
    location: str

    def to_dict(self) -> dict[str, Any]:
        return {"url": self.url, "status_code": self.status_code, "location": self.location}


@dataclass
class HttpResult:
    response: requests.Response
    url: str
    redirects: list[RedirectHop] = field(default_factory=list)
    blocked_redirect: str | None = None
    blocked_reason: str | None = None
    elapsed_ms: float = 0.0
    response_ms: float = 0.0
    request_count: int = 1

    @property
    def status_code(self) -> int:
        return self.response.status_code

    def to_meta_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "status_code": self.status_code,
            "redirects": [hop.to_dict() for hop in self.redirects],
            "blocked_redirect": self.blocked_redirect,
            "blocked_reason": self.blocked_reason,
            "elapsed_ms": round(self.elapsed_ms, 2),
            "response_ms": round(self.response_ms, 2),
            "requests": self.request_count,
        }


# ---------------------------------------------------------------------------
# Client
# ---------------------------------------------------------------------------


class SafeHttpClient:
    """A polite, SSRF-resistant HTTP client for WebSentinel modules."""

    def __init__(
        self,
        settings: Settings,
        *,
        allow_private: bool = False,
        max_requests: int | None = None,
        rate_limiter: RateLimiter | None = None,
        redirect_scope: str = "same-site",
    ) -> None:
        if redirect_scope not in {"same-site", "public", "none"}:
            raise ValueError("redirect_scope must be same-site, public or none")
        self.settings = settings
        self.allow_private = allow_private
        self.redirect_scope = redirect_scope
        self.budget = RequestBudget(max_requests or settings.max_requests)
        self.limiter = rate_limiter or RateLimiter(settings.request_delay)
        self._session = self._build_session()

    @property
    def remaining_requests(self) -> int:
        return self.budget.remaining

    @property
    def used_requests(self) -> int:
        return self.budget.used

    def _build_session(self) -> requests.Session:
        session = requests.Session()
        session.trust_env = False
        session.cookies = requests.cookies.RequestsCookieJar()
        session.headers.update(
            {
                "User-Agent": self.settings.user_agent,
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.8",
            }
        )
        adapter = GuardedHTTPAdapter(
            allow_private=self.allow_private,
            max_retries=0,
            pool_connections=10,
            pool_maxsize=10,
        )
        session.mount("http://", adapter)
        session.mount("https://", adapter)
        return session

    # -- requests -----------------------------------------------------------
    def request(
        self,
        method: str,
        url: str,
        *,
        follow_redirects: bool = True,
        redirect_scope: str | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> HttpResult:
        """Perform a GET/HEAD request with safe redirect handling.

        ``redirect_scope`` defaults to the client setting: ``"same-site"``
        unless the caller explicitly opted into public redirects.
        """

        method = method.upper()
        if method not in {"GET", "HEAD"}:
            raise ValueError("SafeHttpClient only supports GET and HEAD")
        redirect_scope = redirect_scope or self.redirect_scope
        if redirect_scope not in {"same-site", "public", "none"}:
            raise ValueError("redirect_scope must be same-site, public or none")

        hops: list[RedirectHop] = []
        current = url
        start = time.perf_counter()
        response: requests.Response | None = None
        request_count = 0
        response_ms = 0.0

        while True:
            target = validate_target(
                current, allow_private=self.allow_private, resolve=True
            )
            self.budget.consume()
            self.limiter.acquire()
            request_count += 1
            request_start = time.perf_counter()
            try:
                response = self._session.request(
                    method,
                    target.url,
                    allow_redirects=False,
                    timeout=(self.settings.connect_timeout, self.settings.timeout),
                    verify=self.settings.verify_tls,
                    headers=extra_headers,
                    stream=True,
                )
            except requests.exceptions.SSLError as exc:
                raise NetworkError(
                    f"TLS verification failed for {target.url}: {exc}"
                ) from exc
            except requests.exceptions.Timeout as exc:
                raise NetworkError(
                    f"Request to {target.url} timed out after {self.settings.timeout:g}s."
                ) from exc
            except requests.exceptions.ConnectionError as exc:
                message = str(exc)
                if "Refusing to connect to non-public" in message:
                    detail = message.split("Refusing to connect to non-public", 1)[1]
                    raise UnsafeTargetError(
                        "Refusing to connect to non-public address" + detail
                    ) from exc
                raise NetworkError(
                    f"Could not connect to {target.url}: {_friendly_connection_error(exc)}"
                ) from exc
            except requests.exceptions.InvalidURL as exc:
                raise TargetValidationError(f"Invalid URL {target.url}: {exc}") from exc
            except requests.exceptions.RequestException as exc:
                raise NetworkError(f"Request to {target.url} failed: {exc}") from exc
            response_ms = (time.perf_counter() - request_start) * 1000
            response.url = target.url
            logger.debug("HTTP %s %s -> %s", method, target.url, response.status_code)

            location = response.headers.get("Location")
            if (
                not follow_redirects
                or redirect_scope == "none"
                or not response.is_redirect
                or not location
            ):
                break
            if len(hops) >= self.settings.max_redirects:
                return self._finish(
                    response,
                    target,
                    hops,
                    start,
                    response_ms,
                    request_count,
                    blocked_redirect=urljoin(target.url, location),
                    blocked_reason="redirect limit reached",
                )

            next_url = urljoin(target.url, location)
            try:
                next_target = validate_target(
                    next_url, allow_private=self.allow_private, resolve=True
                )
            except TargetValidationError as exc:
                return self._finish(
                    response,
                    target,
                    hops,
                    start,
                    response_ms,
                    request_count,
                    blocked_redirect=next_url,
                    blocked_reason=f"redirect target rejected: {exc}",
                )

            if redirect_scope == "same-site" and not is_same_site(
                target.hostname, next_target.hostname
            ):
                return self._finish(
                    response,
                    target,
                    hops,
                    start,
                    response_ms,
                    request_count,
                    blocked_redirect=next_target.url,
                    blocked_reason=(
                        "cross-site redirect blocked by default; "
                        "use --allow-external-redirects only for authorized targets"
                    ),
                )

            hops.append(
                RedirectHop(
                    url=target.url,
                    status_code=response.status_code,
                    location=next_target.url,
                )
            )
            response.close()
            if response.status_code == 303:
                method = "GET"
            current = next_target.url

        assert response is not None
        return self._finish(
            response, validate_target(current, allow_private=self.allow_private, resolve=False),
            hops, start, response_ms, request_count
        )

    def _finish(
        self,
        response: requests.Response,
        target: ValidatedTarget,
        hops: list[RedirectHop],
        start: float,
        response_ms: float,
        request_count: int,
        *,
        blocked_redirect: str | None = None,
        blocked_reason: str | None = None,
    ) -> HttpResult:
        response.url = target.url
        return HttpResult(
            response=response,
            url=target.url,
            redirects=hops,
            blocked_redirect=blocked_redirect,
            blocked_reason=blocked_reason,
            elapsed_ms=(time.perf_counter() - start) * 1000,
            response_ms=response_ms,
            request_count=request_count,
        )

    def get(self, url: str, **kwargs: Any) -> HttpResult:
        return self.request("GET", url, **kwargs)

    def head(self, url: str, **kwargs: Any) -> HttpResult:
        return self.request("HEAD", url, **kwargs)

    # -- body helpers -------------------------------------------------------
    def read_bytes(
        self,
        result: HttpResult,
        *,
        max_bytes: int | None = None,
        truncate: bool = True,
        close: bool = True,
    ) -> tuple[bytes, bool]:
        limit = max_bytes or self.settings.max_response_bytes
        data = bytearray()
        truncated = False
        try:
            for chunk in result.response.iter_content(chunk_size=_DEFAULT_BLOCKSIZE):
                if not chunk:
                    continue
                if len(data) + len(chunk) > limit:
                    if not truncate:
                        raise NetworkError(
                            f"Response from {result.url} exceeds the "
                            f"{limit:,}-byte limit."
                        )
                    data.extend(chunk[: max(0, limit - len(data))])
                    truncated = True
                    break
                data.extend(chunk)
        except requests.exceptions.RequestException as exc:
            raise NetworkError(
                f"Could not read the response from {result.url}: {exc}"
            ) from exc
        finally:
            if close:
                result.response.close()
        return bytes(data), truncated

    def read_text(
        self,
        result: HttpResult,
        *,
        max_bytes: int | None = None,
        truncate: bool = True,
        close: bool = True,
    ) -> tuple[str, bool]:
        raw, truncated = self.read_bytes(
            result, max_bytes=max_bytes, truncate=truncate, close=close
        )
        encoding = result.response.encoding or "utf-8"
        try:
            text = raw.decode(encoding, errors="replace")
        except LookupError:
            text = raw.decode("utf-8", errors="replace")
        return text, truncated

    def close(self) -> None:
        self._session.close()

    def __enter__(self) -> "SafeHttpClient":
        return self

    def __exit__(self, *exc_info: Any) -> None:
        self.close()


def _friendly_connection_error(exc: Exception) -> str:
    message = str(exc)
    if "getaddrinfo" in message or "Name or service not known" in message:
        return "DNS resolution failed."
    if "certificate verify failed" in message.lower():
        return "TLS certificate verification failed."
    if "Connection refused" in message:
        return "connection refused."
    if "timed out" in message.lower():
        return "connection timed out."
    # Keep the useful root cause but avoid dumping a huge urllib3 trace.
    if "Caused by" in message:
        message = message.split("Caused by", 1)[1]
    return message.strip()[:400]
