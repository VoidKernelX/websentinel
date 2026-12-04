"""Target normalisation and SSRF-resistant validation.

Every outbound HTTP/TLS request passes through these helpers. Targets that are
not ordinary public web endpoints are rejected unless a caller explicitly
enables private targets (used only by the test suite).
"""

from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

from websentinel.core.errors import TargetValidationError, UnsafeTargetError

_ALLOWED_SCHEMES = {"http", "https"}

_BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "metadata",
    "metadata.google.internal",
    "instance-data",
}

_BLOCKED_SUFFIXES = (
    ".localhost",
    ".local",
    ".localdomain",
    ".internal",
    ".lan",
    ".home.arpa",
    ".home",
    ".intranet",
    ".corp",
    ".in-addr.arpa",
)

_HOST_LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_DNS_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")
_BAD_URL_CHARS = re.compile(r"[\x00-\x20\x7f\\]")


@dataclass(frozen=True)
class ValidatedTarget:
    """A normalised target that passed validation."""

    url: str
    scheme: str
    hostname: str
    port: int
    ip_addresses: tuple[str, ...] = ()
    is_ip_literal: bool = False

    @property
    def origin(self) -> str:
        host = f"[{self.hostname}]" if ":" in self.hostname else self.hostname
        default_port = 80 if self.scheme == "http" else 443
        if self.port == default_port:
            return f"{self.scheme}://{host}"
        return f"{self.scheme}://{host}:{self.port}"


def parse_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Parse an IPv4/IPv6 literal, unwrapping IPv4-mapped IPv6 addresses."""

    text = value.strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    text = text.split("%", 1)[0]  # strip IPv6 zone identifier
    address = ipaddress.ip_address(text)
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return address.ipv4_mapped
    return address


def is_public_ip(value: str) -> bool:
    """Return True only for globally routable unicast addresses.

    This deliberately rejects loopback, private, link-local (including the
    cloud metadata address 169.254.169.254), multicast, reserved, unspecified
    and shared/CGNAT ranges.
    """

    try:
        address = parse_ip(value)
    except ValueError:
        return False
    if (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
    ):
        return False
    return bool(address.is_global)


def _normalise_hostname(hostname: str, *, dns_name: bool = False) -> str:
    host = hostname.strip().rstrip(".")
    if not host:
        raise TargetValidationError("The target has no hostname.")
    if "\x00" in host or any(ch.isspace() for ch in host):
        raise TargetValidationError("The hostname contains invalid characters.")

    try:
        ip = parse_ip(host)
    except ValueError:
        ip = None
    if ip is not None:
        return str(ip)

    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except (UnicodeError, UnicodeDecodeError) as exc:
        raise TargetValidationError(f"Invalid internationalised hostname: {host!r}") from exc

    if len(ascii_host) > 253:
        raise TargetValidationError("The hostname is too long (maximum 253 characters).")

    labels = ascii_host.split(".")
    if len(labels) < 2 and not dns_name:
        raise TargetValidationError(
            "The hostname must be a fully qualified domain name (for example example.com)."
        )
    for label in labels:
        pattern = _DNS_LABEL_RE if dns_name else _HOST_LABEL_RE
        if not label or len(label) > 63 or not pattern.match(label):
            raise TargetValidationError(f"Invalid hostname label: {label!r}")
    return ascii_host


def _blocked_hostname(hostname: str) -> bool:
    host = hostname.lower().rstrip(".")
    return host in _BLOCKED_HOSTNAMES or any(
        host.endswith(suffix) for suffix in _BLOCKED_SUFFIXES
    )


def normalize_target(value: str) -> ValidatedTarget:
    """Normalise a user-supplied URL without performing DNS resolution."""

    if not value or not value.strip():
        raise TargetValidationError("No target was provided.")
    text = value.strip()
    if _BAD_URL_CHARS.search(text):
        raise TargetValidationError(
            "The URL contains spaces, control characters or backslashes."
        )
    if any(ch in text for ch in "\r\n"):
        raise TargetValidationError("The URL contains line breaks.")

    if text.startswith("//"):
        text = "https:" + text
    elif "://" not in text:
        text = "https://" + text

    try:
        parts = urlsplit(text)
    except ValueError as exc:
        raise TargetValidationError(f"Invalid URL: {value!r}") from exc

    scheme = parts.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise TargetValidationError(
            f"Unsupported URL scheme {scheme!r}; only http and https are allowed."
        )
    if parts.username is not None or parts.password is not None:
        raise TargetValidationError("URLs containing credentials are not accepted.")
    if not parts.hostname:
        raise TargetValidationError("The URL has no hostname.")

    # Check well-known internal names before the fully-qualified-domain rule so
    # that ``localhost`` is rejected for the right reason and cannot fall
    # through as a generic "missing dot" error.
    raw_hostname = parts.hostname.strip().rstrip(".")
    if raw_hostname and _blocked_hostname(raw_hostname.lower()):
        raise UnsafeTargetError(
            f"Refusing to access local or internal hostname {raw_hostname.lower()!r}."
        )

    try:
        port = parts.port
    except ValueError as exc:
        raise TargetValidationError("The URL contains an invalid port.") from exc
    if port is not None and not 1 <= port <= 65535:
        raise TargetValidationError("The port must be between 1 and 65535.")

    try:
        hostname = _normalise_hostname(parts.hostname)
    except TargetValidationError:
        raise
    except ValueError as exc:
        raise TargetValidationError(f"Invalid hostname: {parts.hostname!r}") from exc

    if _blocked_hostname(hostname):
        raise UnsafeTargetError(
            f"Refusing to access local or internal hostname {hostname!r}."
        )

    try:
        ip = parse_ip(hostname)
    except ValueError:
        ip = None
    # IP literals are kept as-is here; ``resolve_target`` enforces the
    # public-address policy for both literals and resolved names.
    is_literal = ip is not None

    effective_port = port if port is not None else (443 if scheme == "https" else 80)
    netloc_host = f"[{hostname}]" if ":" in hostname else hostname
    netloc = f"{netloc_host}:{port}" if port is not None else netloc_host
    path = parts.path or "/"
    normalized = urlunsplit((scheme, netloc, path, parts.query, ""))

    return ValidatedTarget(
        url=normalized,
        scheme=scheme,
        hostname=hostname,
        port=effective_port,
        is_ip_literal=is_literal,
    )


def resolve_target(
    target: ValidatedTarget, *, allow_private: bool = False
) -> ValidatedTarget:
    """Resolve a normalised target and enforce the public-address policy."""

    if target.is_ip_literal:
        addresses = (target.hostname,)
    else:
        try:
            infos = socket.getaddrinfo(
                target.hostname,
                target.port,
                family=socket.AF_UNSPEC,
                type=socket.SOCK_STREAM,
            )
        except socket.gaierror as exc:
            raise TargetValidationError(
                f"Could not resolve {target.hostname!r}: {exc.strerror or exc}"
            ) from exc
        except OSError as exc:
            raise TargetValidationError(
                f"Could not resolve {target.hostname!r}: {exc}"
            ) from exc

        addresses = tuple(
            dict.fromkeys(
                str(parse_ip(info[4][0])) for info in infos if info[4] and info[4][0]
            )
        )

    if not addresses:
        raise TargetValidationError(f"No IP addresses found for {target.hostname!r}.")

    if not allow_private:
        blocked = sorted(ip for ip in addresses if not is_public_ip(ip))
        if blocked:
            raise UnsafeTargetError(
                f"Refusing to access non-public address(es) for {target.hostname!r}: "
                + ", ".join(blocked)
                + ". Private, loopback, link-local and metadata endpoints are blocked."
            )

    return ValidatedTarget(
        url=target.url,
        scheme=target.scheme,
        hostname=target.hostname,
        port=target.port,
        ip_addresses=addresses,
        is_ip_literal=target.is_ip_literal,
    )


def validate_target(
    value: str, *, allow_private: bool = False, resolve: bool = True
) -> ValidatedTarget:
    """Normalise and (by default) resolve a URL, rejecting unsafe addresses."""

    target = normalize_target(value)
    if resolve:
        target = resolve_target(target, allow_private=allow_private)
    return target


def normalize_domain(value: str) -> str:
    """Normalise a domain name for DNS queries."""

    if not value or not value.strip():
        raise TargetValidationError("No domain was provided.")
    text = value.strip()
    if any(ch in text for ch in "\r\n\t "):
        raise TargetValidationError("The domain contains whitespace.")
    if "://" in text:
        try:
            parts = urlsplit(text)
        except ValueError as exc:
            raise TargetValidationError(f"Invalid URL: {value!r}") from exc
        if not parts.hostname:
            raise TargetValidationError("The URL has no hostname.")
        host = parts.hostname
    else:
        if any(ch in text for ch in "/?#@"):
            raise TargetValidationError(
                "Enter a domain name (for example example.com), not a URL path."
            )
        try:
            host = urlsplit("//" + text).hostname
        except ValueError as exc:
            raise TargetValidationError(f"Invalid domain: {value!r}") from exc
        if not host:
            raise TargetValidationError(f"Invalid domain: {value!r}")

    hostname = _normalise_hostname(host, dns_name=True)
    try:
        ip = parse_ip(hostname)
    except ValueError:
        ip = None
    if ip is not None:
        raise TargetValidationError(
            "IP addresses are not domain names. Provide a DNS name such as example.com."
        )
    if "." not in hostname:
        raise TargetValidationError(
            "The domain must contain a dot (for example example.com)."
        )
    if _blocked_hostname(hostname):
        raise UnsafeTargetError(f"Refusing to query local or internal name {hostname!r}.")
    return hostname


def site_key(hostname: str) -> str:
    """Return a pragmatic same-site key (only the ``www.`` prefix is merged)."""

    host = hostname.lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    return host


def is_same_site(first: str, second: str) -> bool:
    """Whether two hostnames belong to the same site for redirect purposes."""

    return site_key(first) == site_key(second)


def defragment(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, ""))
