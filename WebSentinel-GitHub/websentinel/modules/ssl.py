"""SSL/TLS certificate and handshake analysis."""

from __future__ import annotations

import hashlib
import ipaddress
import socket
import ssl
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit, urlunsplit

from websentinel.config import Settings
from websentinel.constants import TLS_MIN_VERSION
from websentinel.core.errors import NetworkError, TargetValidationError
from websentinel.utils.validators import ValidatedTarget, parse_ip, validate_target

_NAME_FIELDS = {
    "commonName": "common_name",
    "organizationName": "organization",
    "organizationalUnitName": "organizational_unit",
    "countryName": "country",
    "stateOrProvinceName": "state",
    "localityName": "locality",
    "emailAddress": "email",
}


@dataclass
class TlsHandshake:
    tls_version: str | None
    cipher_name: str | None
    cipher_protocol: str | None
    cipher_bits: int | None
    cert: dict[str, Any] = field(default_factory=dict)
    cert_der: bytes = b""
    verified: bool = True
    verify_error: str | None = None


def _tls_target(value: str, *, allow_private: bool = False) -> ValidatedTarget:
    """Force HTTPS semantics while preserving an explicit port."""

    text = value.strip()
    if not text:
        raise TargetValidationError("No target was provided.")
    if "://" not in text:
        text = "https://" + text
    try:
        parts = urlsplit(text)
    except ValueError as exc:
        raise TargetValidationError(f"Invalid target: {value!r}") from exc
    if parts.scheme.lower() not in {"http", "https"}:
        raise TargetValidationError("Only http and https targets can be analysed over TLS.")
    if not parts.hostname:
        raise TargetValidationError("The target has no hostname.")
    if parts.username is not None or parts.password is not None:
        raise TargetValidationError("URLs containing credentials are not accepted.")
    try:
        rendered_host = f"[{parts.hostname}]" if ":" in (parts.hostname or "") else parts.hostname
        netloc = rendered_host
        if parts.port is not None:
            netloc = f"{rendered_host}:{parts.port}"
        https_url = urlunsplit(("https", netloc, parts.path or "/", parts.query, ""))
    except ValueError as exc:
        raise TargetValidationError("The target contains an invalid port.") from exc
    return validate_target(https_url, allow_private=allow_private, resolve=True)


def _format_cert_time(value: str | None) -> tuple[str | None, float | None]:
    if not value:
        return None, None
    try:
        timestamp = float(ssl.cert_time_to_seconds(value))
    except (ValueError, OverflowError):
        return None, None
    try:
        iso = datetime.fromtimestamp(timestamp, tz=timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
    except (ValueError, OSError):
        iso = None
    return iso, timestamp


def _name_to_dict(entries: Any) -> dict[str, str]:
    result: dict[str, str] = {}
    for rdn in entries or ():
        for key, value in rdn:
            friendly = _NAME_FIELDS.get(key, key)
            if friendly in result:
                result[friendly] = f"{result[friendly]}, {value}"
            else:
                result[friendly] = str(value)
    return result


def _subject_line(name: dict[str, str]) -> str:
    parts = [
        name.get("common_name"),
        name.get("organization"),
        name.get("country"),
    ]
    return ", ".join(part for part in parts if part)


def parse_certificate(
    cert: dict[str, Any], der: bytes | None = None
) -> dict[str, Any]:
    """Convert Python's certificate dict into a stable report structure."""

    subject = _name_to_dict(cert.get("subject"))
    issuer = _name_to_dict(cert.get("issuer"))
    not_before_iso, not_before_ts = _format_cert_time(cert.get("notBefore"))
    not_after_iso, not_after_ts = _format_cert_time(cert.get("notAfter"))
    san_entries = cert.get("subjectAltName") or ()
    subject_alt_names: list[dict[str, str]] = []
    for kind, value in san_entries:
        subject_alt_names.append({"type": str(kind), "value": str(value)})
    fingerprint = None
    if der:
        digest = hashlib.sha256(der).hexdigest().upper()
        fingerprint = ":".join(digest[i : i + 2] for i in range(0, len(digest), 2))
    return {
        "subject": subject,
        "subject_line": _subject_line(subject),
        "issuer": issuer,
        "issuer_line": _subject_line(issuer),
        "serial_number": cert.get("serialNumber"),
        "version": cert.get("version"),
        "not_before": not_before_iso,
        "not_after": not_after_iso,
        "not_before_ts": not_before_ts,
        "not_after_ts": not_after_ts,
        "subject_alt_names": subject_alt_names,
        "fingerprint_sha256": fingerprint,
    }


def _normalise_name(name: str) -> str:
    value = name.strip().rstrip(".").lower()
    try:
        return value.encode("idna").decode("ascii")
    except (UnicodeError, UnicodeDecodeError):
        return value


def _dns_pattern_matches(pattern: str, hostname: str) -> bool:
    pattern = _normalise_name(pattern)
    hostname = _normalise_name(hostname)
    if pattern == hostname:
        return True
    if not pattern.startswith("*."):
        return False
    base = pattern[2:]
    if not base or "*" in base or "." not in base:
        return False
    # A wildcard must cover exactly one label and the base must have at
    # least two labels (prevents *.com style matches).
    if len(base.split(".")) < 2:
        return False
    suffix = "." + base
    if not hostname.endswith(suffix):
        return False
    prefix = hostname[: -len(suffix)]
    return bool(prefix) and "." not in prefix


def hostname_matches(cert: dict[str, Any], hostname: str) -> dict[str, Any]:
    """RFC 6125-style hostname verification against SANs (CN fallback)."""

    result = {
        "matches": False,
        "matched": None,
        "source": None,
        "reason": None,
    }
    if not cert:
        result["reason"] = "No certificate was available for hostname matching."
        return result

    try:
        host_ip = parse_ip(hostname)
    except ValueError:
        host_ip = None

    dns_names: list[str] = []
    ip_names: list[str] = []
    for kind, value in cert.get("subjectAltName") or ():
        if str(kind).lower() == "dns":
            dns_names.append(str(value))
        elif str(kind).lower() in {"ip address", "ipaddress"}:
            ip_names.append(str(value))

    if host_ip is not None:
        for candidate in ip_names:
            try:
                if parse_ip(candidate) == host_ip:
                    result.update(
                        matches=True, matched=candidate, source="subjectAltName (IP)"
                    )
                    return result
            except ValueError:
                continue
        result["reason"] = "The certificate does not contain a matching IP SAN."
        return result

    if dns_names:
        for candidate in dns_names:
            if _dns_pattern_matches(candidate, hostname):
                result.update(
                    matches=True, matched=candidate, source="subjectAltName"
                )
                return result
        result["reason"] = (
            "None of the certificate DNS subjectAltName entries match the hostname."
        )
        return result

    common_name = (cert.get("subject") or ())
    cn = None
    for rdn in common_name:
        for key, value in rdn:
            if key == "commonName":
                cn = value
    if cn and _dns_pattern_matches(cn, hostname):
        result.update(matches=True, matched=cn, source="commonName fallback")
        return result
    result["reason"] = "The certificate has no matching SAN or commonName."
    return result


def summarize_validity(
    not_before_ts: float | None,
    not_after_ts: float | None,
    now_ts: float | None = None,
) -> dict[str, Any]:
    now = float(now_ts) if now_ts is not None else datetime.now(timezone.utc).timestamp()
    if not_after_ts is None:
        return {
            "days_remaining": None,
            "expired": None,
            "expires_soon": False,
            "expiring_soon_7_days": False,
            "not_yet_valid": False,
            "seconds_remaining": None,
        }
    seconds = float(not_after_ts) - now
    days = int(seconds // 86400)
    expired = seconds <= 0
    not_yet_valid = bool(not_before_ts is not None and now < float(not_before_ts))
    return {
        "days_remaining": days,
        "expired": expired,
        "expires_soon": (not expired and seconds < 30 * 86400),
        "expiring_soon_7_days": (not expired and seconds < 7 * 86400),
        "not_yet_valid": not_yet_valid,
        "seconds_remaining": int(seconds),
    }


def decode_der_certificate(der: bytes) -> dict[str, Any]:
    """Decode an unverified certificate using CPython's PEM test decoder."""

    if not der:
        return {}
    path: Path | None = None
    try:
        pem = ssl.DER_cert_to_PEM_cert(der)
        with tempfile.NamedTemporaryFile(
            "w", suffix=".pem", delete=False, encoding="ascii"
        ) as handle:
            handle.write(pem)
            path = Path(handle.name)
        decoder = getattr(ssl._ssl, "_test_decode_cert", None)  # type: ignore[attr-defined]
        if decoder is None:  # pragma: no cover - alternative Python builds
            return {}
        return decoder(str(path))
    except (OSError, ValueError, ssl.SSLError, UnicodeError):
        return {}
    finally:
        if path is not None:
            try:
                path.unlink()
            except OSError:
                pass


def _create_context(verify: bool) -> ssl.SSLContext:
    """Build an SSL context with the same CA bundle requests uses.

    ``requests`` ships with certifi, while ``ssl.create_default_context()`` on
    some platforms (notably Windows) only sees the system store. Using certifi
    keeps the analyzer consistent with the HTTP modules, including on machines
    where the OS trust store has not been updated.
    """

    cafile: str | None = None
    try:
        import certifi

        candidate = Path(certifi.where())
        if candidate.is_file():
            cafile = str(candidate)
    except (ImportError, OSError):  # pragma: no cover - certifi is a requests dep
        cafile = None

    try:
        context = ssl.create_default_context(cafile=cafile)
    except (OSError, ssl.SSLError):  # pragma: no cover - broken CA bundle
        context = ssl.create_default_context()
    if not verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def fetch_tls(
    hostname: str,
    port: int,
    ip: str,
    timeout: float,
    verify: bool,
) -> TlsHandshake:
    """Open a TLS connection to a specific validated IP address."""

    context = _create_context(verify)
    try:
        context.minimum_version = ssl.TLSVersion.TLSv1_2
    except (AttributeError, ValueError):  # pragma: no cover - old OpenSSL
        pass

    sock = socket.create_connection((ip, port), timeout=timeout)
    try:
        with context.wrap_socket(sock, server_hostname=hostname) as tls_sock:
            tls_sock.settimeout(timeout)
            cert = tls_sock.getpeercert() or {}
            der = tls_sock.getpeercert(binary_form=True) or b""
            cipher = tls_sock.cipher() or (None, None, None)
            if not cert and der:
                cert = decode_der_certificate(der)
            return TlsHandshake(
                tls_version=tls_sock.version(),
                cipher_name=cipher[0],
                cipher_protocol=cipher[1],
                cipher_bits=cipher[2],
                cert=cert,
                cert_der=der,
                verified=bool(verify),
                verify_error=None,
            )
    finally:
        sock.close()


def _friendly_tls_error(exc: BaseException) -> str:
    if isinstance(exc, ssl.SSLCertVerificationError):
        message = getattr(exc, "verify_message", None) or str(exc)
        return f"Certificate verification failed: {message}"
    if isinstance(exc, ssl.SSLError):
        return f"TLS handshake failed: {exc.reason or exc}"
    if isinstance(exc, socket.timeout):
        return "TLS connection timed out."
    return str(exc)


def analyze_ssl(
    target: str,
    settings: Settings,
    *,
    allow_private: bool = False,
    connector: Callable[[str, int, str, float, bool], TlsHandshake] | None = None,
    now_ts: float | None = None,
) -> dict[str, Any]:
    """Inspect the certificate, validity, hostname match and TLS parameters."""

    connector = connector or fetch_tls
    validated = _tls_target(target, allow_private=allow_private)
    last_error: BaseException | None = None
    handshake: TlsHandshake | None = None
    connected_ip: str | None = None

    for ip in validated.ip_addresses:
        try:
            handshake = connector(
                validated.hostname, validated.port, ip, settings.timeout, True
            )
            connected_ip = ip
            break
        except (ssl.SSLError, ssl.CertificateError, OSError, TimeoutError) as exc:
            last_error = exc
            verify_error = _friendly_tls_error(exc)
            try:
                handshake = connector(
                    validated.hostname, validated.port, ip, settings.timeout, False
                )
                connected_ip = ip
                handshake.verified = False
                handshake.verify_error = verify_error
                break
            except (ssl.SSLError, ssl.CertificateError, OSError, TimeoutError) as exc2:
                last_error = exc2
                continue

    if handshake is None:
        raise NetworkError(
            f"Could not establish a TLS connection to {validated.hostname}:"
            f"{validated.port}: {_friendly_tls_error(last_error) if last_error else 'unknown error'}"
        )

    certificate = parse_certificate(handshake.cert, handshake.cert_der)
    match = hostname_matches(handshake.cert, validated.hostname)
    validity = summarize_validity(
        certificate.get("not_before_ts"),
        certificate.get("not_after_ts"),
        now_ts=now_ts,
    )

    issues: list[dict[str, str]] = []
    if not handshake.verified:
        issues.append(
            {
                "severity": "high",
                "message": handshake.verify_error
                or "The certificate chain could not be verified.",
            }
        )
    if not match["matches"]:
        issues.append(
            {
                "severity": "high",
                "message": match["reason"] or "The certificate does not match the hostname.",
            }
        )
    if validity["expired"]:
        issues.append({"severity": "high", "message": "The certificate has expired."})
    elif validity["expires_soon"]:
        days = validity["days_remaining"]
        issues.append(
            {
                "severity": "high" if validity["expiring_soon_7_days"] else "medium",
                "message": f"The certificate expires in {days} day(s).",
            }
        )
    if validity["not_yet_valid"]:
        issues.append(
            {"severity": "high", "message": "The certificate is not valid yet."}
        )
    if handshake.tls_version not in {"TLSv1.2", "TLSv1.3"}:
        issues.append(
            {
                "severity": "medium",
                "message": (
                    f"Negotiated protocol {handshake.tls_version or 'unknown'} is not "
                    f"considered secure (minimum: {TLS_MIN_VERSION})."
                ),
            }
        )

    valid = bool(
        handshake.verified
        and match["matches"]
        and validity["expired"] is False
        and not validity["not_yet_valid"]
    )

    return {
        "hostname": validated.hostname,
        "port": validated.port,
        "connected_ip": connected_ip,
        "tls_version": handshake.tls_version,
        "cipher": {
            "name": handshake.cipher_name,
            "protocol": handshake.cipher_protocol,
            "bits": handshake.cipher_bits,
        },
        "verified": handshake.verified,
        "verification_error": handshake.verify_error,
        "certificate": certificate,
        "hostname_match": match,
        "validity": validity,
        "valid": valid,
        "issues": issues,
        "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
