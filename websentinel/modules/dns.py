"""DNS record analysis (A, AAAA, MX, NS, TXT, CNAME) using dnspython."""

from __future__ import annotations

import logging
from typing import Any

import dns.exception
import dns.resolver

from websentinel.config import Settings
from websentinel.core.errors import DnsLookupError, DomainNotFoundError
from websentinel.utils.validators import is_public_ip, normalize_domain

logger = logging.getLogger(__name__)

QUERY_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "CNAME")


class DnsAnalyzer:
    def __init__(
        self,
        settings: Settings,
        resolver: dns.resolver.Resolver | Any | None = None,
    ) -> None:
        self.settings = settings
        if resolver is None:
            try:
                resolver = dns.resolver.Resolver(configure=True)
            except Exception as exc:  # noqa: BLE001 - platform resolver config
                raise DnsLookupError(f"Could not initialise the DNS resolver: {exc}") from exc
        self.resolver = resolver
        try:
            # ``lifetime`` is the total budget and ``timeout`` is per server.
            # Keep the per-server value short so dnspython can fail over to the
            # next configured nameserver instead of spending the whole budget
            # waiting on one unresponsive resolver.
            lifetime = max(1.0, float(settings.timeout))
            self.resolver.timeout = max(0.5, min(lifetime / 2.0, 3.0))
            self.resolver.lifetime = lifetime
            self.resolver.retry_servfail = True
        except Exception:  # noqa: BLE001 - injected test resolvers may be read-only
            pass

    def analyze(self, domain: str) -> dict[str, Any]:
        name = normalize_domain(domain)
        records: dict[str, list[dict[str, Any]]] = {rtype: [] for rtype in QUERY_TYPES}
        errors: dict[str, str] = {}
        canonical_name: str | None = None
        successful_queries = 0

        for rtype in QUERY_TYPES:
            try:
                entries, canonical, error = self._query_type(name, rtype)
            except DomainNotFoundError:
                raise
            if error:
                errors[rtype] = error
                continue
            successful_queries += 1
            records[rtype] = entries
            if canonical and canonical.rstrip(".").lower() != name:
                canonical_name = canonical.rstrip(".")

        if successful_queries == 0 and errors:
            detail = "; ".join(f"{rtype}: {message}" for rtype, message in errors.items())
            raise DnsLookupError(f"All DNS queries failed for {name}. {detail}")

        counts = {rtype: len(values) for rtype, values in records.items()}
        return {
            "domain": name,
            "canonical_name": canonical_name,
            "records": records,
            "query_types": list(QUERY_TYPES),
            "counts": counts,
            "errors": errors,
            "total_records": sum(counts.values()),
            "has_private_addresses": any(
                record["private"]
                for rtype in ("A", "AAAA")
                for record in records[rtype]
            ),
        }

    def _query_type(
        self, name: str, rtype: str
    ) -> tuple[list[dict[str, Any]], str | None, str | None]:
        try:
            answer = self.resolver.resolve(
                name,
                rtype,
                lifetime=float(self.settings.timeout),
                raise_on_no_answer=False,
            )
        except dns.resolver.NXDOMAIN as exc:
            raise DomainNotFoundError(
                f"Domain {name!r} does not exist (NXDOMAIN)."
            ) from exc
        except dns.resolver.NoAnswer:
            return [], None, None
        except dns.resolver.NoNameservers as exc:
            return [], None, f"No nameservers available ({exc})"
        except (dns.resolver.LifetimeTimeout, dns.exception.Timeout) as exc:
            return [], None, f"Query timed out ({exc})"
        except dns.exception.DNSException as exc:
            return [], None, f"DNS error: {exc}"
        except Exception as exc:  # noqa: BLE001 - defensive around resolver plugins
            logger.debug("Unexpected resolver failure for %s/%s", name, rtype, exc_info=True)
            return [], None, f"Unexpected resolver error: {exc}"

        rrset = getattr(answer, "rrset", None)
        if rrset is None:
            return [], None, None
        canonical = getattr(answer, "canonical_name", None)
        canonical_text = canonical.to_text() if hasattr(canonical, "to_text") else None
        ttl = int(getattr(rrset, "ttl", 0))
        records: list[dict[str, Any]] = []
        for rdata in rrset:
            entry: dict[str, Any] = {
                "value": "",
                "ttl": ttl,
                "priority": None,
                "private": False,
            }
            if rtype in {"A", "AAAA"}:
                value = str(rdata.address)
                entry["value"] = value
                entry["private"] = not is_public_ip(value)
            elif rtype == "MX":
                exchange = str(rdata.exchange)
                entry["value"] = exchange.rstrip(".") or exchange or "."
                entry["priority"] = int(rdata.preference)
            elif rtype in {"NS", "CNAME"}:
                target = rdata.target if hasattr(rdata, "target") else rdata
                entry["value"] = str(target).rstrip(".")
            elif rtype == "TXT":
                strings = getattr(rdata, "strings", None)
                if strings:
                    entry["value"] = b"".join(strings).decode("utf-8", errors="replace")
                else:  # pragma: no cover - unusual rdata implementation
                    entry["value"] = str(rdata).strip('"')
            else:  # pragma: no cover - QUERY_TYPES is fixed
                entry["value"] = str(rdata)
            records.append(entry)
        return records, canonical_text, None


def analyze_dns(
    domain: str,
    settings: Settings,
    *,
    resolver: dns.resolver.Resolver | Any | None = None,
) -> dict[str, Any]:
    return DnsAnalyzer(settings, resolver=resolver).analyze(domain)
