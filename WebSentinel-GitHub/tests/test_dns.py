"""DNS analyzer tests with a fully offline fake resolver."""

from __future__ import annotations

from types import SimpleNamespace

import dns.exception
import dns.resolver
import pytest

from websentinel.config import Settings
from websentinel.core.errors import DnsLookupError, DomainNotFoundError
from websentinel.modules.dns import DnsAnalyzer, analyze_dns


class _Name:
    def __init__(self, text: str) -> None:
        self._text = text

    def to_text(self) -> str:
        return self._text


class _RRSet(list):
    def __init__(self, items, ttl=300):
        super().__init__(items)
        self.ttl = ttl


class _Answer:
    def __init__(self, items, canonical=None):
        self.rrset = _RRSet(items)
        self.canonical_name = _Name(canonical) if canonical else None


class FakeResolver:
    def __init__(self, mapping):
        self.mapping = mapping
        self.timeout = 2.0
        self.lifetime = 5.0
        self.retry_servfail = False
        self.calls = []

    def resolve(self, name, rtype, lifetime=None, raise_on_no_answer=False):
        self.calls.append((name, rtype, lifetime))
        value = self.mapping.get(rtype)
        if isinstance(value, BaseException):
            raise value
        if value is None:
            raise dns.resolver.NoAnswer()
        return _Answer(value, self.mapping.get("canonical"))


def _settings(timeout=5.0):
    return Settings(timeout=timeout, request_delay=0)


def test_analyze_collects_records_and_flags_private_addresses():
    resolver = FakeResolver(
        {
            "A": [
                SimpleNamespace(address="93.184.216.34"),
                SimpleNamespace(address="10.0.0.7"),
            ],
            "AAAA": [SimpleNamespace(address="2606:2800:220:1:248:1893:25c8:1946")],
            "MX": [SimpleNamespace(exchange="mail.example.com.", preference=10)],
            "NS": [SimpleNamespace(target="ns1.example.com.")],
            "TXT": [SimpleNamespace(strings=[b"v=spf1 -all"])],
            "CNAME": [SimpleNamespace(target="www.example.com.")],
            "canonical": "www.example.com.",
        }
    )
    data = analyze_dns("example.com", _settings(), resolver=resolver)
    assert data["domain"] == "example.com"
    assert data["canonical_name"] == "www.example.com"
    assert data["counts"] == {
        "A": 2,
        "AAAA": 1,
        "MX": 1,
        "NS": 1,
        "TXT": 1,
        "CNAME": 1,
    }
    assert data["total_records"] == 7
    assert data["has_private_addresses"] is True
    assert data["records"]["MX"][0]["priority"] == 10
    assert data["records"]["NS"][0]["value"] == "ns1.example.com"
    assert data["records"]["TXT"][0]["value"] == "v=spf1 -all"


def test_null_mx_is_preserved_as_dot():
    resolver = FakeResolver({"MX": [SimpleNamespace(exchange=".", preference=0)]})
    data = analyze_dns("example.com", _settings(), resolver=resolver)
    assert data["records"]["MX"][0]["value"] == "."
    assert data["records"]["MX"][0]["priority"] == 0


def test_missing_record_types_are_empty_not_errors():
    resolver = FakeResolver({"A": [SimpleNamespace(address="93.184.216.34")]})
    data = analyze_dns("example.com", _settings(), resolver=resolver)
    assert data["counts"]["A"] == 1
    assert data["counts"]["MX"] == 0
    assert data["errors"] == {}


def test_nxdomain_is_reported_as_domain_not_found():
    resolver = FakeResolver({"A": dns.resolver.NXDOMAIN()})
    with pytest.raises(DomainNotFoundError):
        analyze_dns("missing.example", _settings(), resolver=resolver)


def test_all_timeouts_raise_dns_lookup_error():
    resolver = FakeResolver(
        {rtype: dns.exception.Timeout("timed out") for rtype in ("A", "AAAA", "MX", "NS", "TXT", "CNAME")}
    )
    with pytest.raises(DnsLookupError) as error:
        analyze_dns("example.com", _settings(), resolver=resolver)
    assert "All DNS queries failed" in str(error.value)


def test_partial_failures_are_recorded():
    resolver = FakeResolver(
        {
            "A": [SimpleNamespace(address="93.184.216.34")],
            "MX": dns.exception.Timeout("timed out"),
        }
    )
    data = analyze_dns("example.com", _settings(), resolver=resolver)
    assert "MX" in data["errors"]
    assert data["counts"]["A"] == 1


def test_resolver_timeouts_are_bounded_for_failover():
    resolver = FakeResolver({})
    DnsAnalyzer(_settings(timeout=10), resolver=resolver)
    assert resolver.lifetime == 10.0
    assert resolver.timeout == 3.0
    assert resolver.retry_servfail is True

    resolver = FakeResolver({})
    DnsAnalyzer(_settings(timeout=2), resolver=resolver)
    assert resolver.timeout <= 1.0


def test_returned_addresses_are_passed_as_lifetime():
    resolver = FakeResolver({"A": [SimpleNamespace(address="93.184.216.34")]})
    analyze_dns("example.com", _settings(timeout=4), resolver=resolver)
    assert all(lifetime == 4.0 for _name, _rtype, lifetime in resolver.calls)
