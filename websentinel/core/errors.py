"""Exception hierarchy for WebSentinel.

All expected failures live below :class:`WebSentinelError` so the CLI can turn
them into friendly messages instead of tracebacks.
"""

from __future__ import annotations


class WebSentinelError(Exception):
    """Base class for expected WebSentinel failures."""


class ConfigurationError(WebSentinelError):
    """Invalid or unreadable configuration."""


class TargetValidationError(WebSentinelError):
    """The supplied target is malformed or cannot be resolved."""


class UnsafeTargetError(TargetValidationError):
    """The target resolves to a non-public address or is otherwise disallowed."""


class NetworkError(WebSentinelError):
    """A network operation failed or timed out."""


class RequestLimitExceeded(WebSentinelError):
    """The configured request budget for this run has been exhausted."""


class TooManyRedirectsError(NetworkError):
    """The redirect chain exceeded the configured limit."""


class ResponseTooLargeError(NetworkError):
    """The remote response exceeded the configured size limit."""


class DomainNotFoundError(WebSentinelError):
    """DNS reported NXDOMAIN for the requested name."""


class DnsLookupError(WebSentinelError):
    """A DNS query could not be completed."""


class ReportError(WebSentinelError):
    """A report could not be generated or written."""


class AuthorizationError(WebSentinelError):
    """The operator did not confirm authorization for the target."""
