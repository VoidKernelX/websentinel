"""Thread-safe request pacing and request budgets."""

from __future__ import annotations

import threading
import time

from websentinel.core.errors import RequestLimitExceeded


class RateLimiter:
    """Space request starts by a fixed interval.

    The limiter is shared by all threads so concurrent modules still respect a
    single polite pacing value.
    """

    def __init__(self, interval: float = 0.0) -> None:
        self.interval = max(0.0, float(interval))
        self._lock = threading.Lock()
        self._next_start = 0.0

    def acquire(self) -> float:
        """Block until the next request may start; returns the waited time."""

        if self.interval <= 0:
            return 0.0
        with self._lock:
            now = time.monotonic()
            start_at = max(now, self._next_start)
            self._next_start = start_at + self.interval
            delay = start_at - now
        if delay > 0:
            time.sleep(delay)
        return delay


class RequestBudget:
    """A fixed number of outbound requests for one diagnostic run."""

    def __init__(self, limit: int) -> None:
        if limit < 1:
            raise ValueError("Request limit must be at least 1")
        self.limit = int(limit)
        self._used = 0
        self._lock = threading.Lock()

    @property
    def used(self) -> int:
        with self._lock:
            return self._used

    @property
    def remaining(self) -> int:
        with self._lock:
            return max(0, self.limit - self._used)

    def consume(self, amount: int = 1) -> None:
        with self._lock:
            if self._used + amount > self.limit:
                raise RequestLimitExceeded(
                    f"Request limit reached ({self.limit} requests for this run). "
                    "Increase --max-requests or lower --max-links/--max-pages."
                )
            self._used += amount
