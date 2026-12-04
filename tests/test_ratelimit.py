"""Request budget and pacing tests."""

from __future__ import annotations

import time

import pytest

from websentinel.core.errors import RequestLimitExceeded
from websentinel.utils.ratelimit import RateLimiter, RequestBudget


def test_budget_tracks_usage():
    budget = RequestBudget(3)
    assert budget.remaining == 3
    budget.consume()
    budget.consume(2)
    assert budget.used == 3
    assert budget.remaining == 0
    with pytest.raises(RequestLimitExceeded):
        budget.consume()


def test_budget_rejects_invalid_limit():
    with pytest.raises(ValueError):
        RequestBudget(0)


def test_zero_delay_rate_limiter_does_not_sleep():
    limiter = RateLimiter(0)
    assert limiter.acquire() == 0.0


def test_rate_limiter_spaces_requests():
    limiter = RateLimiter(0.02)
    limiter.acquire()
    started = time.monotonic()
    waited = limiter.acquire()
    elapsed = time.monotonic() - started
    assert waited > 0
    assert elapsed >= 0.015
