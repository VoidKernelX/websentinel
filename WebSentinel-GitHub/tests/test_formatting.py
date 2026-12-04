"""Formatting helper tests."""

from __future__ import annotations

from websentinel.utils.formatting import (
    human_bytes,
    human_duration,
    local_timestamp,
    truncate,
    utc_timestamp,
)


def test_human_bytes():
    assert human_bytes(None) == "-"
    assert human_bytes(0) == "0 B"
    assert human_bytes(512) == "512 B"
    assert human_bytes(2048) == "2.0 KB"
    assert human_bytes(1024 * 1024) == "1.0 MB"


def test_human_duration():
    assert human_duration(None) == "-"
    assert human_duration(0.4) == "<1 ms"
    assert human_duration(42) == "42 ms"
    assert human_duration(1500) == "1.50 s"
    assert human_duration(65_000) == "1m 5s"


def test_truncate_collapses_whitespace_and_adds_ellipsis():
    assert truncate("a\n b   c") == "a b c"
    assert truncate("abcdef", 4) == "abc…"
    assert truncate("abcdef", 10) == "abcdef"


def test_timestamps_have_expected_shapes():
    assert utc_timestamp().endswith("Z")
    assert len(utc_timestamp()) == 20
    assert ":" in local_timestamp()
