"""Configuration parsing, validation and persistence tests."""

from __future__ import annotations

import json

import pytest

from websentinel.config import (
    Settings,
    coerce_setting,
    config_path,
    parse_set_overrides,
)
from websentinel.core.errors import ConfigurationError


def test_defaults_are_conservative():
    settings = Settings()
    assert settings.timeout == 10.0
    assert settings.request_delay == 0.25
    assert settings.max_requests == 200
    assert settings.verify_tls is True
    assert settings.check_external_links is False
    assert settings.require_authorization is True


def test_from_mapping_coerces_types():
    settings = Settings.from_mapping(
        {"timeout": "5.5", "max_requests": "20", "verify_tls": "no"}
    )
    assert settings.timeout == 5.5
    assert settings.max_requests == 20
    assert settings.verify_tls is False


def test_unknown_setting_is_rejected_in_strict_mode():
    with pytest.raises(ConfigurationError):
        Settings.from_mapping({"nope": 1})


def test_invalid_setting_is_ignored_in_lenient_mode():
    settings = Settings()
    settings.apply_mapping({"timeout": "not-a-number"}, strict=False)
    assert settings.timeout == 10.0


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("timeout", 0),
        ("timeout", 1000),
        ("max_requests", 0),
        ("max_requests", 10_000),
        ("max_links", 0),
        ("user_agent", ""),
        ("user_agent", "a\nb"),
        ("max_pages", "abc"),
    ],
)
def test_coerce_rejects_out_of_range_values(key, value):
    with pytest.raises(ConfigurationError):
        coerce_setting(key, value)


def test_coerce_accepts_booleans_and_numbers():
    assert coerce_setting("verify_tls", "YES") is True
    assert coerce_setting("check_external_links", 0) is False
    assert coerce_setting("max_requests", 3.0) == 3


def test_parse_set_overrides():
    overrides = parse_set_overrides(["timeout=3.5", "verify_tls=no"])
    assert overrides == {"timeout": 3.5, "verify_tls": False}


def test_parse_set_overrides_rejects_malformed_pair():
    with pytest.raises(ConfigurationError):
        parse_set_overrides(["timeout"])


def test_save_and_load_roundtrip(tmp_path):
    path = tmp_path / "config.json"
    settings = Settings(timeout=7.5, max_links=12, authorization_accepted=True)
    saved = settings.save(path)
    assert saved == path
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload["config_version"] == 2
    assert payload["timeout"] == 7.5

    loaded = Settings.load(path)
    assert loaded.timeout == 7.5
    assert loaded.max_links == 12
    assert loaded.authorization_accepted is True


def test_load_ignores_corrupt_file(tmp_path):
    path = tmp_path / "config.json"
    path.write_text("{not json", encoding="utf-8")
    assert Settings.load(path).timeout == 10.0


def test_load_ignores_non_object_json(tmp_path):
    path = tmp_path / "config.json"
    path.write_text("[1, 2]", encoding="utf-8")
    assert Settings.load(path).timeout == 10.0


def test_with_overrides_does_not_mutate_original():
    original = Settings()
    updated = original.with_overrides(timeout=2, max_requests=None)
    assert updated.timeout == 2.0
    assert original.timeout == 10.0


def test_config_path_uses_isolated_home():
    assert config_path().parent.name == "home"
