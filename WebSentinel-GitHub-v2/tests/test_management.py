"""Tests for management features."""

from __future__ import annotations

import json
from pathlib import Path

from websentinel.config import Settings
from websentinel.management.history import add_history_entry, list_history, clear_history, get_history_entry
from websentinel.management.compare import compare_reports
from websentinel.management.batch import load_targets, run_batch
from websentinel.management.watchlist import add_target, load_watchlist, remove_target, watch
from websentinel.management.plugins import install_plugin, list_plugins, set_plugin_enabled
from websentinel.management.export import export_history_csv


def _settings(tmp_path, monkeypatch):
    monkeypatch.setenv("WEBSENTINEL_HOME", str(tmp_path))
    return Settings.load()


def test_history_roundtrip(tmp_path, monkeypatch):
    s = _settings(tmp_path, monkeypatch)
    report = {"target":"https://example.com","generated_at":"2026-01-01T00:00:00+00:00","scan_type":"full","summary":{"score":90,"grade":"A","scores":{"overall":90},"modules_successful":1,"modules_failed":0}}
    entry = add_history_entry(s, report, {"json":"r.json"})
    assert entry["id"]
    items = list_history(s)
    assert len(items) == 1
    assert get_history_entry(s, entry["id"]) is not None
    assert clear_history(s) == 1
    assert list_history(s) == []


def test_compare_reports():
    a = {"target":"a","generated_at":"1","scan_type":"full","summary":{"score":80,"scores":{"overall":80,"security":80},"modules":[],"recommendations":[{"recommendation":"Fix A"}]}}
    b = {"target":"b","generated_at":"2","scan_type":"full","summary":{"score":90,"scores":{"overall":90,"security":90},"modules":[],"recommendations":[{"recommendation":"Fix B"}]}}
    cmp = compare_reports(a,b)
    assert cmp["scores"]["overall"]["delta"] == 10
    assert "fix b" in [x.lower() for x in cmp["recommendations_added"]]


def test_batch_load_and_run(tmp_path):
    f = tmp_path / "targets.txt"
    f.write_text("https://example.com\n#comment\nhttps://example.org\n", encoding="utf-8")
    targets = load_targets(f)
    assert len(targets) == 2
    s = Settings()
    res = run_batch(targets, s, lambda t, st: {"target": t, "summary": {"score": 100}})
    assert res["total"] == 2
    assert res["successful"] == 2


def test_watchlist(tmp_path, monkeypatch):
    s = _settings(tmp_path, monkeypatch)
    add_target(s, "https://example.com")
    items = load_watchlist(s)
    assert len(items) == 1
    snaps = watch(s, lambda url, st: {"summary": {"score": 100}}, iterations=1)
    assert len(snaps) == 1
    assert remove_target(s, "https://example.com") is True


def test_plugins(tmp_path, monkeypatch):
    s = _settings(tmp_path, monkeypatch)
    plugin = tmp_path / "myplug.py"
    plugin.write_text("PLUGIN_META={'id':'myplug','name':'My Plug','version':'1.0.0','description':'test'}\n", encoding="utf-8")
    meta = install_plugin(s, str(plugin))
    assert meta["id"] == "myplug"
    items = list_plugins(s)
    assert any(p["id"] == "myplug" for p in items)
    set_plugin_enabled(s, "myplug", True)
    items = list_plugins(s)
    assert any(p["id"] == "myplug" and p["enabled"] for p in items)


def test_export_history_csv(tmp_path):
    out = tmp_path / "hist.csv"
    p = export_history_csv([{"id":"1","generated_at":"now","target":"t","scan_type":"full","score":90,"grade":"A","modules_successful":1,"modules_failed":0}], out)
    assert p.exists()
    content = p.read_text(encoding="utf-8")
    assert "target" in content
