"""Smoke tests for new WebSentinel modules."""

from __future__ import annotations

from websentinel.modules.intelligence import analyze_intelligence
from websentinel.modules.performance import analyze_performance
from websentinel.modules.seo import analyze_seo
from websentinel.modules.cookies import analyze_cookies
from websentinel.modules.privacy import analyze_privacy
from websentinel.modules.accessibility import analyze_accessibility
from websentinel.modules.sitemap import analyze_sitemap
from websentinel.modules.robots import analyze_robots
from websentinel.modules.api import analyze_api


def _assert_common(data):
    assert isinstance(data, dict)
    assert "score" in data
    assert 0 <= int(data["score"]) <= 100
    assert isinstance(data.get("criteria", []), list)
    assert isinstance(data.get("issues", []), list)
    assert isinstance(data.get("recommendations", []), list)
    assert isinstance(data.get("limitations", []), list)


def test_intelligence_module(client, local_site):
    data = analyze_intelligence(local_site.url + "/ok", client)
    _assert_common(data)
    assert data["domain"]
    assert "rdap" in data


def test_performance_module(client, local_site):
    data = analyze_performance(local_site.url + "/ok", client)
    _assert_common(data)
    assert "response_ms" in data
    assert "resource_count" in data


def test_seo_module(client, local_site):
    data = analyze_seo(local_site.url + "/ok", client)
    _assert_common(data)
    assert "title" in data
    assert "headings" in data


def test_cookies_module(client, local_site):
    data = analyze_cookies(local_site.url + "/headers", client)
    _assert_common(data)
    assert "cookies" in data


def test_privacy_module(client, local_site):
    data = analyze_privacy(local_site.url + "/ok", client)
    _assert_common(data)
    assert "third_party_hosts" in data


def test_accessibility_module(client, local_site):
    data = analyze_accessibility(local_site.url + "/ok", client)
    _assert_common(data)
    assert "images_missing_alt_count" in data


def test_sitemap_module(client, local_site):
    data = analyze_sitemap(local_site.url + "/ok", client)
    _assert_common(data)
    assert "sitemap_found" in data


def test_robots_module(client, local_site):
    data = analyze_robots(local_site.url + "/ok", client)
    _assert_common(data)
    assert "found" in data


def test_api_module(client, local_site):
    data = analyze_api(local_site.url + "/ok", client)
    _assert_common(data)
    assert "status_code" in data
