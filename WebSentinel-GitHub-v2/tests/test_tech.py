"""Passive technology detector tests."""

from __future__ import annotations

from websentinel.modules.tech import detect_technologies


def _names(data):
    return {tech["name"] for tech in data["technologies"]}


def test_detects_server_framework_and_javascript(client, local_site):
    data = detect_technologies(local_site.url + "/tech", client)
    names = _names(data)
    assert "Nginx" in names
    assert "PHP" in names
    assert "WordPress" in names
    assert "jQuery" in names
    assert data["detected_count"] == len(data["technologies"])
    assert data["server"] == "nginx/1.25.3"
    assert data["html_truncated"] is False


def test_detects_wordpress_from_generator(client, local_site):
    data = detect_technologies(local_site.url + "/", client)
    wordpress = next(tech for tech in data["technologies"] if tech["name"] == "WordPress")
    assert wordpress["category"] == "CMS"
    assert wordpress["confidence"] == "high"
    assert wordpress["version"] == "6.4.2"
    assert any("generator" in item.lower() for item in wordpress["evidence"])


def test_plain_page_has_no_false_positive_technologies(client, local_site):
    data = detect_technologies(local_site.url + "/ok", client)
    assert data["technologies"] == []
    assert data["detected_count"] == 0


def test_technology_list_is_sorted_by_confidence(client, local_site):
    data = detect_technologies(local_site.url + "/tech", client)
    ranks = {"high": 0, "medium": 1, "low": 2}
    values = [ranks[tech["confidence"]] for tech in data["technologies"]]
    assert values == sorted(values)
