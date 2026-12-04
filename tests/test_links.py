"""Bounded link checker tests."""

from __future__ import annotations

import pytest
from bs4 import BeautifulSoup

from websentinel.core.errors import NetworkError
from websentinel.modules.links import (
    _anchor_links,
    _classify_status,
    _looks_like_page,
    check_links,
)


def test_anchor_links_normalizes_and_ignores_non_http():
    html = """
    <html><body>
      <a href="/a">A</a>
      <a href="/a">A again</a>
      <a href="/a#fragment">A fragment</a>
      <a href="mailto:x@example.com">Mail</a>
      <a href="javascript:void(0)">JS</a>
      <a href="#top">Top</a>
      <a href="https://other.example/b">External</a>
    </body></html>
    """
    links = _anchor_links(BeautifulSoup(html, "html.parser"), "https://example.com/start")
    urls = [url for url, _text in links]
    assert urls == ["https://example.com/a", "https://other.example/b"]
    assert links[0][1] == "A"


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://example.com/", True),
        ("https://example.com/about", True),
        ("https://example.com/page.html", True),
        ("https://example.com/page.php", True),
        ("https://example.com/image.png", False),
        ("https://example.com/archive.zip", False),
    ],
)
def test_looks_like_page(url, expected):
    assert _looks_like_page(url) is expected


@pytest.mark.parametrize(
    ("status", "expected"),
    [(200, "ok"), (204, "ok"), (301, "redirect"), (404, "broken"), (None, "error")],
)
def test_classify_status(status, expected):
    assert _classify_status(status) == expected


def test_check_links_finds_broken_and_external_links(client, local_site):
    data = check_links(
        local_site.url + "/",
        client,
        settings=client.settings,
        check_external=False,
        max_pages=2,
        max_links=20,
    )
    summary = data["summary"]
    assert summary["pages_crawled"] == 2
    assert summary["internal"] >= 5
    assert summary["external"] == 1
    assert summary["broken"] >= 1
    assert summary["ok"] >= 1
    assert summary["blocked"] >= 1
    assert summary["not_checked"] == 1
    assert summary["external_checking_enabled"] is False

    by_url = {entry["url"]: entry for entry in data["links"]}
    broken = next(entry for entry in data["links"] if entry["status"] == "broken")
    assert broken["status_code"] == 404
    external = next(entry for entry in data["links"] if not entry["internal"])
    assert external["status"] == "not_checked"
    assert "disabled" in external["note"].lower()
    assert data["pages"][0]["links_found"] >= 6
    assert by_url[local_site.url + "/ok"]["status"] == "ok"


def test_link_limit_skips_extra_links(client, local_site):
    data = check_links(
        local_site.url + "/",
        client,
        settings=client.settings,
        check_external=False,
        max_pages=1,
        max_links=2,
    )
    summary = data["summary"]
    assert summary["checked"] <= 2
    assert summary["skipped"] >= 1
    skipped = [entry for entry in data["links"] if entry["status"] == "skipped"]
    assert skipped
    assert "Maximum link limit" in skipped[0]["note"]


def test_start_page_404_raises_network_error(client, local_site):
    with pytest.raises(NetworkError):
        check_links(
            local_site.url + "/missing",
            client,
            settings=client.settings,
            max_pages=1,
            max_links=5,
        )


def test_page_without_links_has_empty_summary(client, local_site):
    data = check_links(
        local_site.url + "/ok",
        client,
        settings=client.settings,
        max_pages=1,
        max_links=5,
    )
    assert data["summary"]["total_discovered"] == 0
    assert data["summary"]["checked"] == 0
    assert data["summary"]["pages_crawled"] == 1


def test_progress_callback_is_used(client, local_site):
    events = []
    check_links(
        local_site.url + "/",
        client,
        settings=client.settings,
        max_pages=2,
        max_links=3,
        on_progress=lambda phase, current, total: events.append((phase, current, total)),
    )
    assert any(phase == "crawl" for phase, _current, _total in events)
    assert any(phase == "check" for phase, _current, _total in events)
