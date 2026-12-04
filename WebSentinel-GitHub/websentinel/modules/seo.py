"""Basic SEO analysis."""

from __future__ import annotations

from typing import Any
from urllib.parse import urljoin

from bs4 import BeautifulSoup

from websentinel.core.http import SafeHttpClient
from websentinel.modules._base import clamp_score, make_issue, normalize_recommendations


def analyze_seo(url: str, client: SafeHttpClient) -> dict[str, Any]:
    result = client.get(url)
    response = result.response
    try:
        body, truncated = client.read_text(result, max_bytes=client.settings.max_response_bytes, truncate=True, close=True)
    finally:
        try:
            response.close()
        except Exception:
            pass
    soup = BeautifulSoup(body, "html.parser")
    title = soup.find("title")
    title_text = title.get_text(" ", strip=True) if title else ""
    meta_desc = soup.find("meta", attrs={"name": lambda v: str(v).lower() == "description"})
    desc = str(meta_desc.get("content", "")).strip() if meta_desc else ""
    canonical = soup.find("link", attrs={"rel": lambda v: "canonical" in [x.lower() for x in (v if isinstance(v, list) else [v]) if x]})
    canonical_href = urljoin(result.url, str(canonical.get("href"))) if canonical and canonical.get("href") else None
    robots_meta = soup.find("meta", attrs={"name": lambda v: str(v).lower() == "robots"})
    robots_content = str(robots_meta.get("content", "")).strip() if robots_meta else ""
    headings = {f"h{i}": len(soup.find_all(f"h{i}")) for i in range(1, 7)}
    images = soup.find_all("img")
    imgs_no_alt = []
    for img in images:
        alt = img.get("alt")
        if alt is None or not str(alt).strip():
            src = img.get("src") or img.get("data-src") or ""
            imgs_no_alt.append(urljoin(result.url, str(src))[:300])
    og = {}
    for m in soup.find_all("meta"):
        prop = str(m.get("property") or m.get("name") or "").lower()
        if prop.startswith("og:") and m.get("content"):
            og[prop] = str(m.get("content")).strip()[:300]
    sitemap_link = soup.find("link", attrs={"rel": lambda v: "sitemap" in [x.lower() for x in (v if isinstance(v, list) else [v]) if x]})
    sitemap_href = urljoin(result.url, str(sitemap_link.get("href"))) if sitemap_link and sitemap_link.get("href") else None

    issues = []
    recs = []
    score = 100
    if not title_text:
        score -= 20
        issues.append(make_issue("high", "Missing title", "Page has no <title>.", "Add a unique, descriptive title tag."))
        recs.append({"severity": "high", "priority": "high", "module": "seo", "recommendation": "Add a descriptive <title> tag."})
    elif len(title_text) < 15 or len(title_text) > 65:
        score -= 5
        issues.append(make_issue("low", "Title length not optimal", f"Title length is {len(title_text)} characters.", "Use a title around 15-65 characters."))
    if not desc:
        score -= 15
        issues.append(make_issue("medium", "Missing meta description", "Page has no meta description.", "Add a relevant meta description."))
        recs.append({"severity": "medium", "priority": "medium", "module": "seo", "recommendation": "Add a meta description for better search snippets."})
    elif len(desc) < 50 or len(desc) > 160:
        score -= 3
    if headings.get("h1", 0) == 0:
        score -= 10
        issues.append(make_issue("medium", "Missing H1", "No H1 heading found.", "Add a single clear H1 heading."))
        recs.append({"severity": "medium", "priority": "medium", "module": "seo", "recommendation": "Add an H1 heading describing the page."})
    elif headings.get("h1", 0) > 1:
        score -= 5
        issues.append(make_issue("low", "Multiple H1 headings", f"Found {headings['h1']} H1 headings.", "Use one primary H1 when possible."))
    if not canonical_href:
        score -= 5
        issues.append(make_issue("low", "Missing canonical", "No canonical link found.", "Add a canonical URL to avoid duplicate content ambiguity."))
    if imgs_no_alt:
        score -= min(15, len(imgs_no_alt))
        issues.append(make_issue("medium", "Images missing ALT", f"{len(imgs_no_alt)} image(s) missing alt text.", "Add descriptive alt attributes to images."))
        recs.append({"severity": "medium", "priority": "medium", "module": "seo", "recommendation": "Add alt text to images missing ALT attributes."})
    if not og:
        score -= 5
        issues.append(make_issue("low", "Missing Open Graph metadata", "No Open Graph tags found.", "Add Open Graph tags for social sharing."))
    if "noindex" in robots_content.lower():
        score -= 10
        issues.append(make_issue("medium", "Robots meta noindex", "Page contains noindex directive.", "Confirm noindex is intentional."))

    return {"url": result.url, "status_code": response.status_code, "title": title_text, "title_length": len(title_text), "meta_description": desc, "meta_description_length": len(desc), "canonical": canonical_href, "robots_meta": robots_content, "headings": headings, "images_total": len(images), "images_missing_alt": imgs_no_alt[:50], "images_missing_alt_count": len(imgs_no_alt), "open_graph": og, "sitemap_link": sitemap_href, "score": clamp_score(score), "criteria": ["Title presence/length", "Meta description", "H1 structure", "Canonical", "Image ALT", "Open Graph", "Robots meta directives"], "issues": issues, "recommendations": normalize_recommendations(recs), "limitations": ["SEO analysis is basic and based on initial HTML only.", "Does not evaluate content quality, backlinks, or JavaScript-rendered metadata."]}
