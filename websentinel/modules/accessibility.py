"""Basic accessibility checks (passive HTML)."""

from __future__ import annotations

from typing import Any
from urllib.parse import urljoin

from bs4 import BeautifulSoup

from websentinel.core.http import SafeHttpClient
from websentinel.modules._base import clamp_score, make_issue, normalize_recommendations


def analyze_accessibility(url: str, client: SafeHttpClient) -> dict[str, Any]:
    result = client.get(url)
    response = result.response
    try:
        body, _ = client.read_text(result, max_bytes=client.settings.max_response_bytes, truncate=True, close=True)
    finally:
        try: response.close()
        except Exception: pass
    soup = BeautifulSoup(body, "html.parser")
    issues=[]; recs=[]; score=100

    html_tag = soup.find("html")
    lang = html_tag.get("lang") if html_tag else None
    if not lang or not str(lang).strip():
        score -= 10
        issues.append(make_issue("medium","Missing html lang","<html> tag is missing lang attribute.","Add a valid lang attribute to the <html> element."))
        recs.append({"severity":"medium","priority":"medium","module":"accessibility","recommendation":"Add lang attribute to the <html> element."})

    images = soup.find_all("img")
    imgs_no_alt = [urljoin(result.url, str(i.get("src") or ""))[:300] for i in images if i.get("alt") is None]
    if imgs_no_alt:
        score -= min(20, 2*len(imgs_no_alt))
        issues.append(make_issue("high","Images missing alt attribute",f"{len(imgs_no_alt)} image(s) missing alt attribute.","Add alt attributes; use empty alt for decorative images."))
        recs.append({"severity":"high","priority":"high","module":"accessibility","recommendation":"Add alt attributes to images."})

    inputs = soup.find_all(["input","select","textarea"])
    form_fields=[]; unlabeled=0
    for inp in inputs:
        typ = str(inp.get("type") or "").lower()
        if typ in {"hidden","submit","button","image","reset"}: continue
        form_fields.append(inp)
        has_label=False
        inp_id = inp.get("id")
        if inp_id and soup.find("label", attrs={"for": inp_id}): has_label=True
        if inp.find_parent("label"): has_label=True
        if inp.get("aria-label") or inp.get("aria-labelledby") or inp.get("title"): has_label=True
        if not has_label: unlabeled += 1
    if unlabeled:
        score -= min(20, 3*unlabeled)
        issues.append(make_issue("high","Form controls without labels",f"{unlabeled} form control(s) may lack accessible labels.","Associate labels with form controls using <label for>, wrapping label, or aria-label."))
        recs.append({"severity":"high","priority":"high","module":"accessibility","recommendation":"Provide accessible labels for form controls."})

    headings = [f"h{i}" for i in range(1,7) if soup.find(f"h{i}")]
    if not headings:
        score -= 10
        issues.append(make_issue("medium","No heading structure","No H1-H6 headings found.","Use semantic heading structure to organize content."))

    title = soup.find("title")
    if not title or not title.get_text(strip=True):
        score -= 10
        issues.append(make_issue("medium","Missing page title","Page has no title.","Add a descriptive <title> element."))

    links_missing = []
    for a in soup.find_all("a"):
        txt = a.get_text(" ", strip=True)
        aria = a.get("aria-label")
        if not txt and not aria and not a.find("img", alt=True):
            links_missing.append(a.get("href") or "")
    if links_missing:
        score -= min(10, len(links_missing))
        issues.append(make_issue("medium","Links without accessible name",f"{len(links_missing)} link(s) may lack accessible names.","Ensure links have visible text or aria-label."))

    return {"url":result.url,"status_code":response.status_code,"html_lang":lang,"title_present":bool(title and title.get_text(strip=True)),"heading_levels_present":headings,"images_total":len(images),"images_missing_alt_count":len(imgs_no_alt),"images_missing_alt":imgs_no_alt[:50],"form_controls_checked":len(form_fields),"form_controls_unlabeled":unlabeled,"links_missing_name_count":len(links_missing),"score":clamp_score(score),"criteria":["html lang","image alt attributes","form labels","heading structure","page title","link accessible names"],"issues":issues,"recommendations":normalize_recommendations(recs),"limitations":["Basic passive checks only; not a full WCAG audit.","Does not evaluate keyboard behavior, contrast, ARIA correctness, or dynamic content."]}
