"""Aggregate module results into a stable report document."""

from __future__ import annotations

from typing import Any, Iterable

from websentinel.constants import (
    APP_NAME,
    AUTHORIZATION_NOTICE,
    DISCLAIMER,
    PROJECT_URL,
    SCHEMA_VERSION,
    SEVERITY_ORDER,
    VERSION,
)
from websentinel.core.models import ModuleResult
from websentinel.utils.formatting import utc_timestamp


def _module_key_summary(result: ModuleResult) -> str:
    if not result.success:
        return result.error or "Module failed"
    data = result.data
    m = result.module
    if m == "scan":
        status = data.get("status_code")
        ms = data.get("response_ms")
        return f"HTTP {status} in {ms:.0f} ms" if isinstance(ms, (int, float)) else f"HTTP {status}"
    if m == "ssl":
        if data.get("valid"):
            days = data.get("validity", {}).get("days_remaining")
            return f"Valid certificate ({days} days remaining)"
        issues = data.get("issues") or []
        return issues[0].get("message") or issues[0].get("detail") if issues else "Certificate not valid"
    if m == "headers":
        return f"Grade {data.get('grade')} (score {data.get('score')}/100)"
    if m == "dns":
        return f"{data.get('total_records', 0)} record(s)"
    if m == "tech":
        return f"{data.get('detected_count', 0)} technology signal(s)"
    if m == "links":
        summary = data.get("summary", {})
        return f"{summary.get('broken', 0)} broken, {summary.get('ok', 0)} OK of {summary.get('checked', 0)} checked"
    if m == "intelligence":
        return f"HTTP {data.get('status_code')} - RDAP {'ok' if (data.get('rdap') or {}).get('available') else 'unavailable'}"
    if m in {"performance", "seo", "cookies", "privacy", "accessibility", "sitemap", "robots", "api"}:
        return f"Score {data.get('score', 0)}/100"
    return "Completed"


def _collect_recommendations(results: Iterable[ModuleResult]) -> list[dict[str, str]]:
    recommendations: list[dict[str, str]] = []
    seen: set[str] = set()

    def add(severity: str, module: str, text: str, priority: str | None = None) -> None:
        text = str(text).strip()
        key = text.casefold()
        if not text or key in seen:
            return
        seen.add(key)
        recommendations.append({"severity": severity, "priority": priority or severity, "module": module, "recommendation": text})

    for result in results:
        if not result.success:
            add("medium", result.module, f"Re-run the {result.label} when the service is reachable.")
            continue
        data = result.data
        for rec in data.get("recommendations") or []:
            if isinstance(rec, dict):
                add(str(rec.get("severity", "info")), str(rec.get("module", result.module)), str(rec.get("recommendation", "")), str(rec.get("priority", rec.get("severity", "info"))))
        if result.module == "headers":
            for check in data.get("checks", []):
                if isinstance(check, dict) and check.get("status") in {"fail", "warn"}:
                    add(str(check.get("severity", "medium")), "headers", str(check.get("recommendation", "")))
            for item in data.get("disclosure", []):
                if isinstance(item, dict) and item.get("recommendation"):
                    add(str(item.get("severity", "low")), "headers", str(item.get("recommendation", "")))
        if result.module == "ssl" and not data.get("valid") and not data.get("recommendations"):
            add("high", "ssl", "Install a valid, trusted certificate that matches the hostname and is not expired.")
        if result.module == "links":
            summary = data.get("summary", {})
            if summary.get("broken"):
                add("medium", "links", f"Fix or remove {summary['broken']} broken link(s) found by the link checker.")
        if result.module == "dns" and data.get("has_private_addresses"):
            add("medium", "dns", "Review why public DNS records expose private IP addresses.")
    recommendations.sort(key=lambda item: (SEVERITY_ORDER.get(item.get("severity", "info"), 9), item.get("module", ""), item.get("recommendation", "")))
    return recommendations


def _finding_counts(results: Iterable[ModuleResult]) -> dict[str, int]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for result in results:
        if not result.success:
            counts["medium"] += 1
            continue
        data = result.data
        issues = data.get("issues") or []
        if issues:
            for issue in issues:
                if isinstance(issue, dict):
                    sev = str(issue.get("severity", "info")).lower()
                    counts[sev] = counts.get(sev, 0) + 1
            continue
        if result.module == "headers":
            for check in data.get("checks", []):
                if isinstance(check, dict) and check.get("status") in {"fail", "warn"}:
                    sev = str(check.get("severity", "medium")).lower(); counts[sev] = counts.get(sev, 0) + 1
            for item in data.get("disclosure", []):
                if isinstance(item, dict):
                    sev = str(item.get("severity", "low")).lower(); counts[sev] = counts.get(sev, 0) + 1
        elif result.module == "ssl":
            for issue in data.get("issues", []):
                if isinstance(issue, dict):
                    sev = str(issue.get("severity", "medium")).lower(); counts[sev] = counts.get(sev, 0) + 1
        elif result.module == "links":
            summary = data.get("summary", {})
            if summary.get("broken"): counts["medium"] += min(10, int(summary["broken"]))
    return counts


def _infer_score(module: str, data: dict[str, Any]) -> int:
    v = data.get("score")
    if isinstance(v, (int, float)):
        return max(0, min(100, int(round(v))))
    if module == "ssl":
        if data.get("valid"):
            return 60 if (data.get("validity") or {}).get("expires_soon") else 100
        return 0
    if module == "headers":
        return int(data.get("score", 0)) if isinstance(data.get("score"), (int, float)) else 0
    if module == "links":
        summary = data.get("summary", {})
        checked = int(summary.get("checked") or 0)
        if checked <= 0: return 75
        bad = int(summary.get("broken") or 0) + int(summary.get("errors") or 0)
        return max(0, int(round(100 * (1 - bad / checked))))
    if module == "scan":
        if not data.get("ok"): return 50
        return 100 if data.get("https") else 80
    s = 100
    for i in data.get("issues") or []:
        if isinstance(i, dict):
            s -= {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 1}.get(str(i.get("severity", "info")).lower(), 2)
    return max(0, min(100, s))


def _category_scores(results: list[ModuleResult]) -> dict[str, int]:
    by = {r.module: r for r in results if r.success}
    def s(mod: str) -> int:
        r = by.get(mod)
        return _infer_score(mod, r.data) if r else 0

    sec_parts = []
    if "headers" in by: sec_parts.append((s("headers"), 45))
    if "ssl" in by: sec_parts.append((s("ssl"), 35))
    if "cookies" in by: sec_parts.append((s("cookies"), 20))
    if not sec_parts and "scan" in by: sec_parts.append((s("scan"), 100))
    security = int(round(sum(v*w for v,w in sec_parts)/sum(w for _,w in sec_parts))) if sec_parts else 0

    performance = s("performance") if "performance" in by else 0
    seo = s("seo") if "seo" in by else 0
    privacy = s("privacy") if "privacy" in by else 0
    accessibility = s("accessibility") if "accessibility" in by else 0

    cat_map = {"security": security, "performance": performance, "seo": seo, "privacy": privacy, "accessibility": accessibility}
    available = {k: v for k, v in cat_map.items() if any(m in by for m in {
        "security": ["headers", "ssl", "cookies", "scan"],
        "performance": ["performance"], "seo": ["seo"], "privacy": ["privacy"], "accessibility": ["accessibility"]
    }[k])}
    overall = int(round(sum(available.values())/len(available))) if available else 0
    if not available:
        comps = []
        if "headers" in by: comps.append((_infer_score("headers", by["headers"].data), 55))
        if "ssl" in by: comps.append((_infer_score("ssl", by["ssl"].data), 30))
        if "links" in by: comps.append((_infer_score("links", by["links"].data), 15))
        overall = int(round(sum(v*w for v,w in comps)/sum(w for _,w in comps))) if comps else (100 if not results or all(r.success for r in results) else 0)
    overall = max(0, min(100, overall))
    return {"security": security, "performance": performance, "seo": seo, "privacy": privacy, "accessibility": accessibility, "overall": overall}


def build_report(
    target: str,
    results: list[ModuleResult],
    *,
    scan_type: str = "full",
    duration_ms: int | None = None,
    generated_at: str | None = None,
) -> dict[str, Any]:
    """Build a JSON-serialisable report with score, findings and advice."""

    generated_at = generated_at or utc_timestamp()
    results = list(results)
    module_summaries: list[dict[str, Any]] = []
    for result in results:
        module_summaries.append({
            "module": result.module,
            "label": result.label,
            "success": result.success,
            "duration_ms": result.duration_ms,
            "summary": _module_key_summary(result),
            "error": result.error,
            "score": result.data.get("score") if result.success else None,
        })

    scores = _category_scores(results)
    score = scores.get("overall", 0)
    by_module = {r.module: r for r in results}
    scan_r = by_module.get("scan")
    if scan_r and not scan_r.success:
        score = max(0, score - 20)
    elif scan_r and scan_r.success and not scan_r.data.get("ok", True):
        score = max(0, score - 5)
    scores["overall"] = score
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 50 else "F"
    counts = _finding_counts(results)
    recommendations = _collect_recommendations(results)

    return {
        "schema_version": SCHEMA_VERSION,
        "generator": {"name": APP_NAME, "version": VERSION, "url": PROJECT_URL},
        "generated_at": generated_at,
        "scan_type": scan_type,
        "target": target,
        "duration_ms": duration_ms,
        "authorization_notice": AUTHORIZATION_NOTICE,
        "disclaimer": DISCLAIMER,
        "summary": {
            "score": score,
            "grade": grade,
            "scores": scores,
            "modules_total": len(results),
            "modules_successful": sum(1 for result in results if result.success),
            "modules_failed": sum(1 for result in results if not result.success),
            "finding_counts": counts,
            "recommendations": recommendations,
            "modules": module_summaries,
        },
        "results": {result.module: result.to_dict() for result in results},
    }
