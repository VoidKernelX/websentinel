"""Shared helpers for analysis modules."""

from __future__ import annotations

from typing import Any


def clamp_score(value: float | int) -> int:
    return max(0, min(100, int(round(value))))


def make_issue(severity: str, title: str, detail: str, recommendation: str, *, priority: str | None = None) -> dict[str, Any]:
    return {
        "severity": severity,
        "priority": priority or severity,
        "title": title,
        "detail": detail,
        "recommendation": recommendation,
    }


def make_recommendation(severity: str, module: str, text: str, *, priority: str | None = None) -> dict[str, Any]:
    return {
        "severity": severity,
        "priority": priority or severity,
        "module": module,
        "recommendation": text,
    }


def score_from_checks(checks: list[dict[str, Any]], *, default: int = 100) -> int:
    if not checks:
        return default
    total = sum(float(c.get("weight", 0)) for c in checks)
    if total <= 0:
        return default
    earned = sum(float(c.get("earned", 0)) for c in checks)
    return clamp_score(100 * earned / total)


def normalize_recommendations(recs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for r in recs:
        text = str(r.get("recommendation", "")).strip()
        key = text.casefold()
        if not text or key in seen:
            continue
        seen.add(key)
        out.append({
            "severity": str(r.get("severity", "info")),
            "priority": str(r.get("priority", r.get("severity", "info"))),
            "module": str(r.get("module", "")),
            "recommendation": text,
        })
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    out.sort(key=lambda x: (order.get(x["severity"], 9), x["module"], x["recommendation"]))
    return out
