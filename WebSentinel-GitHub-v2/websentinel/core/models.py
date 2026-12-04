"""Structured results shared by the CLI, modules and reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class ModuleResult:
    """Outcome of a single diagnostic module."""

    module: str
    target: str
    success: bool
    started_at: str
    duration_ms: int
    data: dict[str, Any] = field(default_factory=dict)
    error: str | None = None
    error_type: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @property
    def label(self) -> str:
        from websentinel.constants import MODULE_LABELS

        return MODULE_LABELS.get(self.module, self.module.title())

    @property
    def score(self) -> int | None:
        value = self.data.get("score")
        return int(value) if isinstance(value, (int, float)) else None

    @property
    def recommendations(self) -> list[dict[str, Any]]:
        recs = self.data.get("recommendations")
        return recs if isinstance(recs, list) else []

    @property
    def issues(self) -> list[dict[str, Any]]:
        issues = self.data.get("issues")
        return issues if isinstance(issues, list) else []

    @property
    def limitations(self) -> list[str]:
        lim = self.data.get("limitations")
        return [str(x) for x in lim] if isinstance(lim, list) else []
