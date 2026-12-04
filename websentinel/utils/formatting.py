"""Small formatting helpers shared by the CLI and reports."""

from __future__ import annotations

from datetime import datetime, timezone


def human_bytes(value: int | float | None) -> str:
    if value is None:
        return "-"
    number = float(value)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(number) < 1024 or unit == "TB":
            if unit == "B":
                return f"{int(number)} B"
            return f"{number:.1f} {unit}"
        number /= 1024
    return f"{number:.1f} TB"


def human_duration(milliseconds: float | None) -> str:
    if milliseconds is None:
        return "-"
    value = float(milliseconds)
    if value < 1:
        return "<1 ms"
    if value < 1000:
        return f"{value:.0f} ms"
    seconds = value / 1000
    if seconds < 60:
        return f"{seconds:.2f} s"
    minutes, seconds = divmod(seconds, 60)
    return f"{int(minutes)}m {seconds:.0f}s"


def utc_timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def local_timestamp() -> str:
    return datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")


def truncate(text: str, length: int = 120) -> str:
    text = " ".join(str(text).split())
    if len(text) <= length:
        return text
    return text[: max(0, length - 1)].rstrip() + "…"
