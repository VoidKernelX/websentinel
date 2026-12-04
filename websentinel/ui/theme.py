"""Rich console, colour identity and Windows-friendly stream setup."""

from __future__ import annotations

import os
import sys

from rich.console import Console
from rich.theme import Theme

SENTINEL_THEME = Theme(
    {
        "sentinel.primary": "bold cyan",
        "sentinel.accent": "bright_cyan",
        "sentinel.title": "bold bright_white",
        "sentinel.muted": "grey62",
        "sentinel.border": "cyan",
        "sentinel.success": "bold green",
        "sentinel.warning": "bold yellow",
        "sentinel.error": "bold red",
        "sentinel.info": "bold blue",
        "sentinel.logo1": "bold bright_cyan",
        "sentinel.logo2": "bold cyan",
        "sentinel.logo3": "cyan",
        "sentinel.logo4": "blue",
        "sentinel.logo5": "bold blue",
        "sentinel.critical": "bold white on red",
        "sentinel.high": "bold red",
        "sentinel.medium": "yellow",
        "sentinel.low": "cyan",
        "sentinel.none": "grey62",
        "sentinel.url": "bright_blue underline",
    }
)


def _prepare_windows_streams() -> None:
    """Modern Windows terminals handle UTF-8; make legacy streams safe too."""

    if os.name != "nt":
        return
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except (AttributeError, ValueError, OSError):
            pass


_prepare_windows_streams()

console = Console(
    theme=SENTINEL_THEME,
    highlight=False,
    soft_wrap=False,
    emoji=False,
)


def set_no_color(enabled: bool) -> None:
    console.no_color = bool(enabled)


def set_quiet(enabled: bool) -> None:
    console.quiet = bool(enabled)
