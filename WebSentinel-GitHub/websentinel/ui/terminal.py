"""Terminal capability detection for interactive prompts.

A real console with a TTY is interactive. Some terminal hosts (WIRED
TERMINAL) deliberately launch children with pipes so they can render the
output themselves, but they still forward each typed line to the child's
stdin. In that case ``isatty()`` is false even though ``input()`` works, so
the host advertises the capability through environment variables.

The contract is deliberately explicit: without the marker, a pipe stays
non-interactive and the CLI keeps its non-interactive behaviour.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Mapping

# Host that provides line-based input over pipes (WIRED TERMINAL).
HOST_ENV = "WIRED_TERMINAL"
INTERACTIVE_ENV = "WIRED_TERMINAL_INTERACTIVE"
CAPABILITIES_ENV = "WIRED_TERMINAL_CAPABILITIES"
# Generic opt-in for any other host that implements the same contract.
GENERIC_ENV = "WEBSENTINEL_INTERACTIVE"

LINE_INPUT = "line-input"

_TRUTHY = frozenset({"1", "true", "yes", "on"})


def _flag(environment: Mapping[str, str], name: str) -> bool:
    return environment.get(name, "").strip().lower() in _TRUTHY


def _stdin_available() -> bool:
    stream = sys.stdin
    return stream is not None and not getattr(stream, "closed", False)


def _stdin_is_tty() -> bool:
    try:
        return bool(sys.stdin.isatty())
    except (AttributeError, ValueError, OSError):
        return False


def has_line_input(environment: Mapping[str, str] | None = None) -> bool:
    """Whether the host forwards typed lines to this process over a pipe."""

    env = os.environ if environment is None else environment
    if _flag(env, GENERIC_ENV):
        return _stdin_available()
    if not _flag(env, INTERACTIVE_ENV):
        return False
    capabilities = env.get(CAPABILITIES_ENV, "").strip()
    if capabilities:
        offered = {item.strip() for item in capabilities.split(",")}
        if LINE_INPUT not in offered:
            return False
    return _stdin_available()


def is_interactive(console=None, environment: Mapping[str, str] | None = None) -> bool:
    """Whether prompts can safely read from the keyboard.

    A real TTY always works. Otherwise the host must explicitly advertise
    line input (see :func:`has_line_input`).
    """

    if console is not None:
        try:
            if console.is_terminal and _stdin_is_tty():
                return True
        except (AttributeError, ValueError, OSError):
            pass
    return has_line_input(environment)
