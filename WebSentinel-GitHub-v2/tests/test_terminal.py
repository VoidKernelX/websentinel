"""Terminal capability detection and the WIRED TERMINAL line-input contract."""

from __future__ import annotations

import io
import sys

from rich.console import Console

from websentinel.ui import terminal
from websentinel.ui.theme import SENTINEL_THEME

WIRED_ENV = {
    "WIRED_TERMINAL": "1",
    "WIRED_TERMINAL_INTERACTIVE": "1",
    "WIRED_TERMINAL_CAPABILITIES": "line-input,plain-text,utf-8",
}


class _Stream:
    def __init__(self, *, tty: bool = False, closed: bool = False):
        self._tty = tty
        self.closed = closed

    def isatty(self) -> bool:
        return self._tty


def _console(*, is_terminal: bool) -> Console:
    return Console(
        file=io.StringIO(),
        force_terminal=is_terminal,
        theme=SENTINEL_THEME,
    )


def test_wired_marker_enables_line_input(monkeypatch):
    monkeypatch.setattr(sys, "stdin", _Stream())
    assert terminal.has_line_input(WIRED_ENV) is True


def test_wired_marker_requires_the_line_input_capability(monkeypatch):
    monkeypatch.setattr(sys, "stdin", _Stream())
    env = dict(WIRED_ENV)
    env["WIRED_TERMINAL_CAPABILITIES"] = "plain-text"
    assert terminal.has_line_input(env) is False


def test_plain_pipe_stays_non_interactive(monkeypatch):
    monkeypatch.setattr(sys, "stdin", _Stream())
    assert terminal.has_line_input({}) is False


def test_generic_opt_in_enables_line_input(monkeypatch):
    monkeypatch.setattr(sys, "stdin", _Stream())
    assert terminal.has_line_input({"WEBSENTINEL_INTERACTIVE": "true"}) is True


def test_closed_stdin_is_not_interactive(monkeypatch):
    monkeypatch.setattr(sys, "stdin", _Stream(closed=True))
    assert terminal.has_line_input(WIRED_ENV) is False


def test_real_terminal_is_interactive_without_markers(monkeypatch):
    monkeypatch.setattr(sys, "stdin", _Stream(tty=True))
    assert terminal.is_interactive(_console(is_terminal=True), {}) is True


def test_pipe_console_is_interactive_with_wired_marker(monkeypatch):
    monkeypatch.setattr(sys, "stdin", _Stream())
    assert terminal.is_interactive(_console(is_terminal=False), WIRED_ENV) is True


def test_pipe_console_is_not_interactive_without_marker(monkeypatch):
    monkeypatch.setattr(sys, "stdin", _Stream())
    assert terminal.is_interactive(_console(is_terminal=False), {}) is False
