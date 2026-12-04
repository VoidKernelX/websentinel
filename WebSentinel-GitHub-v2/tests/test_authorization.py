"""Authorization guard tests."""

from __future__ import annotations

import io

from rich.console import Console

from websentinel.authorization import ensure_authorization
from websentinel.config import Settings
from websentinel.ui.theme import SENTINEL_THEME


def _console():
    return Console(file=io.StringIO(), force_terminal=False, theme=SENTINEL_THEME)


def test_authorization_can_be_disabled():
    settings = Settings(require_authorization=False, authorization_accepted=False)
    assert ensure_authorization(settings, console=_console()) is True


def test_authorization_accepts_yes_flag():
    settings = Settings(require_authorization=True, authorization_accepted=False)
    assert ensure_authorization(settings, assume_yes=True, console=_console()) is True


def test_authorization_accepts_remembered_value():
    settings = Settings(require_authorization=True, authorization_accepted=True)
    assert ensure_authorization(settings, console=_console()) is True


def test_authorization_rejects_non_interactive_without_yes():
    settings = Settings(require_authorization=True, authorization_accepted=False)
    output = _console()
    assert ensure_authorization(settings, console=output) is False
    assert "Authorization confirmation is required" in output.file.getvalue()


def test_authorization_prompts_on_line_interactive_host(monkeypatch):
    monkeypatch.setenv("WIRED_TERMINAL", "1")
    monkeypatch.setenv("WIRED_TERMINAL_INTERACTIVE", "1")
    monkeypatch.setenv("WIRED_TERMINAL_CAPABILITIES", "line-input,plain-text,utf-8")
    monkeypatch.setattr(
        "websentinel.authorization.Confirm.ask", lambda *args, **kwargs: True
    )
    settings = Settings(require_authorization=True, authorization_accepted=False)

    assert ensure_authorization(settings, console=_console()) is True
    assert settings.authorization_accepted is True

