"""One-time authorization confirmation.

The confirmation is a guard-rail, not a licence: operators must still have
permission for every target they enter.
"""

from __future__ import annotations

from rich.console import Console
from rich.prompt import Confirm

from websentinel.config import Settings
from websentinel.core.errors import ConfigurationError
from websentinel.ui.components import authorization_panel, error, success, warning
from websentinel.ui.terminal import is_interactive
from websentinel.ui.theme import console as default_console


def ensure_authorization(
    settings: Settings,
    *,
    assume_yes: bool = False,
    console: Console = default_console,
) -> bool:
    if not settings.require_authorization:
        return True
    if assume_yes or settings.authorization_accepted:
        return True

    if not is_interactive(console):
        error(
            "Authorization confirmation is required. Re-run with --yes after "
            "confirming you are authorized to test this target.",
            console,
        )
        return False

    authorization_panel(console)
    try:
        confirmed = Confirm.ask(
            "I confirm I own this target or have explicit permission to test it",
            default=False,
            console=console,
        )
    except (EOFError, KeyboardInterrupt):
        console.print()
        return False

    if not confirmed:
        error("Authorization was not confirmed; no requests were sent.", console)
        return False

    settings.authorization_accepted = True
    try:
        settings.save()
        success("Authorization recorded for this machine (change it in Settings).", console)
    except ConfigurationError as exc:
        warning(f"Authorization accepted for this run, but it could not be saved: {exc}", console)
    return True
