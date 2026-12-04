"""File-based diagnostics logging.

The CLI never dumps tracebacks to the terminal unless ``--verbose`` is used.
A rotating log file keeps unexpected failures debuggable without polluting
reports.
"""

from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler

from websentinel.config import default_log_dir

_CONFIGURED = False


def configure_logging(verbose: bool = False) -> None:
    global _CONFIGURED
    if _CONFIGURED:
        if verbose:
            logging.getLogger("websentinel").setLevel(logging.DEBUG)
        return

    logger = logging.getLogger("websentinel")
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)
    logger.propagate = False

    if verbose:
        console = logging.StreamHandler()
        console.setLevel(logging.DEBUG)
        console.setFormatter(
            logging.Formatter("%(levelname)-8s %(name)s: %(message)s")
        )
        logger.addHandler(console)

    try:
        directory = default_log_dir()
        directory.mkdir(parents=True, exist_ok=True)
        handler = RotatingFileHandler(
            directory / "websentinel.log",
            maxBytes=2_000_000,
            backupCount=3,
            encoding="utf-8",
        )
        handler.setLevel(logging.DEBUG)
        handler.setFormatter(
            logging.Formatter(
                "%(asctime)s %(levelname)-8s %(name)s [%(threadName)s] %(message)s"
            )
        )
        logger.addHandler(handler)
    except OSError:  # pragma: no cover - read-only hosts
        logger.addHandler(logging.NullHandler())

    _CONFIGURED = True
