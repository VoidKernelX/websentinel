"""Common module execution wrapper: timing, logging and error capture."""

from __future__ import annotations

import logging
import time
from datetime import datetime, timezone
from typing import Any, Callable

from websentinel.core.errors import WebSentinelError
from websentinel.core.models import ModuleResult

logger = logging.getLogger(__name__)


def run_module(
    module: str,
    target: str,
    func: Callable[..., dict[str, Any]],
    *args: Any,
    **kwargs: Any,
) -> ModuleResult:
    """Execute ``func`` and capture its outcome without aborting a full scan."""

    started_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    start = time.perf_counter()
    try:
        data = func(*args, **kwargs)
        try:
            from websentinel.core.enrich import enrich_module_data
            if isinstance(data, dict):
                data = enrich_module_data(module, data)
        except Exception:
            pass
        success = True
        error = None
        error_type = None
    except WebSentinelError as exc:
        logger.info("%s failed for %s: %s", module, target, exc)
        data = {}
        success = False
        error = str(exc)
        error_type = type(exc).__name__
    except Exception as exc:  # noqa: BLE001 - the CLI must never crash mid-scan
        logger.exception("Unexpected error in %s for %s", module, target)
        data = {}
        success = False
        error = f"Unexpected error: {exc}"
        error_type = type(exc).__name__
    duration_ms = int(round((time.perf_counter() - start) * 1000))
    return ModuleResult(
        module=module,
        target=target,
        success=success,
        started_at=started_at,
        duration_ms=duration_ms,
        data=data,
        error=error,
        error_type=error_type,
    )
