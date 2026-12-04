"""Persistent configuration and filesystem locations.

Configuration is stored as JSON in a per-user directory. ``WEBSENTINEL_HOME``
can be used to relocate both the configuration and the default report folder,
which is also useful in automated tests.
"""

from __future__ import annotations

import json
import logging
import os
import sys
import tempfile
from dataclasses import dataclass, field, fields, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping

from websentinel.constants import (
    MAX_CONCURRENCY,
    MAX_DELAY,
    MAX_LINKS,
    MAX_PAGES,
    MAX_REDIRECTS,
    MAX_REQUESTS,
    MAX_RESPONSE_BYTES,
    MAX_TIMEOUT,
    MAX_WATCH_INTERVAL,
    USER_AGENT,
)
from websentinel.core.errors import ConfigurationError

logger = logging.getLogger(__name__)

CONFIG_FILENAME = "config.json"
CONFIG_VERSION = 2


# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------


def base_dir() -> Path:
    """Return the per-user data directory for WebSentinel."""

    override = os.environ.get("WEBSENTINEL_HOME", "").strip()
    if override:
        return Path(override).expanduser()

    if os.name == "nt":
        root = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
        return Path(root) / "WebSentinel"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "WebSentinel"
    root = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(root) / "websentinel"


def config_path() -> Path:
    return base_dir() / CONFIG_FILENAME


def default_report_dir() -> str:
    return str(base_dir() / "reports")


def default_log_dir() -> Path:
    return base_dir() / "logs"


def default_history_dir() -> Path:
    return base_dir() / "history"


def default_plugins_dir() -> Path:
    return base_dir() / "plugins"


def default_watchlist_path() -> Path:
    return base_dir() / "watchlist.json"


def ensure_directories() -> None:
    """Create the data directories, ignoring permission problems.

    A read-only installation must still be able to run scans; reports can then
    be written to an explicit path chosen by the operator.
    """

    for directory in (
        base_dir(),
        default_log_dir(),
        Path(default_report_dir()),
        default_history_dir(),
        default_plugins_dir(),
    ):
        try:
            directory.mkdir(parents=True, exist_ok=True)
        except OSError:  # pragma: no cover - depends on host permissions
            logger.debug("Could not create directory %s", directory, exc_info=True)


# ---------------------------------------------------------------------------
# Settings model
# ---------------------------------------------------------------------------


@dataclass
class Settings:
    """Runtime configuration.

    Values are intentionally conservative: identifiable user agent, request
    delay, small request budget and external link checking disabled.
    """

    timeout: float = 10.0
    request_delay: float = 0.25
    max_requests: int = 200
    max_redirects: int = 5
    max_response_bytes: int = 2_000_000
    user_agent: str = USER_AGENT
    report_dir: str = field(default_factory=default_report_dir)
    check_external_links: bool = False
    max_pages: int = 3
    max_links: int = 50
    verify_tls: bool = True
    require_authorization: bool = True
    authorization_accepted: bool = False
    batch_concurrency: int = 3
    watch_interval: int = 300
    plugins_enabled: bool = True

    # -- derived values -----------------------------------------------------
    @property
    def connect_timeout(self) -> float:
        """Connection timeout is bounded so a black-holed host fails fast."""

        return max(1.0, min(float(self.timeout), 5.0))

    @property
    def report_path(self) -> Path:
        return Path(self.report_dir).expanduser()

    @property
    def history_path(self) -> Path:
        return default_history_dir()

    @property
    def plugins_path(self) -> Path:
        return default_plugins_dir()

    @property
    def watchlist_file(self) -> Path:
        return default_watchlist_path()

    # -- (de)serialization --------------------------------------------------
    def to_dict(self) -> dict[str, Any]:
        return {f.name: getattr(self, f.name) for f in fields(self)}

    @classmethod
    def from_mapping(cls, values: Mapping[str, Any]) -> "Settings":
        settings = cls()
        settings.apply_mapping(values, strict=True)
        return settings

    def apply_mapping(self, values: Mapping[str, Any], *, strict: bool = False) -> None:
        """Apply validated values to this instance.

        With ``strict=True`` an invalid value raises. Otherwise the invalid key
        is skipped so a partially corrupt config cannot prevent startup.
        """

        for key, value in values.items():
            if key not in SETTING_TYPES:
                if strict:
                    raise ConfigurationError(f"Unknown setting: {key}")
                logger.warning("Ignoring unknown setting %r", key)
                continue
            try:
                setattr(self, key, coerce_setting(key, value))
            except (ConfigurationError, TypeError, ValueError) as exc:
                if strict:
                    raise
                logger.warning("Ignoring invalid setting %s: %s", key, exc)

    def with_overrides(self, **overrides: Any) -> "Settings":
        clean = {k: v for k, v in overrides.items() if v is not None}
        if not clean:
            return replace(self)
        updated = replace(self)
        updated.apply_mapping(clean, strict=True)
        return updated

    # -- persistence --------------------------------------------------------
    @classmethod
    def load(cls, path: Path | None = None) -> "Settings":
        path = path or config_path()
        settings = cls()
        if not path.exists():
            return settings
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            logger.warning("Could not read configuration %s: %s", path, exc)
            return settings
        if not isinstance(payload, dict):
            logger.warning("Configuration %s is not a JSON object; using defaults", path)
            return settings
        settings.apply_mapping(payload, strict=False)
        return settings

    def save(self, path: Path | None = None) -> Path:
        path = path or config_path()
        payload = {"config_version": CONFIG_VERSION, **self.to_dict()}
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(
                prefix=".config-", suffix=".tmp", dir=str(path.parent)
            )
            try:
                with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                    json.dump(payload, handle, indent=2, ensure_ascii=False)
                    handle.write("\n")
                os.replace(tmp_name, path)
            except BaseException:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
                raise
        except OSError as exc:
            raise ConfigurationError(f"Could not save settings to {path}: {exc}") from exc
        return path


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------

SETTING_TYPES: dict[str, type] = {
    "timeout": float,
    "request_delay": float,
    "max_requests": int,
    "max_redirects": int,
    "max_response_bytes": int,
    "user_agent": str,
    "report_dir": str,
    "check_external_links": bool,
    "max_pages": int,
    "max_links": int,
    "verify_tls": bool,
    "require_authorization": bool,
    "authorization_accepted": bool,
    "batch_concurrency": int,
    "watch_interval": int,
    "plugins_enabled": bool,
}


@dataclass(frozen=True)
class SettingSpec:
    key: str
    label: str
    kind: str
    description: str
    minimum: float | None = None
    maximum: float | None = None


SETTING_SPECS: tuple[SettingSpec, ...] = (
    SettingSpec("timeout", "Request timeout (seconds)", "float", "Maximum time to wait for HTTP/TLS/DNS operations.", 1, MAX_TIMEOUT),
    SettingSpec("request_delay", "Delay between requests (seconds)", "float", "Polite pacing applied before every request.", 0, MAX_DELAY),
    SettingSpec("max_requests", "Maximum requests per run", "int", "Global budget shared by all modules in a diagnostic run.", 1, MAX_REQUESTS),
    SettingSpec("max_redirects", "Maximum redirects", "int", "Redirect hops followed before stopping.", 0, MAX_REDIRECTS),
    SettingSpec("max_response_bytes", "Maximum response size (bytes)", "int", "HTML bodies larger than this are truncated before analysis.", 100_000, MAX_RESPONSE_BYTES),
    SettingSpec("user_agent", "User-Agent", "str", "Identifiable User-Agent sent with every request."),
    SettingSpec("report_dir", "Report directory", "path", "Default folder for JSON, HTML and CSV reports."),
    SettingSpec("check_external_links", "Check external links", "bool", "Opt-in: verify links that leave the target site."),
    SettingSpec("max_pages", "Link checker: maximum pages", "int", "Maximum internal pages crawled when collecting links.", 1, MAX_PAGES),
    SettingSpec("max_links", "Link checker: maximum links", "int", "Maximum unique links verified per run.", 1, MAX_LINKS),
    SettingSpec("verify_tls", "Verify TLS certificates", "bool", "Keep enabled. Disabling is only for authorized self-signed test systems."),
    SettingSpec("require_authorization", "Require authorization confirmation", "bool", "Ask the operator to confirm permission before scanning."),
    SettingSpec("authorization_accepted", "Authorization remembered", "bool", "Whether the authorization notice was accepted on this machine."),
    SettingSpec("batch_concurrency", "Batch concurrency", "int", "Maximum concurrent targets during batch scans.", 1, MAX_CONCURRENCY),
    SettingSpec("watch_interval", "Watch interval (seconds)", "int", "Seconds between watchlist checks while watch mode is active.", 10, MAX_WATCH_INTERVAL),
    SettingSpec("plugins_enabled", "Enable plugins", "bool", "Allow explicitly installed plugins to be loaded."),
)

SETTING_SPEC_BY_KEY = {spec.key: spec for spec in SETTING_SPECS}


def coerce_setting(key: str, value: Any) -> Any:
    """Validate and normalise a single setting value."""

    spec = SETTING_SPEC_BY_KEY.get(key)
    if spec is None:
        raise ConfigurationError(f"Unknown setting: {key}")

    if spec.kind == "bool":
        if isinstance(value, bool):
            return value
        if isinstance(value, (int, float)) and value in (0, 1):
            return bool(value)
        if isinstance(value, str):
            lowered = value.strip().lower()
            if lowered in {"1", "true", "yes", "on"}:
                return True
            if lowered in {"0", "false", "no", "off"}:
                return False
        raise ConfigurationError(f"{key} must be true or false")

    if spec.kind in {"int", "float"}:
        try:
            number = int(value) if spec.kind == "int" else float(value)
        except (TypeError, ValueError) as exc:
            raise ConfigurationError(f"{key} must be a number") from exc
        if spec.kind == "int" and isinstance(value, float) and not value.is_integer():
            raise ConfigurationError(f"{key} must be a whole number")
        if number != number:  # NaN
            raise ConfigurationError(f"{key} must be a number")
        if spec.minimum is not None and number < spec.minimum:
            raise ConfigurationError(f"{key} must be >= {spec.minimum:g}")
        if spec.maximum is not None and number > spec.maximum:
            raise ConfigurationError(f"{key} must be <= {spec.maximum:g}")
        return number

    if spec.kind == "str":
        text = str(value).strip()
        if not text:
            raise ConfigurationError(f"{key} cannot be empty")
        if "\r" in text or "\n" in text:
            raise ConfigurationError(f"{key} cannot contain line breaks")
        if key == "user_agent" and len(text) > 300:
            raise ConfigurationError("user_agent is too long (maximum 300 characters)")
        return text

    if spec.kind == "path":
        text = str(value).strip()
        if not text:
            raise ConfigurationError(f"{key} cannot be empty")
        return str(Path(text).expanduser())

    raise ConfigurationError(f"Unsupported setting type for {key}")


def parse_set_overrides(pairs: Iterable[str]) -> dict[str, Any]:
    """Parse ``key=value`` pairs from the command line."""

    result: dict[str, Any] = {}
    for pair in pairs:
        key, separator, value = pair.partition("=")
        key = key.strip()
        if not separator or not key:
            raise ConfigurationError(f"Invalid setting override {pair!r}; use key=value")
        result[key] = coerce_setting(key, value)
    return result


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")
