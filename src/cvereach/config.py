"""Project configuration from ``cvereach.toml`` supplying scan defaults."""

from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Any

CONFIG_NAME = "cvereach.toml"

_STRING_KEYS = (
    "vulns",
    "graph",
    "out",
    "source",
    "lang",
    "ignore",
    "baseline",
    "enrichment",
    "policy",
    "fail_on",
    "match",
)
_NUMBER_KEYS = ("min_symbol_coverage", "epss_threshold")
_LIST_KEYS = ("sbom", "root", "formats")


class ConfigError(ValueError):
    """Raised when the project configuration cannot be read or validated."""


def find_config(start: Path | None = None) -> Path | None:
    """Return the nearest ``cvereach.toml`` walking up from *start*."""
    current = (start or Path.cwd()).resolve()
    for directory in (current, *current.parents):
        candidate = directory / CONFIG_NAME
        if candidate.is_file():
            return candidate
    return None


def load_config(path: Path | None) -> dict[str, Any]:
    """Load scan defaults from a configuration file, returning an empty map when absent."""
    if path is None:
        return {}
    try:
        raw = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise ConfigError(f"cannot read config {path}: {exc}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"invalid TOML in {path}: {exc}") from exc

    table = raw.get("scan", raw)
    if not isinstance(table, dict):
        raise ConfigError("config [scan] section must be a table")

    settings: dict[str, Any] = {}
    for key in _STRING_KEYS:
        value = table.get(key)
        if isinstance(value, str) and value:
            settings[key] = value
    for key in _NUMBER_KEYS:
        value = table.get(key)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            settings[key] = float(value)
    for key in _LIST_KEYS:
        value = table.get(key)
        if isinstance(value, str):
            settings[key] = [value]
        elif isinstance(value, list) and all(isinstance(item, str) for item in value):
            settings[key] = list(value)
    return settings


def pick(option: Any, settings: dict[str, Any], key: str, default: Any = None) -> Any:
    """Return the command line value when given, otherwise the configured one."""
    if option is not None:
        return option
    return settings.get(key, default)
