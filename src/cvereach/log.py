"""Logging setup, shared by the CLI and library entry points."""

from __future__ import annotations

import json
import logging
import os
import sys
from typing import Any

LOG_FORMAT_ENV = "CVEREACH_LOG_FORMAT"


class _JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%SZ"),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        return json.dumps(payload, sort_keys=True)


def setup_logging(level: int = logging.INFO) -> None:
    """Install a single stderr handler using JSON or text per CVEREACH_LOG_FORMAT."""
    fmt = os.environ.get(LOG_FORMAT_ENV, "json").strip().lower()
    handler = logging.StreamHandler(sys.stderr)
    if fmt == "text":
        handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
    else:
        handler.setFormatter(_JsonFormatter())
    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(level)
