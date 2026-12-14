"""Byte-reproducible facts document emitted next to every report."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

from cvereach import __version__
from cvereach.models import Component, Verdict, Vulnerability

SCHEMA_VERSION = 1
TOOL_NAME = "cvereach"


@dataclass
class FactsDoc:
    """The machine-readable record of a scan: the source of truth, not a summary."""

    session_id: str
    created_utc: str
    config: dict[str, Any] = field(default_factory=dict)
    components: list[Component] = field(default_factory=list)
    vulnerabilities: list[Vulnerability] = field(default_factory=list)
    verdicts: list[Verdict] = field(default_factory=list)
    stats: dict[str, Any] = field(default_factory=dict)
    changes: list[dict[str, Any]] = field(default_factory=list)

    def payload(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "tool": TOOL_NAME,
            "tool_version": __version__,
            "session": {
                "id": self.session_id,
                "created_utc": self.created_utc,
                "config": self.config,
            },
            "components": [item.to_dict() for item in self.components],
            "vulnerabilities": [item.to_dict() for item in self.vulnerabilities],
            "verdicts": [item.to_dict() for item in self.verdicts],
            "stats": self.stats,
            "changes": self.changes,
        }

    def to_json(self) -> str:
        """Serialise deterministically: sorted keys, fixed separators, trailing newline."""
        return json.dumps(
            self.payload(),
            sort_keys=True,
            indent=2,
            separators=(",", ": "),
            ensure_ascii=False,
        ) + "\n"

    def digest(self) -> str:
        """Stable digest of the facts, independent of session metadata."""
        payload = self.payload()
        payload["session"] = {"config": self.config}
        blob = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(blob).hexdigest()
