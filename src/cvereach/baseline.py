"""Compare a scan against an earlier facts.json and report only what changed."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from .models import Verdict

KIND_NEW = "new"
KIND_CHANGED = "changed"
KIND_RESOLVED = "resolved"

_RANK = {KIND_NEW: 0, KIND_CHANGED: 1, KIND_RESOLVED: 2}


class BaselineError(ValueError):
    """Raised when a baseline document cannot be read."""


@dataclass(frozen=True)
class Change:
    """One difference between the current scan and the baseline."""

    vuln_id: str
    component_ref: str
    component: str
    version: str
    previous: str | None
    current: str | None
    kind: str

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-friendly mapping of the change."""
        return {
            "vuln_id": self.vuln_id,
            "component_ref": self.component_ref,
            "component": self.component,
            "version": self.version,
            "previous": self.previous,
            "current": self.current,
            "kind": self.kind,
        }


def load_baseline(path: str | Path | None) -> dict[tuple[str, str], str]:
    """Read a previous facts.json into a (vulnerability, component) -> state map."""
    if path is None:
        return {}
    file = Path(path)
    if not file.is_file():
        raise BaselineError(f"baseline not found: {file}")
    try:
        raw = json.loads(file.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise BaselineError(f"invalid baseline {file}: {exc}") from exc
    verdicts = raw.get("verdicts", [])
    if not isinstance(verdicts, list):
        raise BaselineError(f"invalid baseline {file}: 'verdicts' must be an array")
    result: dict[tuple[str, str], str] = {}
    for entry in verdicts:
        if not isinstance(entry, dict):
            continue
        vuln_id = str(entry.get("vuln_id", ""))
        component_ref = str(entry.get("component_ref", ""))
        state = str(entry.get("state", ""))
        if vuln_id and component_ref:
            result[(vuln_id, component_ref)] = state
    return result


def diff(verdicts: list[Verdict], baseline: dict[tuple[str, str], str]) -> list[Change]:
    """Return new, changed and resolved verdicts relative to the baseline."""
    changes: list[Change] = []
    seen: set[tuple[str, str]] = set()
    for verdict in verdicts:
        key = (verdict.vuln_id, verdict.component_ref)
        seen.add(key)
        previous = baseline.get(key)
        if previous is None:
            kind = KIND_NEW
        elif previous != verdict.state:
            kind = KIND_CHANGED
        else:
            continue
        changes.append(
            Change(
                vuln_id=verdict.vuln_id,
                component_ref=verdict.component_ref,
                component=verdict.component,
                version=verdict.version,
                previous=previous,
                current=verdict.state,
                kind=kind,
            )
        )
    for (vuln_id, component_ref), state in baseline.items():
        if (vuln_id, component_ref) in seen:
            continue
        changes.append(
            Change(
                vuln_id=vuln_id,
                component_ref=component_ref,
                component=component_ref,
                version="",
                previous=state,
                current=None,
                kind=KIND_RESOLVED,
            )
        )
    changes.sort(key=lambda item: (_RANK[item.kind], item.vuln_id, item.component_ref))
    return changes
