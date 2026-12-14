"""Persistent suppression entries with justification and expiry."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, replace
from datetime import date
from pathlib import Path

from .models import Verdict
from .verdict import STATE_AFFECTED, STATE_NOT_AFFECTED

JUSTIFICATIONS = frozenset(
    {
        "code_not_present",
        "code_not_reachable",
        "requires_configuration",
        "requires_dependency",
        "requires_environment",
        "protected_by_compiler",
        "protected_at_runtime",
        "protected_at_perimeter",
        "protected_by_mitigating_control",
    }
)
DEFAULT_JUSTIFICATION = "protected_by_mitigating_control"


class IgnoreError(ValueError):
    """Raised when a suppression file cannot be understood."""


@dataclass(frozen=True)
class Suppression:
    """One accepted-risk entry from .cvereach/ignore.toml."""

    vuln_id: str
    component: str = "*"
    justification: str = DEFAULT_JUSTIFICATION
    expires: str | None = None
    owner: str = ""
    reason: str = ""

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-friendly mapping of the entry."""
        return {
            "vuln_id": self.vuln_id,
            "component": self.component,
            "justification": self.justification,
            "expires": self.expires,
            "owner": self.owner,
            "reason": self.reason,
        }


def load_ignore(path: str | Path | None) -> list[Suppression]:
    """Read suppressions from a TOML file, returning an empty list when absent."""
    if path is None:
        return []
    file = Path(path)
    if not file.is_file():
        return []
    try:
        data = tomllib.loads(file.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise IgnoreError(f"invalid suppression file {file}: {exc}") from exc
    entries = data.get("suppress", [])
    if not isinstance(entries, list):
        raise IgnoreError(f"invalid suppression file {file}: 'suppress' must be an array")
    result: list[Suppression] = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise IgnoreError(f"invalid suppression entry in {file}: expected a table")
        vuln_id = str(entry.get("vuln_id", entry.get("id", ""))).strip()
        if not vuln_id:
            raise IgnoreError(f"invalid suppression entry in {file}: vuln_id is required")
        justification = str(entry.get("justification", DEFAULT_JUSTIFICATION))
        if justification not in JUSTIFICATIONS:
            raise IgnoreError(
                f"invalid justification {justification!r} for {vuln_id}; "
                f"expected one of {', '.join(sorted(JUSTIFICATIONS))}"
            )
        expires = entry.get("expires")
        result.append(
            Suppression(
                vuln_id=vuln_id,
                component=str(entry.get("component", "*")),
                justification=justification,
                expires=str(expires) if expires is not None else None,
                owner=str(entry.get("owner", "")),
                reason=str(entry.get("reason", "")),
            )
        )
    return result


def expired(suppression: Suppression, today: str) -> bool:
    """Return True when the suppression carries an expiry date that has passed."""
    return suppression.expires is not None and suppression.expires < today


def _matches(suppression: Suppression, verdict: Verdict) -> bool:
    return suppression.vuln_id == verdict.vuln_id and suppression.component in (
        "*",
        verdict.component,
        verdict.component_ref,
    )


def _detail(suppression: Suppression) -> str:
    owner = suppression.owner or "team"
    reason = suppression.reason or "risk accepted"
    text = f"suppressed by {owner}: {reason}"
    if suppression.expires is not None:
        text += f" (expires {suppression.expires})"
    return text


def apply(
    verdicts: list[Verdict],
    suppressions: list[Suppression],
    today: str | None = None,
) -> tuple[list[Verdict], list[str], int]:
    """Apply active suppressions to affected verdicts, re-checking expiry each run."""
    day = today or date.today().isoformat()
    warnings: list[str] = []
    active: list[Suppression] = []
    for suppression in suppressions:
        if expired(suppression, day):
            warnings.append(
                f"suppression for {suppression.vuln_id} expired on {suppression.expires}"
            )
            continue
        active.append(suppression)
    result: list[Verdict] = []
    applied = 0
    for verdict in verdicts:
        match = next((entry for entry in active if _matches(entry, verdict)), None)
        if match is not None and verdict.state == STATE_AFFECTED:
            applied += 1
            result.append(
                replace(
                    verdict,
                    state=STATE_NOT_AFFECTED,
                    justification=match.justification,
                    detail=_detail(match),
                    suppressed=True,
                    original_state=verdict.state,
                )
            )
        else:
            result.append(verdict)
    return result, warnings, applied
