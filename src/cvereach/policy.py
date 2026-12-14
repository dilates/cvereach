"""Organisation policy: which findings should break a build."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .models import Verdict
from .verdict import STATE_AFFECTED

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "none": 0, "unknown": 0}


class PolicyError(ValueError):
    """Raised when a policy document cannot be read or validated."""


@dataclass(frozen=True)
class Policy:
    """Thresholds applied to affected findings."""

    max_epss: float | None = None
    max_severity: str | None = None
    forbid_kev: bool = False
    require_suppression_reason: bool = True
    deny_packages: tuple[str, ...] = field(default_factory=tuple)


def _severity_rank(value: str | None) -> int:
    return SEVERITY_RANK.get((value or "unknown").lower(), 0)


def load_policy(path: Path | str) -> Policy:
    """Load a policy TOML document."""
    try:
        raw = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise PolicyError(f"cannot read policy {path}: {exc}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise PolicyError(f"invalid TOML in {path}: {exc}") from exc

    table: dict[str, Any] = raw.get("policy", raw)
    if not isinstance(table, dict):
        raise PolicyError("policy section must be a table")

    max_epss = table.get("max_epss")
    if max_epss is not None and not isinstance(max_epss, (int, float)):
        raise PolicyError("max_epss must be a number")
    max_severity = table.get("max_severity")
    if max_severity is not None and not isinstance(max_severity, str):
        raise PolicyError("max_severity must be a string")
    deny = table.get("deny_packages", [])
    if not isinstance(deny, list) or not all(isinstance(item, str) for item in deny):
        raise PolicyError("deny_packages must be a list of package names")

    return Policy(
        max_epss=float(max_epss) if isinstance(max_epss, (int, float)) else None,
        max_severity=max_severity,
        forbid_kev=bool(table.get("forbid_kev", False)),
        require_suppression_reason=bool(table.get("require_suppression_reason", True)),
        deny_packages=tuple(sorted(deny)),
    )


def evaluate(policy: Policy, verdicts: list[Verdict] | tuple[Verdict, ...]) -> list[str]:
    """Return one message per policy violation, in deterministic order."""
    violations: list[str] = []
    denied = {name.lower() for name in policy.deny_packages}
    for verdict in verdicts:
        label = f"{verdict.vuln_id} {verdict.component}@{verdict.version}"
        if verdict.component.lower() in denied:
            violations.append(f"{label}: package is denied by policy")
        if verdict.state != STATE_AFFECTED:
            if (
                policy.require_suppression_reason
                and verdict.suppressed
                and verdict.detail.rstrip().endswith(":")
            ):
                violations.append(f"{label}: suppression has no stated reason")
            continue
        if policy.forbid_kev and verdict.kev:
            violations.append(f"{label}: vulnerability is in CISA KEV")
        if (
            policy.max_epss is not None
            and verdict.epss is not None
            and verdict.epss > policy.max_epss
        ):
            violations.append(
                    f"{label}: EPSS {verdict.epss:.3f} exceeds {policy.max_epss:.3f}"
                )
        if policy.max_severity is not None:
            limit = _severity_rank(policy.max_severity)
            rank = _severity_rank(verdict.severity)
            if rank > limit:
                violations.append(
                    f"{label}: severity {verdict.severity or 'unknown'} exceeds {policy.max_severity}"
                )
    return violations
