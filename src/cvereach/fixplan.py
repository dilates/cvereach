"""Turn reachable findings into a grouped upgrade plan."""

from __future__ import annotations

from collections.abc import Sequence

from .models import Verdict
from .verdict import STATE_AFFECTED


def _risk(verdict: Verdict) -> tuple[int, float]:
    return (1 if verdict.kev else 0, verdict.epss or 0.0)


def build_plan(verdicts: Sequence[Verdict], title: str = "Remediation plan") -> str:
    """Render a markdown plan grouping each affected package by its fix."""
    affected = [verdict for verdict in verdicts if verdict.state == STATE_AFFECTED]
    lines = [f"# {title}", ""]
    if not affected:
        lines.extend(["No reachable vulnerabilities.", ""])
        return "\n".join(lines)

    groups: dict[tuple[str, str], list[Verdict]] = {}
    for verdict in affected:
        target = verdict.fix or "no fixed release listed"
        groups.setdefault((verdict.component, target), []).append(verdict)

    lines.append(
        f"{len(affected)} reachable finding(s) across {len(groups)} upgrade(s). "
        "Ordered by exploitability."
    )
    lines.append("")
    ordered = sorted(
        groups.items(),
        key=lambda item: (
            -max(_risk(verdict)[0] for verdict in item[1]),
            -max(_risk(verdict)[1] for verdict in item[1]),
            item[0],
        ),
    )
    for (component, target), items in ordered:
        version = items[0].version
        lines.append(f"## {component} {version}")
        lines.append("")
        lines.append(f"- Upgrade: {target}")
        for verdict in sorted(items, key=lambda item: item.vuln_id):
            tags: list[str] = []
            if verdict.kev:
                tags.append("KEV")
            if verdict.epss is not None:
                tags.append(f"EPSS {verdict.epss:.2f}")
            if verdict.severity:
                tags.append(verdict.severity)
            suffix = f" ({', '.join(tags)})" if tags else ""
            lines.append(f"- {verdict.vuln_id}{suffix}: {verdict.detail}")
        lines.append("")
    return "\n".join(lines)
