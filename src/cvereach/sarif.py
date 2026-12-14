"""Render verdicts as SARIF 2.1.0 with reachability and exploitability properties."""

from __future__ import annotations

from typing import Any

from . import __version__
from .models import Verdict
from .verdict import STATE_AFFECTED, STATE_NOT_AFFECTED, STATE_UNDER_INVESTIGATION

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
URI = "https://github.com/dilates/cvereach"
LEVELS = {
    STATE_AFFECTED: "error",
    STATE_UNDER_INVESTIGATION: "warning",
    STATE_NOT_AFFECTED: "note",
}
DESCRIPTIONS = {
    STATE_AFFECTED: "Vulnerable code is reachable from an entry point.",
    STATE_UNDER_INVESTIGATION: "No call graph evidence; reachability unknown.",
    STATE_NOT_AFFECTED: "Vulnerable code is absent or unreachable.",
}


def _properties(verdict: Verdict) -> dict[str, Any]:
    properties: dict[str, Any] = {
        "state": verdict.state,
        "component": verdict.component,
        "version": verdict.version,
        "justification": verdict.justification,
        "confidence": verdict.confidence,
    }
    if verdict.usage:
        properties["usage"] = verdict.usage
    if verdict.epss is not None:
        properties["epss"] = verdict.epss
    if verdict.kev is not None:
        properties["kev"] = verdict.kev
    if verdict.fix:
        properties["fix"] = verdict.fix
    if verdict.introduced_by:
        properties["introducedBy"] = list(verdict.introduced_by)
    if verdict.suppressed and verdict.original_state:
        properties["suppressedFrom"] = verdict.original_state
    return properties


def build_sarif(verdicts: list[Verdict]) -> dict[str, Any]:
    """Build a SARIF log with one rule per advisory and one result per verdict."""
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for verdict in verdicts:
        level = LEVELS.get(verdict.state, "warning")
        rule = rules.setdefault(
            verdict.vuln_id,
            {
                "id": verdict.vuln_id,
                "name": verdict.vuln_id,
                "shortDescription": {"text": f"Advisory {verdict.vuln_id}"},
                "defaultConfiguration": {"level": level},
                "help": {"text": DESCRIPTIONS.get(verdict.state, "Unclassified finding.")},
            },
        )
        if verdict.state == STATE_AFFECTED:
            rule["defaultConfiguration"]["level"] = "error"
        locations: list[dict[str, Any]] = [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": f"pkg:{verdict.component}@{verdict.version}"},
                },
            }
        ]
        if verdict.reach is not None and verdict.reach.matched_node:
            locations[0]["logicalLocations"] = [{"name": verdict.reach.matched_node}]
        results.append(
            {
                "ruleId": verdict.vuln_id,
                "level": level,
                "message": {"text": f"{verdict.component}@{verdict.version}: {verdict.detail}"},
                "locations": locations,
                "properties": _properties(verdict),
            }
        )
    return {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "cvereach",
                        "version": __version__,
                        "informationUri": URI,
                        "rules": [rules[key] for key in sorted(rules)],
                    }
                },
                "results": sorted(results, key=lambda item: (item["ruleId"], item["message"]["text"])),
            }
        ],
    }
