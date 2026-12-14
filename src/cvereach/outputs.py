"""Alternate machine-readable outputs: CSV, JUnit XML and OpenVEX."""

from __future__ import annotations

import csv
import io
from collections.abc import Sequence
from typing import Any
from xml.etree import ElementTree

from . import __version__
from .models import Verdict
from .verdict import STATE_AFFECTED, STATE_NOT_AFFECTED

CSV_COLUMNS = (
    "vuln_id",
    "component",
    "version",
    "state",
    "confidence",
    "justification",
    "severity",
    "epss",
    "kev",
    "fix",
    "detail",
)

OPENVEX_CONTEXT = "https://openvex.dev/ns/v0.2.0"
OPENVEX_STATUS = {
    STATE_AFFECTED: "affected",
    STATE_NOT_AFFECTED: "not_affected",
    "under_investigation": "under_investigation",
}


def _product_ref(verdict: Verdict) -> str:
    if verdict.component_ref.startswith("pkg:"):
        return verdict.component_ref
    return f"pkg:generic/{verdict.component}@{verdict.version}"


def to_csv(verdicts: Sequence[Verdict]) -> str:
    """Render findings as CSV rows."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(CSV_COLUMNS)
    for verdict in verdicts:
        writer.writerow(
            (
                verdict.vuln_id,
                verdict.component,
                verdict.version,
                verdict.state,
                verdict.confidence,
                verdict.justification,
                verdict.severity or "",
                "" if verdict.epss is None else f"{verdict.epss:.3f}",
                "" if verdict.kev is None else str(verdict.kev).lower(),
                verdict.fix or "",
                verdict.detail,
            )
        )
    return buffer.getvalue()


def to_junit(verdicts: Sequence[Verdict], suite: str = "cvereach") -> str:
    """Render findings as a JUnit XML test suite."""
    affected = sum(1 for verdict in verdicts if verdict.state == STATE_AFFECTED)
    root = ElementTree.Element(
        "testsuite",
        {
            "name": suite,
            "tests": str(len(verdicts)),
            "failures": str(affected),
            "skipped": str(len(verdicts) - affected),
        },
    )
    for verdict in verdicts:
        case = ElementTree.SubElement(
            root,
            "testcase",
            {
                "classname": f"{verdict.component}@{verdict.version}",
                "name": verdict.vuln_id,
            },
        )
        message = f"{verdict.state}: {verdict.detail}"
        if verdict.state == STATE_AFFECTED:
            failure = ElementTree.SubElement(case, "failure", {"message": message})
            failure.text = verdict.detail
        elif verdict.state == STATE_NOT_AFFECTED:
            ElementTree.SubElement(case, "skipped", {"message": message})
        else:
            ElementTree.SubElement(case, "system-out").text = message
    ElementTree.indent(root)
    return ElementTree.tostring(root, encoding="unicode") + "\n"


def to_openvex(
    verdicts: Sequence[Verdict], document_id: str, timestamp: str
) -> dict[str, Any]:
    """Render verdicts as an OpenVEX document."""
    statements: list[dict[str, Any]] = []
    for verdict in verdicts:
        statement: dict[str, Any] = {
            "vulnerability": {"name": verdict.vuln_id},
            "products": [{"@id": _product_ref(verdict)}],
            "status": OPENVEX_STATUS.get(verdict.state, "under_investigation"),
            "impact_statement": verdict.detail,
        }
        if verdict.state == STATE_NOT_AFFECTED and verdict.justification:
            statement["justification"] = verdict.justification
        statements.append(statement)
    return {
        "@context": OPENVEX_CONTEXT,
        "@id": document_id,
        "author": "cvereach",
        "timestamp": timestamp,
        "version": 1,
        "tooling": f"cvereach {__version__}",
        "statements": statements,
    }
