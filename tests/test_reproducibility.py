"""Reproducibility: identical inputs must yield byte-identical facts.json."""

from __future__ import annotations

import os
from pathlib import Path

from cvereach.models import ScanConfig
from cvereach.pipeline import run_scan

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def _config() -> ScanConfig:
    return ScanConfig(
        sbom=str(EXAMPLES / "sbom.json"),
        vulns=str(EXAMPLES / "vulns"),
        graph=str(EXAMPLES / "graph.json"),
    )


def test_facts_byte_identical() -> None:
    os.environ["SOURCE_DATE_EPOCH"] = "1700000000"
    try:
        first = run_scan(_config()).facts.to_json()
        second = run_scan(_config()).facts.to_json()
    finally:
        os.environ.pop("SOURCE_DATE_EPOCH", None)
    assert first == second


def test_digest_ignores_session_id() -> None:
    first = run_scan(_config()).facts
    second = run_scan(_config()).facts
    assert first.digest() == second.digest()


def test_expected_verdicts() -> None:
    outputs = run_scan(_config())
    states = {v.vuln_id: v.state for v in outputs.facts.verdicts}
    assert states["CVE-2022-1292"] == "affected"
    assert states["CVE-2022-37434"] == "not_affected"
    assert states["CVE-2022-0778"] == "not_affected"
    assert outputs.facts.stats["affected"] == 1
