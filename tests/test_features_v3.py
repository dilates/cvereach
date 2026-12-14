"""Tests for the v0.3.0 output, policy, config and reporting features."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from pathlib import Path

from typer.testing import CliRunner

from cvereach import __version__
from cvereach.cli import app
from cvereach.config import find_config, load_config, pick
from cvereach.fixplan import build_plan
from cvereach.models import ScanConfig, Verdict
from cvereach.outputs import to_csv, to_junit, to_openvex
from cvereach.pipeline import run_scans
from cvereach.policy import Policy, evaluate, load_policy
from cvereach.verdict import (
    STATE_AFFECTED,
    STATE_NOT_AFFECTED,
    STATE_UNDER_INVESTIGATION,
)

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
RUNNER = CliRunner()


def _config(**kwargs: object) -> ScanConfig:
    base = {
        "sbom": str(EXAMPLES / "sbom.json"),
        "vulns": str(EXAMPLES / "vulns"),
        "graph": str(EXAMPLES / "graph.json"),
    }
    base.update(kwargs)
    return ScanConfig(**base)  # type: ignore[arg-type]


def _verdict(**kwargs: object) -> Verdict:
    base: dict[str, object] = {
        "vuln_id": "CVE-2024-0001",
        "component_ref": "pkg:pypi/demo@1.0.0",
        "component": "demo",
        "version": "1.0.0",
        "state": STATE_AFFECTED,
        "justification": "",
        "detail": "reachable via main -> demo (depth 1)",
    }
    base.update(kwargs)
    return Verdict(**base)  # type: ignore[arg-type]


def test_csv_header_and_rows() -> None:
    text = to_csv([_verdict(), _verdict(state=STATE_NOT_AFFECTED, vuln_id="CVE-2024-0002")])
    lines = text.strip().splitlines()
    assert lines[0].startswith("vuln_id,component,version,state")
    assert lines[1].startswith("CVE-2024-0001,demo,1.0.0,affected")
    assert len(lines) == 3


def test_csv_escapes_commas() -> None:
    text = to_csv([_verdict(detail="a, b")])
    assert '"a, b"' in text


def test_junit_counts() -> None:
    text = to_junit([_verdict(), _verdict(state=STATE_NOT_AFFECTED), _verdict(state=STATE_UNDER_INVESTIGATION)])
    suite = ET.fromstring(text)
    assert suite.tag == "testsuite"
    assert suite.get("tests") == "3"
    assert suite.get("failures") == "1"
    assert suite.get("skipped") == "2"
    assert len(suite.findall("testcase")) == 3


def test_openvex_statements() -> None:
    doc = to_openvex(
        [_verdict(), _verdict(state=STATE_NOT_AFFECTED, justification="code_not_reachable")],
        document_id="urn:uuid:test",
        timestamp="2026-01-01T00:00:00Z",
    )
    assert doc["@context"].startswith("https://openvex.dev")
    assert doc["@id"] == "urn:uuid:test"
    assert len(doc["statements"]) == 2
    affected, not_affected = doc["statements"]
    assert affected["status"] == "affected"
    assert affected["products"][0]["@id"] == "pkg:pypi/demo@1.0.0"
    assert not_affected["status"] == "not_affected"
    assert not_affected["justification"] == "code_not_reachable"


def test_policy_flags_kev_and_epss() -> None:
    policy = Policy(forbid_kev=True, max_epss=0.5)
    messages = evaluate(
        policy,
        [_verdict(kev=True), _verdict(vuln_id="CVE-2024-0002", epss=0.9)],
    )
    assert any("CISA KEV" in message for message in messages)
    assert any("EPSS" in message for message in messages)


def test_policy_flags_severity_and_denied_package() -> None:
    policy = Policy(max_severity="medium", deny_packages=("demo",))
    messages = evaluate(policy, [_verdict(severity="critical")])
    assert any("severity" in message for message in messages)
    assert any("denied" in message for message in messages)


def test_policy_requires_suppression_reason() -> None:
    policy = Policy(require_suppression_reason=True)
    verdict = _verdict(
        state=STATE_NOT_AFFECTED,
        suppressed=True,
        detail="suppressed by team:",
    )
    assert evaluate(policy, [verdict])


def test_policy_load(tmp_path: Path) -> None:
    path = tmp_path / "policy.toml"
    path.write_text(
        "[policy]\nforbid_kev = true\nmax_epss = 0.4\ndeny_packages = ['left-pad']\n",
        encoding="utf-8",
    )
    policy = load_policy(path)
    assert policy.forbid_kev is True
    assert policy.max_epss == 0.4
    assert policy.deny_packages == ("left-pad",)


def test_config_load_and_pick(tmp_path: Path) -> None:
    path = tmp_path / "cvereach.toml"
    path.write_text(
        "[scan]\nvulns = 'advisories'\nmatch = 'exact'\nmin_symbol_coverage = 0.5\n",
        encoding="utf-8",
    )
    settings = load_config(path)
    assert settings["match"] == "exact"
    assert pick("suffix", settings, "match") == "suffix"
    assert pick(None, settings, "match") == "exact"
    assert find_config(tmp_path) == path


def test_fixplan_groups_upgrades() -> None:
    plan = build_plan(
        [
            _verdict(fix="upgrade demo 1.0.0 -> 1.0.1"),
            _verdict(vuln_id="CVE-2024-0002", fix="upgrade demo 1.0.0 -> 1.0.1"),
            _verdict(vuln_id="CVE-2024-0003", component="other", fix=None),
        ]
    )
    assert plan.startswith("# Remediation plan")
    assert "## demo 1.0.0" in plan
    assert "upgrade demo 1.0.0 -> 1.0.1" in plan
    assert "no fixed release listed" in plan


def test_symbol_coverage_in_stats() -> None:
    outputs = run_scans([_config()])
    assert outputs.facts.stats["symbol_coverage"] == 1.0
    assert outputs.facts.stats["symbols_resolved"] == 3


def test_scan_writes_extra_formats(tmp_path: Path) -> None:
    result = RUNNER.invoke(
        app,
        [
            "scan",
            "--sbom",
            str(EXAMPLES / "sbom.json"),
            "--vulns",
            str(EXAMPLES / "vulns"),
            "--graph",
            str(EXAMPLES / "graph.json"),
            "--out",
            str(tmp_path),
            "--format",
            "csv",
            "--format",
            "junit",
            "--format",
            "openvex",
            "--fix-plan",
            "--fail-on",
            "none",
        ],
    )
    assert result.exit_code == 0, result.output
    assert (tmp_path / "report.csv").is_file()
    assert (tmp_path / "report.junit.xml").is_file()
    assert (tmp_path / "vex.openvex.json").is_file()
    assert (tmp_path / "fixes.md").is_file()


def test_min_symbol_coverage_gate(tmp_path: Path) -> None:
    result = RUNNER.invoke(
        app,
        [
            "scan",
            "--sbom",
            str(EXAMPLES / "sbom.json"),
            "--vulns",
            str(EXAMPLES / "vulns"),
            "--graph",
            str(EXAMPLES / "graph.json"),
            "--out",
            str(tmp_path),
            "--fail-on",
            "none",
            "--min-symbol-coverage",
            "2.0",
        ],
    )
    assert result.exit_code == 1


def test_list_and_explain(tmp_path: Path) -> None:
    outputs = run_scans([_config()])
    facts = tmp_path / "facts.json"
    facts.write_text(outputs.facts.to_json(), encoding="utf-8")

    listed = RUNNER.invoke(app, ["list", str(facts), "--state", "affected"])
    assert listed.exit_code == 0, listed.output
    assert "CVE-2022-1292" in listed.output

    explained = RUNNER.invoke(app, ["explain", "CVE-2022-1292", "--facts", str(facts)])
    assert explained.exit_code == 0, explained.output
    assert "CVE-2022-1292" in explained.output
    assert "reachable" in explained.output


def test_doctor_reports_inputs(tmp_path: Path) -> None:
    result = RUNNER.invoke(
        app,
        [
            "doctor",
            "--sbom",
            str(EXAMPLES / "sbom.json"),
            "--vulns",
            str(EXAMPLES / "vulns"),
            "--graph",
            str(EXAMPLES / "graph.json"),
        ],
    )
    assert result.exit_code == 0, result.output
    assert "sbom" in result.output


def test_version() -> None:
    result = RUNNER.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert __version__ in result.output


def test_facts_json_still_parses() -> None:
    outputs = run_scans([_config()])
    payload = json.loads(outputs.facts.to_json())
    assert payload["tool"] == "cvereach"
    assert payload["stats"]["affected"] == 1
