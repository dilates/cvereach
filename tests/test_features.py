"""Tests for the v0.2 feature set: graph building, usage, locks, suppression, enrichment."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from cvereach.advice import advise
from cvereach.advisories import fetch as fetch_advisories
from cvereach.baseline import KIND_CHANGED, KIND_NEW, KIND_RESOLVED, diff, load_baseline
from cvereach.enrich import fetch as fetch_enrichment
from cvereach.enrich import load_cache
from cvereach.graphbuild import build_graph, write_graph
from cvereach.ignore import apply, load_ignore
from cvereach.lockfiles import load_lockfile, sbom_from_lockfile
from cvereach.models import Component, ScanConfig, Verdict, Vulnerability
from cvereach.usage import IMPORTED, NOT_IMPORTED, detect_usage
from cvereach.verdict import STATE_AFFECTED, STATE_NOT_AFFECTED, decide


def _affected(vuln_id: str = "CVE-2022-1292", ref: str = "openssl@3.0.1") -> Verdict:
    return Verdict(
        vuln_id=vuln_id,
        component_ref=ref,
        component="openssl",
        version="3.0.1",
        state=STATE_AFFECTED,
        justification="",
        detail="reachable via main -> read",
    )


def test_usage_detects_imports(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "app.py").write_text("import requests\n", encoding="utf-8")
    assert detect_usage(tmp_path, "requests", "PyPI").status == IMPORTED
    assert detect_usage(tmp_path, "zlib", "PyPI").status == NOT_IMPORTED


def test_unused_dependency_is_not_affected(tmp_path: Path) -> None:
    (tmp_path / "main.py").write_text("print('hi')\n", encoding="utf-8")
    usage = detect_usage(tmp_path, "openssl", "PyPI")
    vuln = Vulnerability(
        id="CVE-1", package="openssl", ecosystem="PyPI", summary="x", symbols=("SSL_read",)
    )
    verdict = decide(Component("openssl@3.0.1", "openssl", "3.0.1"), vuln, None, "suffix", (), usage)
    assert verdict.state == STATE_NOT_AFFECTED
    assert verdict.justification == "code_not_present"


def test_graph_build_python(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(
        "def main():\n    helper()\n\ndef helper():\n    pass\n", encoding="utf-8"
    )
    graph, stats = build_graph(tmp_path)
    assert stats.language == "python"
    assert {node.name for node in graph.nodes} == {"main", "helper"}
    assert [(edge.frm, edge.to) for edge in graph.edges] == [
        ("py:app.py:main", "py:app.py:helper")
    ]
    assert graph.roots == ("py:app.py:main",)
    out = write_graph(graph, tmp_path / "graph.json")
    assert json.loads(out.read_text(encoding="utf-8"))["roots"] == ["py:app.py:main"]


def test_lockfile_to_sbom(tmp_path: Path) -> None:
    lock = {
        "name": "demo",
        "version": "1.0.0",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "demo", "version": "1.0.0", "dependencies": {"left-pad": "^1.0.0"}},
            "node_modules/left-pad": {"version": "1.3.0"},
        },
    }
    path = tmp_path / "package-lock.json"
    path.write_text(json.dumps(lock), encoding="utf-8")
    data = load_lockfile(path)
    assert data.format == "package-lock"
    assert [item.name for item in data.components] == ["demo", "left-pad"]
    assert data.graph.edges[0].frm == "pkg:npm/demo@1.0.0"
    assert data.graph.edges[0].to == "pkg:npm/left-pad@1.3.0"
    sbom = sbom_from_lockfile(path, name="demo")
    assert sbom["bomFormat"] == "CycloneDX"
    assert sbom["dependencies"][0]["dependsOn"] == ["pkg:npm/left-pad@1.3.0"]


def test_suppression_roundtrip(tmp_path: Path) -> None:
    config = tmp_path / "ignore.toml"
    config.write_text(
        '[[suppress]]\nid = "CVE-2022-1292"\njustification = "code_not_reachable"\n'
        'owner = "sec"\nreason = "guarded by proxy"\n',
        encoding="utf-8",
    )
    rules = load_ignore(config)
    verdicts, warnings, applied = apply([_affected()], rules, today="2026-01-01")
    assert warnings == []
    assert applied == 1
    assert verdicts[0].state == STATE_NOT_AFFECTED
    assert verdicts[0].suppressed is True
    assert verdicts[0].original_state == STATE_AFFECTED
    assert verdicts[0].justification == "code_not_reachable"


def test_expired_suppression_warns(tmp_path: Path) -> None:
    config = tmp_path / "ignore.toml"
    config.write_text(
        '[[suppress]]\nid = "CVE-2022-1292"\nexpires = "2025-01-01"\n', encoding="utf-8"
    )
    verdicts, warnings, applied = apply([_affected()], load_ignore(config), today="2026-01-01")
    assert applied == 0
    assert verdicts[0].state == STATE_AFFECTED
    assert "expired" in warnings[0]


def test_baseline_diff(tmp_path: Path) -> None:
    baseline = tmp_path / "facts.json"
    baseline.write_text(
        json.dumps(
            {
                "verdicts": [
                    {"vuln_id": "A", "component_ref": "a@1", "state": "not_affected"},
                    {
                        "vuln_id": "B",
                        "component_ref": "b@1",
                        "state": "under_investigation",
                    },
                    {"vuln_id": "D", "component_ref": "d@1", "state": "affected"},
                ]
            }
        ),
        encoding="utf-8",
    )
    loaded = load_baseline(baseline)
    changes = diff(
        [_affected("A", "a@1"), _affected("B", "b@1"), _affected("C", "c@1")], loaded
    )
    assert [change.kind for change in changes] == [
        KIND_NEW,
        KIND_CHANGED,
        KIND_CHANGED,
        KIND_RESOLVED,
    ]


def test_enrichment_cache_offline(tmp_path: Path) -> None:
    cache = tmp_path / "enrichment.json"
    cache.write_text(
        json.dumps({"epss": {"CVE-2022-1292": 0.97}, "kev": ["CVE-2022-1292"]}),
        encoding="utf-8",
    )
    loaded = load_cache(cache)
    assert loaded["CVE-2022-1292"].epss == pytest.approx(0.97)
    offline = fetch_enrichment(["CVE-2022-1292"], cache, offline=True)
    assert offline["CVE-2022-1292"].kev is True


def test_enrichment_fetch_merges(tmp_path: Path) -> None:
    def fetcher(url: str) -> object:
        if "epss" in url:
            return {"data": [{"cve": "CVE-1", "epss": "0.42"}]}
        return {"vulnerabilities": [{"cveID": "CVE-1"}]}

    cache = tmp_path / "enrichment.json"
    result = fetch_enrichment(["CVE-1"], cache, fetcher=fetcher, timestamp="2026-01-01T00:00:00Z")
    assert result["CVE-1"].epss == pytest.approx(0.42)
    assert result["CVE-1"].kev is True
    assert json.loads(cache.read_text(encoding="utf-8"))["kev"] == ["CVE-1"]


def test_advisory_fetch_writes_snapshot(tmp_path: Path) -> None:
    def fetcher(url: str, payload: dict[str, object] | None) -> object:
        return {
            "vulns": [
                {
                    "id": "CVE-2022-1292",
                    "summary": "c_rehash command injection",
                    "affected": [
                        {
                            "package": {"name": "openssl", "ecosystem": "PyPI"},
                            "ecosystem_specific": {"symbols": ["SSL_read"]},
                        }
                    ],
                }
            ]
        }

    root = fetch_advisories(
        "PyPI",
        [("openssl", "3.0.1")],
        tmp_path,
        "2026-12-13",
        fetcher=fetcher,
        timestamp="2026-12-13T00:00:00Z",
    )
    assert (tmp_path / "2026-12-13" / "manifest.json").is_file()
    assert (root / "openssl" / "CVE-2022-1292.json").is_file()
    assert not any(path.name == "manifest.json" for path in root.rglob("*.json"))


def test_advice_picks_first_fixed() -> None:
    component = Component("openssl@3.0.1", "openssl", "3.0.1")
    vuln = Vulnerability(
        id="CVE-1",
        package="openssl",
        ecosystem="PyPI",
        summary="x",
        fixed_in=("3.0.5", "3.0.2"),
    )
    assert advise(component, vuln) == "upgrade openssl 3.0.1 -> 3.0.2 (first fixed release)"


def test_multi_target_scan_prefixed_refs(tmp_path: Path) -> None:
    from cvereach.pipeline import run_scans

    examples = Path(__file__).parent.parent / "examples"
    configs = [
        ScanConfig(
            sbom=str(examples / "sbom.json"),
            vulns=str(examples / "vulns"),
            graph=str(examples / "graph.json"),
        ),
        ScanConfig(
            sbom=str(examples / "sbom.json"),
            vulns=str(examples / "vulns"),
            graph=str(examples / "graph.json"),
        ),
    ]
    outputs = run_scans(configs)
    refs = {verdict.component_ref for verdict in outputs.facts.verdicts}
    assert all("/" in ref for ref in refs)
    assert outputs.facts.stats["affected"] == 2
    assert "targets" in outputs.facts.config
