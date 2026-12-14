"""Tests for reachability analysis and verdicts."""

from __future__ import annotations

from pathlib import Path

from cvereach.callgraph import load_graph
from cvereach.models import CallGraph, GraphEdge, GraphNode, Vulnerability
from cvereach.reach import analyse, symbol_matches
from cvereach.verdict import decide

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def test_symbol_match_modes() -> None:
    assert symbol_matches("SSL_read", "SSL_read", "exact")
    assert not symbol_matches("ssl3.SSL_read", "SSL_read", "exact")
    assert symbol_matches("ssl3.SSL_read", "SSL_read", "suffix")
    assert symbol_matches("SSL_read_ex", "SSL_read", "prefix")


def test_reachable_chain() -> None:
    graph = load_graph(EXAMPLES / "graph.json")
    result = analyse(graph, ("SSL_read",), "suffix", ())
    assert result.reachable
    assert result.path == ("n_main", "n_cfg", "n_read")
    assert result.depth == 2


def test_present_but_unreachable() -> None:
    graph = load_graph(EXAMPLES / "graph.json")
    result = analyse(graph, ("inflate",), "suffix", ("n_main",))
    assert not result.reachable
    assert result.matched_node == "n_inflate"


def test_absent_symbol() -> None:
    graph = load_graph(EXAMPLES / "graph.json")
    result = analyse(graph, ("BN_mod_sqrt",), "suffix", ())
    assert not result.reachable
    assert "not present" in result.reason
    assert result.matched_symbol is None


def _graph() -> CallGraph:
    return CallGraph(
        nodes=(
            GraphNode(id="a", name="main", is_root=True),
            GraphNode(id="b", name="pkg.run"),
            GraphNode(id="c", name="pkg.orphan"),
        ),
        edges=(GraphEdge(frm="a", to="b"),),
        roots=("a",),
    )


def test_verdict_states() -> None:
    from cvereach.models import Component

    comp = Component(bom_ref="pkg:x@1", name="x", version="1")
    affected = decide(comp, Vulnerability("V1", "x", None, "", ("run",)), _graph(), "suffix", ())
    absent = decide(comp, Vulnerability("V2", "x", None, "", ("gone",)), _graph(), "suffix", ())
    unknown = decide(comp, Vulnerability("V3", "x", None, "", ()), _graph(), "suffix", ())
    assert affected.state == "affected"
    assert absent.justification == "code_not_present"
    assert unknown.state == "under_investigation"


def test_no_graph_is_under_investigation() -> None:
    from cvereach.models import Component

    comp = Component(bom_ref="pkg:x@1", name="x", version="1")
    verdict = decide(comp, Vulnerability("V1", "x", None, "", ("run",)), None, "suffix", ())
    assert verdict.state == "under_investigation"
