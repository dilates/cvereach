"""Load a call graph from the cvereach graph JSON format."""

from __future__ import annotations

import json
from pathlib import Path

from cvereach.models import CallGraph, GraphEdge, GraphNode


class GraphError(ValueError):
    """Raised when a call graph file cannot be parsed."""


def load_graph(path: str | Path) -> CallGraph:
    """Read a graph of the shape {"nodes": [...], "edges": [...], "roots": [...]}."""
    p = Path(path)
    if not p.is_file():
        raise GraphError(f"graph not found: {p}")
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise GraphError(f"graph is not valid JSON: {exc}") from exc
    if not isinstance(doc, dict):
        raise GraphError("graph root must be an object")

    nodes: list[GraphNode] = []
    for raw in doc.get("nodes", []) or []:
        if not isinstance(raw, dict) or not raw.get("id") or not raw.get("name"):
            continue
        line = raw.get("line")
        nodes.append(
            GraphNode(
                id=str(raw["id"]),
                name=str(raw["name"]),
                file=str(raw["file"]) if raw.get("file") else None,
                line=int(line) if isinstance(line, int) else None,
                is_root=bool(raw.get("is_root", False)),
            )
        )
    if not nodes:
        raise GraphError("graph has no nodes")

    edges: list[GraphEdge] = []
    for raw in doc.get("edges", []) or []:
        if not isinstance(raw, dict):
            continue
        frm = raw.get("from") or raw.get("source")
        to = raw.get("to") or raw.get("target")
        if frm and to:
            edges.append(GraphEdge(frm=str(frm), to=str(to)))

    roots_doc = doc.get("roots", []) or []
    roots = tuple(str(r) for r in roots_doc) if isinstance(roots_doc, list) else ()
    if not roots:
        roots = tuple(n.id for n in nodes if n.is_root)
    if not roots:
        roots = tuple(n.id for n in nodes)

    return CallGraph(nodes=tuple(nodes), edges=tuple(edges), roots=roots)
