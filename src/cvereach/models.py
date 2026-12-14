"""Dataclasses shared across cvereach modules."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Component:
    """A package listed in an SBOM or lockfile."""

    bom_ref: str
    name: str
    version: str
    purl: str | None = None
    ecosystem: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "bom_ref": self.bom_ref,
            "name": self.name,
            "version": self.version,
        }
        if self.purl is not None:
            data["purl"] = self.purl
        if self.ecosystem is not None:
            data["ecosystem"] = self.ecosystem
        return data


@dataclass(frozen=True)
class Vulnerability:
    """A single advisory for a package."""

    id: str
    package: str
    ecosystem: str | None = None
    summary: str = ""
    symbols: tuple[str, ...] = ()
    severity: str | None = None
    fixed_in: tuple[str, ...] = ()
    source: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "package": self.package,
            "ecosystem": self.ecosystem,
            "summary": self.summary,
            "symbols": list(self.symbols),
            "severity": self.severity,
            "fixed_in": list(self.fixed_in),
            "source": self.source,
        }


@dataclass(frozen=True)
class GraphNode:
    """A function or symbol in the call graph."""

    id: str
    name: str
    file: str | None = None
    line: int | None = None
    is_root: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "file": self.file,
            "line": self.line,
            "is_root": self.is_root,
        }


@dataclass(frozen=True)
class GraphEdge:
    """A call from one node to another."""

    frm: str
    to: str

    def to_dict(self) -> dict[str, str]:
        return {"from": self.frm, "to": self.to}


@dataclass(frozen=True)
class CallGraph:
    """Nodes, edges and entry points."""

    nodes: tuple[GraphNode, ...]
    edges: tuple[GraphEdge, ...]
    roots: tuple[str, ...] = ()

    def by_id(self) -> dict[str, GraphNode]:
        return {node.id: node for node in self.nodes}

    def index_by_name(self) -> dict[str, tuple[str, ...]]:
        index: dict[str, list[str]] = {}
        for node in self.nodes:
            index.setdefault(node.name, []).append(node.id)
        return {name: tuple(sorted(ids)) for name, ids in sorted(index.items())}


@dataclass(frozen=True)
class DependencyEdge:
    """A declared dependency between two packages."""

    frm: str
    to: str
    name: str


@dataclass(frozen=True)
class DependencyGraph:
    """Package level dependency edges used to explain introductions."""

    edges: tuple[DependencyEdge, ...] = ()

    def parents(self) -> dict[str, tuple[str, ...]]:
        index: dict[str, list[str]] = {}
        for edge in self.edges:
            index.setdefault(edge.to, []).append(edge.frm)
        return {key: tuple(sorted(values)) for key, values in sorted(index.items())}

    def to_dict(self) -> dict[str, Any]:
        return {"edges": [edge.__dict__ for edge in self.edges]}


@dataclass(frozen=True)
class ReachResult:
    """Outcome of a reachability query for one advisory."""

    reachable: bool
    matched_symbol: str | None = None
    matched_node: str | None = None
    path: tuple[str, ...] = ()
    depth: int | None = None
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "reachable": self.reachable,
            "matched_symbol": self.matched_symbol,
            "matched_node": self.matched_node,
            "path": list(self.path),
            "depth": self.depth,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class Verdict:
    """Reachability decision for one component and one advisory."""

    vuln_id: str
    component_ref: str
    component: str
    version: str
    state: str
    justification: str
    detail: str
    severity: str | None = None
    reach: ReachResult | None = None
    confidence: str = "high"
    usage: str | None = None
    introduced_by: tuple[str, ...] = ()
    fix: str | None = None
    epss: float | None = None
    kev: bool | None = None
    suppressed: bool = False
    original_state: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "vuln_id": self.vuln_id,
            "component_ref": self.component_ref,
            "component": self.component,
            "version": self.version,
            "state": self.state,
            "justification": self.justification,
            "detail": self.detail,
            "severity": self.severity,
            "confidence": self.confidence,
        }
        if self.reach is not None:
            data["reach"] = self.reach.to_dict()
        if self.usage is not None:
            data["usage"] = self.usage
        if self.introduced_by:
            data["introduced_by"] = list(self.introduced_by)
        if self.fix is not None:
            data["fix"] = self.fix
        if self.epss is not None:
            data["epss"] = self.epss
        if self.kev is not None:
            data["kev"] = self.kev
        if self.suppressed:
            data["suppressed"] = True
            data["original_state"] = self.original_state
        return data


@dataclass
class ScanConfig:
    """Inputs for one reachability scan."""

    sbom: str
    vulns: str
    graph: str | None = None
    match: str = "suffix"
    roots: tuple[str, ...] = ()
    include_unlisted_packages: bool = False
    source: str | None = None
    lang: str | None = None
    ignore: str | None = None
    baseline: str | None = None
    enrichment: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "sbom": self.sbom,
            "vulns": self.vulns,
            "graph": self.graph,
            "match": self.match,
            "roots": list(self.roots),
        }
        if self.source is not None:
            data["source"] = self.source
        if self.lang is not None:
            data["lang"] = self.lang
        if self.ignore is not None:
            data["ignore"] = self.ignore
        if self.baseline is not None:
            data["baseline"] = self.baseline
        if self.enrichment is not None:
            data["enrichment"] = self.enrichment
        return data
