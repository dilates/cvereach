"""Deterministic multi-source BFS reachability from roots to affected symbols."""

from __future__ import annotations

from collections import deque

from cvereach.models import CallGraph, ReachResult

_DELIMS = ("::", ".", ":", "/", "$")


def normalise_symbol(name: str) -> str:
    """Return the last segment of a qualified symbol name."""
    out = name
    for d in _DELIMS:
        out = out.rsplit(d, 1)[-1]
    return out


def symbol_matches(node_name: str, symbol: str, mode: str) -> bool:
    """Test whether a graph node name matches an advisory symbol under a match mode."""
    if mode == "exact":
        return node_name == symbol
    if mode == "prefix":
        return node_name.startswith(symbol)
    short = normalise_symbol(node_name)
    if short == symbol:
        return True
    return any(node_name.endswith(d + symbol) for d in _DELIMS)


def match_targets(graph: CallGraph, symbols: tuple[str, ...], mode: str) -> dict[str, str]:
    """Return a mapping of matched node id -> the advisory symbol it satisfied."""
    matched: dict[str, str] = {}
    if not symbols:
        return matched
    for node in graph.nodes:
        for sym in symbols:
            if symbol_matches(node.name, sym, mode):
                matched.setdefault(node.id, sym)
                break
    return matched


def adjacency(graph: CallGraph) -> dict[str, tuple[str, ...]]:
    """Build a deterministic caller -> callees adjacency map."""
    adj: dict[str, list[str]] = {n.id: [] for n in graph.nodes}
    for edge in graph.edges:
        if edge.frm in adj and edge.to in adj:
            adj[edge.frm].append(edge.to)
    return {k: tuple(sorted(set(v))) for k, v in adj.items()}


def _bfs(
    adj: dict[str, tuple[str, ...]], sources: tuple[str, ...], targets: set[str]
) -> tuple[str, ...] | None:
    parents: dict[str, str | None] = {}
    order: deque[str] = deque()
    for src in sources:
        if src in adj and src not in parents:
            parents[src] = None
            order.append(src)
    while order:
        cur = order.popleft()
        if cur in targets:
            path: list[str] = []
            node: str | None = cur
            while node is not None:
                path.append(node)
                node = parents[node]
            return tuple(reversed(path))
        for nxt in adj.get(cur, ()):
            if nxt not in parents:
                parents[nxt] = cur
                order.append(nxt)
    return None


def analyse(graph: CallGraph, symbols: tuple[str, ...], mode: str, roots: tuple[str, ...]) -> ReachResult:
    """Decide whether any of the affected symbols is reachable from the given roots."""
    if not symbols:
        return ReachResult(reachable=False, reason="no affected symbols supplied")
    matched = match_targets(graph, symbols, mode)
    if not matched:
        return ReachResult(reachable=False, reason="affected symbol not present in call graph")

    sources = tuple(r for r in roots if r) or graph.roots
    adj = adjacency(graph)
    path = _bfs(adj, sources, set(matched))
    if path is None:
        first_node, first_symbol = sorted(matched.items())[0]
        return ReachResult(
            reachable=False,
            matched_symbol=first_symbol,
            matched_node=first_node,
            reason="symbol present but unreachable from any root",
        )
    end = path[-1]
    return ReachResult(
        reachable=True,
        matched_symbol=matched.get(end),
        matched_node=end,
        path=path,
        depth=len(path) - 1,
        reason="symbol reachable from root",
    )
