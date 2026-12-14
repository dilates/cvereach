"""Extract a deterministic call graph from Python, JavaScript/TypeScript or Go code."""

from __future__ import annotations

import ast
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .models import CallGraph, GraphEdge, GraphNode

LANG_PYTHON = "python"
LANG_JAVASCRIPT = "javascript"
LANG_GO = "go"

LANGUAGES = (LANG_PYTHON, LANG_JAVASCRIPT, LANG_GO)

_EXTENSIONS: dict[str, tuple[str, ...]] = {
    LANG_PYTHON: (".py",),
    LANG_JAVASCRIPT: (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"),
    LANG_GO: (".go",),
}

_SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        "node_modules",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "build",
        "dist",
        "target",
        "vendor",
        ".tox",
        "site-packages",
    }
)

_JS_DEF = re.compile(
    r"(?:\bfunction\s+([A-Za-z_$][\w$]*)\s*\()"
    r"|(?:\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:function\b|\())"
    r"|(?:^\s*(?:async\s+)?([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*\{)",
    re.MULTILINE,
)
_JS_CALL = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*\(")
_GO_DEF = re.compile(r"\bfunc\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\(", re.MULTILINE)
_GO_CALL = re.compile(r"(?<![\w.])([A-Za-z_]\w*)\s*\(")

_JS_KEYWORDS = frozenset(
    {
        "if",
        "for",
        "while",
        "switch",
        "catch",
        "return",
        "function",
        "typeof",
        "new",
        "await",
        "else",
        "do",
        "try",
        "finally",
        "with",
        "class",
        "delete",
        "in",
        "of",
        "instanceof",
        "void",
        "yield",
        "super",
        "require",
    }
)

_GO_KEYWORDS = frozenset(
    {
        "if",
        "for",
        "switch",
        "select",
        "return",
        "func",
        "go",
        "defer",
        "range",
        "make",
        "new",
        "len",
        "cap",
        "append",
        "copy",
        "delete",
        "panic",
        "recover",
        "print",
        "println",
        "case",
        "var",
        "const",
        "type",
        "struct",
        "interface",
        "map",
        "chan",
    }
)


class GraphBuildError(ValueError):
    """Raised when no supported source files are found."""


@dataclass(frozen=True)
class BuildStats:
    """Counts describing what the extractor saw."""

    language: str
    files: int
    nodes: int
    edges: int

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly view of the stats."""
        return {
            "language": self.language,
            "files": self.files,
            "nodes": self.nodes,
            "edges": self.edges,
        }


def _iter_files(root: Path, suffixes: tuple[str, ...]) -> list[Path]:
    found: list[Path] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.suffix not in suffixes:
            continue
        if any(part in _SKIP_DIRS for part in path.relative_to(root).parts[:-1]):
            continue
        found.append(path)
    return found


def detect_language(root: Path) -> str:
    """Pick the dominant supported language under a directory."""
    counts: dict[str, int] = {}
    for lang, suffixes in _EXTENSIONS.items():
        counts[lang] = len(_iter_files(root, suffixes))
    if not any(counts.values()):
        raise GraphBuildError(f"no supported source files under {root}")
    return max(sorted(counts), key=lambda lang: counts[lang])


def _roots(nodes: list[GraphNode], edges: list[GraphEdge]) -> list[str]:
    called = {edge.to for edge in edges}
    roots = sorted(node.id for node in nodes if node.id not in called)
    return roots or sorted(node.id for node in nodes)


def _python_graph(root: Path, files: list[Path]) -> tuple[list[GraphNode], list[GraphEdge]]:
    nodes: list[GraphNode] = []
    edges: list[GraphEdge] = []
    index: dict[str, list[str]] = {}
    pending: list[tuple[str, list[str]]] = []

    class Collector(ast.NodeVisitor):
        def __init__(self, rel: str) -> None:
            self.rel = rel
            self.stack: list[str] = []

        def visit_ClassDef(self, node: ast.ClassDef) -> None:
            self.stack.append(node.name)
            self.generic_visit(node)
            self.stack.pop()

        def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
            qual = ".".join([*self.stack, node.name])
            node_id = f"py:{self.rel}:{qual}"
            nodes.append(
                GraphNode(id=node_id, name=node.name, file=self.rel, line=node.lineno)
            )
            index.setdefault(node.name, []).append(node_id)
            calls: list[str] = []
            for child in ast.walk(node):
                if isinstance(child, ast.Call):
                    calls.append(_call_name(child))
            pending.append((node_id, [name for name in calls if name]))
            self.stack.append(node.name)
            self.generic_visit(node)
            self.stack.pop()

        def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
            self._visit_function(node)

        def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
            self._visit_function(node)

    for path in files:
        rel = path.relative_to(root).as_posix()
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except (SyntaxError, UnicodeDecodeError, ValueError):
            continue
        Collector(rel).visit(tree)

    seen: set[tuple[str, str]] = set()
    for node_id, names in pending:
        for name in names:
            for target in index.get(name, ()):
                if target == node_id or (node_id, target) in seen:
                    continue
                seen.add((node_id, target))
                edges.append(GraphEdge(frm=node_id, to=target))
    return nodes, edges


def _call_name(call: ast.Call) -> str:
    func = call.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return ""


def _spanning_defs(
    text: str, pattern: re.Pattern[str]
) -> list[tuple[str, int, int]]:
    matches = list(pattern.finditer(text))
    spans: list[tuple[str, int, int]] = []
    for position, match in enumerate(matches):
        name = next((group for group in match.groups() if group), "")
        if not name:
            continue
        start = match.end()
        end = matches[position + 1].start() if position + 1 < len(matches) else len(text)
        spans.append((name, start, end))
    return spans


def _regex_graph(
    root: Path,
    files: list[Path],
    def_pattern: re.Pattern[str],
    call_pattern: re.Pattern[str],
    keywords: frozenset[str],
    prefix: str,
) -> tuple[list[GraphNode], list[GraphEdge]]:
    nodes: list[GraphNode] = []
    index: dict[str, list[str]] = {}
    pending: list[tuple[str, list[str]]] = []

    for path in files:
        rel = path.relative_to(root).as_posix()
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for name, start, end in _spanning_defs(text, def_pattern):
            if name in keywords:
                continue
            line = text.count("\n", 0, start) + 1
            node_id = f"{prefix}:{rel}:{name}"
            nodes.append(GraphNode(id=node_id, name=name, file=rel, line=line))
            index.setdefault(name, []).append(node_id)
            calls = [
                match.group(1)
                for match in call_pattern.finditer(text, start, end)
                if match.group(1) not in keywords
            ]
            pending.append((node_id, calls))

    seen: set[tuple[str, str]] = set()
    edges: list[GraphEdge] = []
    for node_id, names in pending:
        for name in sorted(set(names)):
            for target in index.get(name, ()):
                if target == node_id or (node_id, target) in seen:
                    continue
                seen.add((node_id, target))
                edges.append(GraphEdge(frm=node_id, to=target))
    return nodes, edges


def build_graph(
    path: str | Path, lang: str | None = None
) -> tuple[CallGraph, BuildStats]:
    """Build a call graph from a source tree."""
    root = Path(path)
    if not root.is_dir():
        raise GraphBuildError(f"source directory not found: {root}")
    language = (lang or "auto").lower()
    if language == "auto":
        language = detect_language(root)
    if language not in _EXTENSIONS:
        raise GraphBuildError(f"unsupported language: {language}")
    files = _iter_files(root, _EXTENSIONS[language])
    if not files:
        raise GraphBuildError(f"no {language} source files under {root}")
    if language == LANG_PYTHON:
        nodes, edges = _python_graph(root, files)
    elif language == LANG_JAVASCRIPT:
        nodes, edges = _regex_graph(
            root, files, _JS_DEF, _JS_CALL, _JS_KEYWORDS, "js"
        )
    else:
        nodes, edges = _regex_graph(root, files, _GO_DEF, _GO_CALL, _GO_KEYWORDS, "go")
    nodes.sort(key=lambda n: n.id)
    edges.sort(key=lambda e: (e.frm, e.to))
    if not nodes:
        raise GraphBuildError(f"no functions found under {root}")
    graph = CallGraph(nodes=tuple(nodes), edges=tuple(edges), roots=tuple(_roots(nodes, edges)))
    stats = BuildStats(language=language, files=len(files), nodes=len(nodes), edges=len(edges))
    return graph, stats


def write_graph(graph: CallGraph, path: str | Path) -> Path:
    """Write a call graph as JSON that ``load_graph`` can read back."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "nodes": [node.to_dict() for node in graph.nodes],
        "edges": [edge.to_dict() for edge in graph.edges],
        "roots": list(graph.roots),
    }
    target.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return target
