"""Detect whether a dependency is imported anywhere in a project's source tree."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path

IMPORTED = "imported"
NOT_IMPORTED = "not_imported"
UNKNOWN = "unknown"

SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        ".venv",
        "__pycache__",
        "build",
        "dist",
        "node_modules",
        "target",
        "venv",
        "vendor",
    }
)

LANG_EXTENSIONS: dict[str, tuple[str, ...]] = {
    "python": (".py",),
    "javascript": (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"),
    "go": (".go",),
}

ECOSYSTEM_LANG: dict[str, str] = {
    "pypi": "python",
    "npm": "javascript",
    "go": "go",
}

_JS_IMPORT = re.compile(
    r"""(?:\bfrom\s*|\brequire\s*\(\s*|\bimport\s*\(\s*)['"]([^'"]+)['"]"""
)
_GO_IMPORT = re.compile(r"""^\s*(?:import\s+)?(?:[\w.]+\s+)?"([^"]+)"\s*$""", re.MULTILINE)


@dataclass(frozen=True)
class Usage:
    """Evidence that a dependency is used, unused, or not inspectable."""

    status: str
    module: str
    files: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {"status": self.status, "module": self.module, "files": list(self.files)}


def _module_names(package: str) -> set[str]:
    normalised = package.strip().lower()
    return {
        normalised,
        normalised.replace("-", "_").replace(".", "_"),
        normalised.replace("_", "-"),
    }


def _iter_files(root: Path, suffixes: tuple[str, ...]) -> list[Path]:
    found: list[Path] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.suffix not in suffixes:
            continue
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts):
            continue
        found.append(path)
    return found


def _relative(root: Path, path: Path) -> str:
    return path.relative_to(root).as_posix()


def _scan_python(root: Path, package: str) -> list[str]:
    modules = _module_names(package)
    hits: list[str] = []
    for path in _iter_files(root, LANG_EXTENSIONS["python"]):
        try:
            tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            if any(name.split(".")[0].lower() in modules for name in names):
                hits.append(_relative(root, path))
                break
    return hits


def _scan_javascript(root: Path, package: str) -> list[str]:
    target = package.strip()
    hits: list[str] = []
    for path in _iter_files(root, LANG_EXTENSIONS["javascript"]):
        text = path.read_text(encoding="utf-8", errors="replace")
        for spec in _JS_IMPORT.findall(text):
            if spec == target or spec.startswith(f"{target}/"):
                hits.append(_relative(root, path))
                break
    return hits


def _scan_go(root: Path, package: str) -> list[str]:
    target = package.strip().lower()
    hits: list[str] = []
    for path in _iter_files(root, LANG_EXTENSIONS["go"]):
        text = path.read_text(encoding="utf-8", errors="replace")
        for spec in _GO_IMPORT.findall(text):
            if spec.rsplit("/", 1)[-1].lower() == target:
                hits.append(_relative(root, path))
                break
    return hits


def resolve_lang(ecosystem: str | None, lang: str | None) -> str | None:
    """Pick the source language for a package, or None when unknown."""

    if lang and lang != "auto":
        return lang.lower()
    if ecosystem:
        return ECOSYSTEM_LANG.get(ecosystem.lower())
    return None


def detect_usage(
    root: str | Path | None,
    package: str,
    ecosystem: str | None = None,
    lang: str | None = None,
) -> Usage:
    """Report whether ``package`` is imported under ``root`` using static imports only."""

    if root is None:
        return Usage(UNKNOWN, package)
    base = Path(root)
    if not base.is_dir():
        return Usage(UNKNOWN, package)

    language = resolve_lang(ecosystem, lang)
    if language == "python":
        files = _scan_python(base, package)
    elif language == "javascript":
        files = _scan_javascript(base, package)
    elif language == "go":
        files = _scan_go(base, package)
    else:
        return Usage(UNKNOWN, package)

    if files:
        return Usage(IMPORTED, package, tuple(files))
    return Usage(NOT_IMPORTED, package, ())
