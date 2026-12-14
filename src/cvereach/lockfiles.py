"""Read lockfiles into components and a dependency graph, or a CycloneDX SBOM."""

from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .models import Component, DependencyEdge, DependencyGraph

FORMAT_PACKAGE_LOCK = "package-lock"
FORMAT_UV = "uv"
FORMAT_POETRY = "poetry"
FORMAT_CARGO = "cargo"
FORMAT_GO_MOD = "go.mod"

FORMATS = (
    FORMAT_PACKAGE_LOCK,
    FORMAT_UV,
    FORMAT_POETRY,
    FORMAT_CARGO,
    FORMAT_GO_MOD,
)

_FILENAMES = {
    "package-lock.json": FORMAT_PACKAGE_LOCK,
    "uv.lock": FORMAT_UV,
    "poetry.lock": FORMAT_POETRY,
    "Cargo.lock": FORMAT_CARGO,
    "go.mod": FORMAT_GO_MOD,
}

_ECOSYSTEM = {
    FORMAT_PACKAGE_LOCK: "npm",
    FORMAT_UV: "PyPI",
    FORMAT_POETRY: "PyPI",
    FORMAT_CARGO: "crates.io",
    FORMAT_GO_MOD: "Go",
}

_PURL_TYPE = {
    "npm": "npm",
    "PyPI": "pypi",
    "crates.io": "cargo",
    "Go": "golang",
}

_GO_REQUIRE = re.compile(r"^\s*(?:require\s+)?([\w.\-/]+)\s+v([\w.\-+]+)", re.MULTILINE)
_GO_BLOCK = re.compile(r"require\s*\(([^)]*)\)", re.DOTALL)


class LockfileError(ValueError):
    """Raised when a lockfile cannot be read or recognised."""


@dataclass(frozen=True)
class LockData:
    """Components and their declared dependencies from one lockfile."""

    format: str
    components: tuple[Component, ...]
    graph: DependencyGraph

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly view of the lock data."""
        return {
            "format": self.format,
            "components": [c.to_dict() for c in self.components],
            "dependencies": self.graph.to_dict(),
        }


def detect_format(path: Path) -> str:
    """Return the lockfile format for a path."""
    name = path.name
    if name in _FILENAMES:
        return _FILENAMES[name]
    raise LockfileError(f"unsupported lockfile: {name}")


def _purl(ecosystem: str, name: str, version: str) -> str:
    purl_type = _PURL_TYPE[ecosystem]
    if not version:
        return f"pkg:{purl_type}/{name}"
    return f"pkg:{purl_type}/{name}@{version}"


def _component(ecosystem: str, name: str, version: str) -> Component:
    purl = _purl(ecosystem, name, version)
    return Component(
        bom_ref=purl,
        name=name,
        version=version,
        purl=purl,
        ecosystem=ecosystem,
    )


def _graph(
    components: list[Component], requires: dict[str, list[str]]
) -> DependencyGraph:
    by_name: dict[str, str] = {}
    for component in components:
        by_name.setdefault(component.name.lower(), component.bom_ref)
    edges: list[DependencyEdge] = []
    seen: set[tuple[str, str]] = set()
    for parent, children in requires.items():
        parent_ref = by_name.get(parent.lower())
        if parent_ref is None:
            continue
        for child in sorted(set(children)):
            child_ref = by_name.get(child.lower())
            if child_ref is None or child_ref == parent_ref:
                continue
            key = (parent_ref, child_ref)
            if key in seen:
                continue
            seen.add(key)
            edges.append(DependencyEdge(frm=parent_ref, to=child_ref, name=child))
    edges.sort(key=lambda e: (e.frm, e.to))
    return DependencyGraph(edges=tuple(edges))


def _package_name(entry_key: str) -> str:
    parts = entry_key.split("node_modules/")
    return parts[-1] if parts else entry_key


def _parse_package_lock(raw: dict[str, Any]) -> tuple[list[Component], dict[str, list[str]]]:
    components: list[Component] = []
    requires: dict[str, list[str]] = {}
    packages = raw.get("packages")
    if isinstance(packages, dict):
        for key in sorted(packages):
            entry = packages[key]
            if not isinstance(entry, dict):
                continue
            name = entry.get("name") or _package_name(key) or key
            version = str(entry.get("version", ""))
            if not name or not version:
                continue
            components.append(_component("npm", name, version))
            deps = entry.get("dependencies")
            if isinstance(deps, dict):
                requires[name] = sorted(str(dep) for dep in deps)
        return components, requires
    dependencies = raw.get("dependencies")
    if isinstance(dependencies, dict):
        _walk_npm(dependencies, components, requires, set())
        return components, requires
    raise LockfileError("package-lock.json has no packages or dependencies")


def _walk_npm(
    dependencies: dict[str, Any],
    components: list[Component],
    requires: dict[str, list[str]],
    seen: set[str],
) -> None:
    for name in sorted(dependencies):
        entry = dependencies[name]
        if not isinstance(entry, dict) or name in seen:
            continue
        seen.add(name)
        version = str(entry.get("version", ""))
        if version:
            components.append(_component("npm", name, version))
        nested = entry.get("requires") or entry.get("dependencies")
        if isinstance(nested, dict):
            requires[name] = sorted(str(dep) for dep in nested)
            _walk_npm(nested, components, requires, seen)
        elif isinstance(nested, list):
            requires[name] = sorted(str(dep) for dep in nested)


def _dep_names(dependencies: Any) -> list[str]:
    if isinstance(dependencies, dict):
        return sorted(str(name) for name in dependencies)
    if isinstance(dependencies, list):
        names = []
        for entry in dependencies:
            if isinstance(entry, str):
                names.append(entry.split()[0] if entry.split() else entry)
            elif isinstance(entry, dict) and entry.get("name"):
                names.append(str(entry["name"]))
        return sorted(set(names))
    return []


def _parse_toml_packages(
    raw: dict[str, Any], ecosystem: str
) -> tuple[list[Component], dict[str, list[str]]]:
    components: list[Component] = []
    requires: dict[str, list[str]] = {}
    packages = raw.get("package")
    if not isinstance(packages, list):
        raise LockfileError("lockfile has no [[package]] entries")
    for entry in packages:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name", ""))
        version = str(entry.get("version", ""))
        if not name or not version:
            continue
        components.append(_component(ecosystem, name, version))
        names = _dep_names(entry.get("dependencies"))
        if names:
            requires[name] = names
    return components, requires


def _parse_go_mod(text: str) -> tuple[list[Component], dict[str, list[str]]]:
    blocks = _GO_BLOCK.findall(text)
    body = "\n".join(blocks) if blocks else text
    components: list[Component] = []
    seen: set[str] = set()
    for module, version in _GO_REQUIRE.findall(body):
        if module.startswith("module ") or module in seen:
            continue
        seen.add(module)
        components.append(_component("Go", module, version))
    return components, {}


def load_lockfile(path: str | Path) -> LockData:
    """Load a supported lockfile into components and a dependency graph."""
    lock_path = Path(path)
    if not lock_path.is_file():
        raise LockfileError(f"lockfile not found: {lock_path}")
    fmt = detect_format(lock_path)
    ecosystem = _ECOSYSTEM[fmt]
    if fmt == FORMAT_GO_MOD:
        components, requires = _parse_go_mod(lock_path.read_text(encoding="utf-8"))
    else:
        if fmt == FORMAT_PACKAGE_LOCK:
            raw = json.loads(lock_path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                raise LockfileError("package-lock.json is not an object")
            components, requires = _parse_package_lock(raw)
        else:
            raw = tomllib.loads(lock_path.read_text(encoding="utf-8"))
            components, requires = _parse_toml_packages(raw, ecosystem)
    components.sort(key=lambda c: (c.name, c.version))
    if not components:
        raise LockfileError(f"no packages found in {lock_path.name}")
    return LockData(format=fmt, components=tuple(components), graph=_graph(components, requires))


def sbom_from_lockfile(path: str | Path, name: str | None = None) -> dict[str, Any]:
    """Build a CycloneDX 1.6 document from a lockfile."""
    lock = load_lockfile(path)
    root_name = name or Path(path).resolve().parent.name or "root"
    deduped: dict[str, list[str]] = {}
    for edge in lock.graph.edges:
        deduped.setdefault(edge.frm, [])
    for edge in lock.graph.edges:
        children = deduped[edge.frm]
        if edge.to not in children:
            children.append(edge.to)
    for children in deduped.values():
        children.sort()
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "tools": [
                {"type": "application", "name": "cvereach", "version": _version()},
            ],
            "component": {
                "type": "application",
                "bom-ref": root_name,
                "name": root_name,
            },
        },
        "components": [
            {k: v for k, v in component.to_dict().items() if k != "ecosystem"}
            | {"type": "library", "bom-ref": component.bom_ref}
            for component in lock.components
        ],
        "dependencies": [
            {"ref": ref, "dependsOn": refs} for ref, refs in sorted(deduped.items())
        ],
    }


def _version() -> str:
    from . import __version__

    return __version__
