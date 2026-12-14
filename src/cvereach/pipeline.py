"""Scan an SBOM against advisories, applying reachability, enrichment and policy."""

from __future__ import annotations

import hashlib
import json
import os
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .advice import advise
from .baseline import Change, diff, load_baseline
from .callgraph import load_graph
from .enrich import Enrichment, load_cache
from .facts import FactsDoc
from .graphbuild import build_graph
from .ignore import apply as apply_suppressions
from .ignore import load_ignore
from .models import Component, ScanConfig, Verdict, Vulnerability
from .osv import load_vulns
from .report import render_html, render_markdown
from .sarif import build_sarif
from .sbom import load_sbom
from .usage import detect_usage
from .verdict import (
    STATE_AFFECTED,
    STATE_NOT_AFFECTED,
    STATE_UNDER_INVESTIGATION,
    decide,
    package_matches,
)
from .vex import build_vex

SESSION_NS = uuid.UUID("9d1f5e2a-6b7c-4a3d-8e9f-0a1b2c3d4e5f")


@dataclass
class ScanOutputs:
    facts: FactsDoc
    vex: dict[str, Any]
    sarif: dict[str, Any]
    markdown: str
    html: str


@dataclass(frozen=True)
class _Partial:
    components: tuple[Component, ...]
    verdicts: tuple[Verdict, ...]
    advisories: int
    matched: int
    warnings: tuple[str, ...]
    suppressed: int


def _timestamp() -> str:
    raw = os.environ.get("SOURCE_DATE_EPOCH")
    if raw is not None:
        moment = datetime.fromtimestamp(int(raw), tz=UTC)
        return moment.strftime("%Y-%m-%dT%H:%M:%SZ")
    return datetime.now(tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _session_id(configs: Sequence[ScanConfig]) -> str:
    payload = [
        {
            "sbom": str(config.sbom),
            "vulns": str(config.vulns),
            "graph": str(config.graph) if config.graph else None,
            "match": config.match,
            "roots": list(config.roots),
            "source": str(config.source) if config.source else None,
            "lang": config.lang,
        }
        for config in configs
    ]
    blob = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return str(uuid.uuid5(SESSION_NS, blob.hex()))


def _target_label(path: str) -> str:
    candidate = Path(path)
    return candidate.parent.name or candidate.stem


def _dependencies(path: str) -> dict[str, tuple[str, ...]]:
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    parents: dict[str, list[str]] = {}
    dependencies = raw.get("dependencies") if isinstance(raw, dict) else None
    if not isinstance(dependencies, list):
        return {}
    for entry in dependencies:
        if not isinstance(entry, dict):
            continue
        parent = entry.get("ref")
        children = entry.get("dependsOn")
        if not isinstance(parent, str) or not isinstance(children, list):
            continue
        for child in children:
            if isinstance(child, str):
                parents.setdefault(child, []).append(parent)
    return {child: tuple(sorted(set(values))) for child, values in parents.items()}


def _introduced_by(ref: str, parents: dict[str, tuple[str, ...]], labels: dict[str, str]) -> tuple[str, ...]:
    if not parents:
        return ()
    seen = {ref}
    frontier: list[list[str]] = [[ref]]
    while frontier:
        path = frontier.pop(0)
        node = path[-1]
        upwards = parents.get(node, ())
        if not upwards:
            if len(path) == 1:
                return ()
            return (" -> ".join(labels.get(item, item) for item in reversed(path)),)
        if len(path) >= 6:
            continue
        for parent in upwards:
            if parent in seen:
                continue
            seen.add(parent)
            frontier.append([*path, parent])
    return ()


def _scan_one(config: ScanConfig, prefix: str | None) -> _Partial:
    _, loaded = load_sbom(config.sbom)
    advisories = load_vulns(config.vulns)
    graph = load_graph(config.graph) if config.graph else None
    if graph is None and config.source:
        graph, _ = build_graph(config.source, config.lang)
    parents = _dependencies(config.sbom)
    labels = {component.bom_ref: f"{component.name}@{component.version}" for component in loaded}
    enrichment: dict[str, Enrichment] = load_cache(config.enrichment) if config.enrichment else {}

    components: list[Component] = []
    for component in loaded:
        ref = f"{prefix}/{component.bom_ref}" if prefix else component.bom_ref
        components.append(replace(component, bom_ref=ref))

    verdicts: list[Verdict] = []
    matched = 0
    for component, original in zip(components, loaded, strict=False):
        usage = None
        if config.source:
            usage = detect_usage(config.source, original.name, original.ecosystem, config.lang)
        for advisory in advisories:
            if not package_matches(original, advisory):
                continue
            matched += 1
            verdict = decide(original, advisory, graph, config.match, config.roots, usage)
            verdict = replace(verdict, component_ref=component.bom_ref, component=component.name)
            evidence = enrichment.get(advisory.id)
            if evidence is not None:
                verdict = replace(verdict, epss=evidence.epss, kev=evidence.kev)
            if verdict.state == STATE_AFFECTED:
                verdict = replace(verdict, fix=advise(original, advisory))
            verdict = replace(
                verdict,
                introduced_by=_introduced_by(original.bom_ref, parents, labels),
            )
            verdicts.append(verdict)

    warnings: list[str] = []
    suppressed = 0
    if config.ignore:
        verdicts, warnings, suppressed = apply_suppressions(
            verdicts, load_ignore(config.ignore), _timestamp()[:10]
        )

    verdicts.sort(key=lambda item: (item.vuln_id, item.component_ref))
    return _Partial(
        components=tuple(components),
        verdicts=tuple(verdicts),
        advisories=len(advisories),
        matched=matched,
        warnings=tuple(warnings),
        suppressed=suppressed,
    )


def run_scan(config: ScanConfig) -> ScanOutputs:
    """Scan a single SBOM and build every output artifact."""
    return run_scans([config])


def run_scans(configs: Sequence[ScanConfig]) -> ScanOutputs:
    """Scan one or more SBOMs, prefixing component refs when there are several."""
    if not configs:
        raise ValueError("at least one SBOM is required")
    multi = len(configs) > 1
    components: list[Component] = []
    verdicts: list[Verdict] = []
    warnings: list[str] = []
    targets: list[str] = []
    matched = 0
    suppressed = 0

    for config in configs:
        label = _target_label(config.sbom)
        partial = _scan_one(config, label if multi else None)
        components.extend(partial.components)
        verdicts.extend(partial.verdicts)
        warnings.extend(partial.warnings)
        targets.append(label)
        matched += partial.matched
        suppressed += partial.suppressed

    advisories = _advisories(configs)

    unique: dict[str, Component] = {}
    for component in components:
        unique.setdefault(component.bom_ref, component)
    components = [unique[key] for key in sorted(unique)]

    verdicts.sort(key=lambda item: (item.vuln_id, item.component_ref))
    changes: list[Change] = []
    if configs[0].baseline:
        changes = diff(verdicts, load_baseline(configs[0].baseline))

    counts: dict[str, Any] = {
        "components": len(components),
        "advisories": len(advisories),
        "matched": matched,
        "affected": sum(1 for item in verdicts if item.state == STATE_AFFECTED),
        "not_affected": sum(1 for item in verdicts if item.state == STATE_NOT_AFFECTED),
        "under_investigation": sum(
            1 for item in verdicts if item.state == STATE_UNDER_INVESTIGATION
        ),
    }
    resolved = sum(1 for item in verdicts if item.reach is not None)
    counts["symbols_resolved"] = resolved
    counts["symbol_coverage"] = round(resolved / matched, 3) if matched else 0.0
    if suppressed:
        counts["suppressed"] = suppressed
    if warnings:
        counts["suppression_warnings"] = len(warnings)

    config_doc: dict[str, Any] = {
        "sbom": str(configs[0].sbom) if not multi else [str(item.sbom) for item in configs],
        "vulns": str(configs[0].vulns),
        "graph": str(configs[0].graph) if configs[0].graph else None,
        "match": configs[0].match,
        "roots": list(configs[0].roots),
        "source": str(configs[0].source) if configs[0].source else None,
        "lang": configs[0].lang,
        "ignore": str(configs[0].ignore) if configs[0].ignore else None,
        "baseline": str(configs[0].baseline) if configs[0].baseline else None,
        "enrichment": str(configs[0].enrichment) if configs[0].enrichment else None,
    }
    if multi:
        config_doc["targets"] = targets

    facts = FactsDoc(
        session_id=_session_id(configs),
        created_utc=_timestamp(),
        config=config_doc,
        components=components,
        vulnerabilities=advisories,
        verdicts=verdicts,
        stats=counts,
        changes=[change.to_dict() for change in changes],
    )
    digest = facts.digest()
    timestamp = _timestamp()
    vex = build_vex(components, verdicts, digest, timestamp)
    return ScanOutputs(
        facts=facts,
        vex=vex,
        sarif=build_sarif(verdicts),
        markdown=render_markdown(facts),
        html=render_html(facts),
    )


def _advisories(configs: Sequence[ScanConfig]) -> list[Vulnerability]:
    """Return every loaded advisory record once, in deterministic order."""
    unique: dict[str, Vulnerability] = {}
    for config in configs:
        for advisory in load_vulns(config.vulns):
            unique.setdefault(advisory.id, advisory)
    return [unique[key] for key in sorted(unique)]


def content_digest(outputs: ScanOutputs) -> str:
    """Return a stable digest of the facts document."""
    return hashlib.sha256(outputs.facts.to_json().encode("utf-8")).hexdigest()
