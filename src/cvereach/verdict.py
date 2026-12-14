"""Decide a VEX state by combining package membership, reachability and usage."""

from __future__ import annotations

from .models import CallGraph, Component, ReachResult, Verdict, Vulnerability
from .reach import analyse
from .sbom import SbomError, parse_purl
from .usage import IMPORTED, NOT_IMPORTED, Usage

STATE_AFFECTED = "affected"
STATE_NOT_AFFECTED = "not_affected"
STATE_UNDER_INVESTIGATION = "under_investigation"

JUSTIFICATION_NOT_PRESENT = "code_not_present"
JUSTIFICATION_NOT_REACHABLE = "code_not_reachable"


def package_matches(component: Component, vuln: Vulnerability) -> bool:
    """Return True when a vulnerability advisory names this component."""

    package = (vuln.package or "").strip()
    if not package:
        return True
    ecosystem = vuln.ecosystem
    if package.startswith("pkg:"):
        try:
            ecosystem, package, _ = parse_purl(package)
        except SbomError:
            return False
    if component.name.lower() != package.lower():
        return False
    if component.ecosystem and ecosystem:
        return component.ecosystem.lower() == ecosystem.lower()
    return True


def _verdict(
    component: Component,
    vuln: Vulnerability,
    state: str,
    justification: str | None,
    detail: str,
    confidence: str = "high",
    usage: str | None = None,
    reach: ReachResult | None = None,
) -> Verdict:
    return Verdict(
        vuln_id=vuln.id,
        component_ref=component.bom_ref,
        component=component.name,
        version=component.version,
        state=state,
        justification=justification or "",
        detail=detail,
        severity=vuln.severity,
        reach=reach,
        confidence=confidence,
        usage=usage,
    )


def decide(
    component: Component,
    vuln: Vulnerability,
    graph: CallGraph | None,
    mode: str,
    roots: tuple[str, ...],
    usage: Usage | None = None,
) -> Verdict:
    """Combine reachability and import evidence into a single VEX verdict."""

    status = usage.status if usage is not None else None
    unused = status == NOT_IMPORTED

    if unused:
        return _verdict(
            component,
            vuln,
            STATE_NOT_AFFECTED,
            JUSTIFICATION_NOT_PRESENT,
            "package is imported by no source file under the scanned tree",
            usage=status,
        )

    if not vuln.symbols:
        if status == IMPORTED:
            return _verdict(
                component,
                vuln,
                STATE_AFFECTED,
                None,
                "package is imported but the advisory lists no affected symbols; "
                "reachability unproven at import granularity",
                confidence="low",
                usage=status,
            )
        return _verdict(
            component,
            vuln,
            STATE_UNDER_INVESTIGATION,
            None,
            "advisory lists no affected symbols; cannot prove reachability",
            confidence="low",
            usage=status,
        )

    if graph is None:
        return _verdict(
            component,
            vuln,
            STATE_UNDER_INVESTIGATION,
            None,
            "no call graph supplied; reachability unknown",
            confidence="low",
            usage=status,
        )

    result = analyse(graph, vuln.symbols, mode, roots)
    if result.reachable:
        return _verdict(
            component,
            vuln,
            STATE_AFFECTED,
            None,
            result.reason,
            usage=status,
            reach=result,
        )
    if "not present" in result.reason:
        detail = (
            "package is imported by no source file under the scanned tree"
            if unused
            else result.reason
        )
        return _verdict(
            component,
            vuln,
            STATE_NOT_AFFECTED,
            JUSTIFICATION_NOT_PRESENT,
            detail,
            usage=status,
            reach=result,
        )
    return _verdict(
        component,
        vuln,
        STATE_NOT_AFFECTED,
        JUSTIFICATION_NOT_REACHABLE,
        result.reason,
        usage=status,
        reach=result,
    )
