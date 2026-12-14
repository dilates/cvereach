"""Build CycloneDX VEX documents and embed their analysis back into an SBOM."""

from __future__ import annotations

import copy
import uuid
from typing import Any

from . import __version__
from .models import Component, Verdict

VEX_NS = uuid.UUID("6f2f4d2b-1c8e-4a52-9a52-4b7f1d3c9e11")
RESPONSE = {
    "affected": "affected",
    "not_affected": "not_affected",
    "under_investigation": "under_investigation",
}
SOURCE_URL = "https://github.com/dilates/cvereach"


def _serial(digest: str) -> str:
    return f"urn:uuid:{uuid.uuid5(VEX_NS, digest)}"


def _component_doc(component: Component) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "bom-ref": component.bom_ref,
        "type": "library",
        "name": component.name,
        "version": component.version,
    }
    if component.purl:
        doc["purl"] = component.purl
    return doc


def _analysis(verdict: Verdict) -> dict[str, Any]:
    analysis: dict[str, Any] = {
        "state": RESPONSE.get(verdict.state, verdict.state),
        "detail": verdict.detail,
    }
    if verdict.justification:
        analysis["justification"] = verdict.justification
    if verdict.confidence != "high":
        analysis["confidence"] = verdict.confidence
    return analysis


def build_vex(
    components: list[Component] | tuple[Component, ...],
    verdicts: list[Verdict] | tuple[Verdict, ...],
    digest: str,
    timestamp: str,
) -> dict[str, Any]:
    grouped: dict[str, list[Verdict]] = {}
    for verdict in verdicts:
        grouped.setdefault(verdict.vuln_id, []).append(verdict)

    vulnerabilities: list[dict[str, Any]] = []
    for vuln_id in sorted(grouped):
        affects = [
            {"ref": item.component_ref, "analysis": _analysis(item)}
            for item in sorted(grouped[vuln_id], key=lambda v: v.component_ref)
        ]
        vulnerabilities.append(
            {
                "bom-ref": f"cvereach-{vuln_id}",
                "id": vuln_id,
                "source": {"name": "cvereach", "url": SOURCE_URL},
                "affects": affects,
            }
        )

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": _serial(digest),
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": {
                "components": [
                    {"type": "application", "name": "cvereach", "version": __version__}
                ]
            },
        },
        "components": [_component_doc(c) for c in sorted(components, key=lambda c: c.bom_ref)],
        "vulnerabilities": vulnerabilities,
    }


def merge_into_sbom(sbom: dict[str, Any], vex: dict[str, Any]) -> dict[str, Any]:
    """Return the SBOM document with the VEX analysis folded into it."""
    merged: dict[str, Any] = copy.deepcopy(sbom)
    merged.setdefault("bomFormat", "CycloneDX")
    merged.setdefault("specVersion", "1.6")
    merged.setdefault("version", 1)
    if "serialNumber" not in merged:
        serial = vex.get("serialNumber")
        if isinstance(serial, str):
            merged["serialNumber"] = serial

    existing_metadata = merged.get("metadata")
    metadata: dict[str, Any] = (
        dict(existing_metadata) if isinstance(existing_metadata, dict) else {}
    )
    vex_metadata = vex.get("metadata")
    if "timestamp" not in metadata and isinstance(vex_metadata, dict):
        timestamp = vex_metadata.get("timestamp")
        if isinstance(timestamp, str):
            metadata["timestamp"] = timestamp
    merged["metadata"] = metadata

    existing_components: dict[str, dict[str, Any]] = {}
    for item in merged.get("components", []):
        if isinstance(item, dict) and isinstance(item.get("bom-ref"), str):
            existing_components[item["bom-ref"]] = item
    for item in vex.get("components", []):
        if isinstance(item, dict) and isinstance(item.get("bom-ref"), str):
            existing_components.setdefault(item["bom-ref"], item)
    merged["components"] = [existing_components[key] for key in sorted(existing_components)]
    merged["vulnerabilities"] = list(vex.get("vulnerabilities", []))
    return merged
