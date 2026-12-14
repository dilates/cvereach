"""Parse CycloneDX and SPDX SBOMs into a flat component list."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from cvereach.models import Component

PURL_ECOSYSTEM = {
    "pypi": "PyPI",
    "npm": "npm",
    "cargo": "crates.io",
    "golang": "Go",
    "maven": "Maven",
    "composer": "Packagist",
    "gem": "RubyGems",
    "nuget": "NuGet",
    "hex": "Hex",
    "swift": "SwiftURL",
    "deb": "Debian",
    "rpm": "RPM",
    "apk": "Alpine",
}


class SbomError(ValueError):
    """Raised when an SBOM cannot be understood."""


def parse_purl(purl: str) -> tuple[str, str, str]:
    """Return (ecosystem, name, version) from a package URL. Missing parts are empty."""
    body = purl
    if body.startswith("pkg:"):
        body = body[4:]
    body = body.split("#", 1)[0]
    body = body.split("?", 1)[0]
    version = ""
    if "@" in body:
        body, version = body.rsplit("@", 1)
    parts = body.split("/")
    ptype = parts[0] if parts else ""
    name = parts[-1] if len(parts) > 1 else ""
    ecosystem = PURL_ECOSYSTEM.get(ptype, ptype)
    return ecosystem, name, version


def _cycle_component(raw: dict[str, Any], idx: int) -> Component | None:
    name = str(raw.get("name") or raw.get("component") or "").strip()
    if not name:
        return None
    version = str(raw.get("version") or "")
    purl = raw.get("purl")
    ecosystem = None
    if isinstance(purl, str):
        ecosystem, purl_name, purl_version = parse_purl(purl)
        if not name:
            name = purl_name
        if not version:
            version = purl_version
    bom_ref = str(raw.get("bom-ref") or raw.get("bomRef") or purl or f"{name}@{version}")
    return Component(
        bom_ref=bom_ref or f"component-{idx}",
        name=name,
        version=version,
        purl=purl if isinstance(purl, str) else None,
        ecosystem=ecosystem,
    )


def _spdx_component(raw: dict[str, Any], idx: int) -> Component | None:
    name = str(raw.get("name") or "").strip()
    if not name:
        return None
    version = str(raw.get("versionInfo") or "")
    purl = None
    for ref in raw.get("externalRefs", []) or []:
        if isinstance(ref, dict) and ref.get("referenceType") == "purl":
            purl = str(ref.get("referenceLocator") or "")
            break
    ecosystem = None
    if purl:
        ecosystem, _, purl_version = parse_purl(purl)
        if not version:
            version = purl_version
    bom_ref = str(raw.get("SPDXID") or purl or f"{name}@{version}")
    return Component(
        bom_ref=bom_ref or f"spdx-{idx}",
        name=name,
        version=version,
        purl=purl,
        ecosystem=ecosystem,
    )


def load_sbom(path: str | Path) -> tuple[str, list[Component]]:
    """Load an SBOM and return (format, components). Accepts CycloneDX and SPDX JSON."""
    p = Path(path)
    if not p.is_file():
        raise SbomError(f"SBOM not found: {p}")
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SbomError(f"SBOM is not valid JSON: {exc}") from exc
    if not isinstance(doc, dict):
        raise SbomError("SBOM root must be a JSON object")

    components: list[Component] = []
    if doc.get("bomFormat") == "CycloneDX":
        fmt = "cyclonedx"
        raws = list(doc.get("components", []) or [])
        meta = doc.get("metadata", {}).get("component")
        if isinstance(meta, dict):
            raws.insert(0, meta)
        for idx, raw in enumerate(raws):
            if isinstance(raw, dict):
                comp = _cycle_component(raw, idx)
                if comp is not None:
                    components.append(comp)
    elif "spdxVersion" in doc:
        fmt = "spdx"
        for idx, raw in enumerate(doc.get("packages", []) or []):
            if isinstance(raw, dict):
                comp = _spdx_component(raw, idx)
                if comp is not None:
                    components.append(comp)
    else:
        raise SbomError("Unrecognised SBOM: expected CycloneDX (bomFormat) or SPDX (spdxVersion)")
    return fmt, components
