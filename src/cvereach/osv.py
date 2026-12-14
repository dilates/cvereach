"""Load OSV records and simple cvereach advisory files from a directory."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from cvereach.models import Vulnerability


class AdvisoryError(ValueError):
    """Raised when an advisory file cannot be parsed."""


def _severity(raw: dict[str, Any]) -> str | None:
    for sev in raw.get("severity", []) or []:
        if isinstance(sev, dict) and sev.get("score"):
            return str(sev["score"])
    db = raw.get("database_specific")
    if isinstance(db, dict) and db.get("severity"):
        return str(db["severity"])
    return None


def _fixed_versions(affected: dict[str, Any]) -> list[str]:
    fixed: list[str] = []
    for rng in affected.get("ranges", []) or []:
        if not isinstance(rng, dict):
            continue
        for event in rng.get("events", []) or []:
            if isinstance(event, dict) and "fixed" in event:
                fixed.append(str(event["fixed"]))
    db = affected.get("database_specific")
    if isinstance(db, dict) and db.get("fixed"):
        fixed.append(str(db["fixed"]))
    return fixed


def _from_osv(raw: dict[str, Any], source: str) -> list[Vulnerability]:
    vid = str(raw.get("id") or raw.get("aliases", ["?"])[0])
    summary = str(raw.get("summary") or raw.get("details") or "").strip().splitlines()[0:1]
    summary_text = summary[0] if summary else ""
    severity = _severity(raw)
    out: list[Vulnerability] = []
    affected_list = raw.get("affected", []) or []
    if not affected_list:
        out.append(
            Vulnerability(
                id=vid,
                package=str(raw.get("package") or ""),
                ecosystem=None,
                summary=summary_text,
                severity=severity,
                source=source,
            )
        )
        return out
    for affected in affected_list:
        if not isinstance(affected, dict):
            continue
        pkg = affected.get("package", {})
        if not isinstance(pkg, dict):
            pkg = {}
        name = str(pkg.get("name") or "")
        eco_extra = affected.get("ecosystem_specific", {}) or {}
        symbols: tuple[str, ...] = ()
        if isinstance(eco_extra, dict):
            symbols = tuple(str(s) for s in eco_extra.get("symbols", []) or [])
        out.append(
            Vulnerability(
                id=vid,
                package=name,
                ecosystem=str(pkg.get("ecosystem") or "") or None,
                summary=summary_text,
                symbols=symbols,
                severity=severity,
                fixed_in=tuple(_fixed_versions(affected)),
                source=source,
            )
        )
    return out


def _from_simple(raw: dict[str, Any], source: str) -> list[Vulnerability]:
    if not raw.get("id") or not raw.get("package"):
        raise AdvisoryError(f"{source}: simple advisory needs id and package")
    return [
        Vulnerability(
            id=str(raw["id"]),
            package=str(raw["package"]),
            ecosystem=str(raw.get("ecosystem") or "") or None,
            summary=str(raw.get("summary") or ""),
            symbols=tuple(str(s) for s in raw.get("symbols", []) or []),
            severity=str(raw.get("severity") or "") or None,
            fixed_in=tuple(str(s) for s in raw.get("fixed_in", []) or []),
            source=source,
        )
    ]


def load_vulns(path: str | Path) -> list[Vulnerability]:
    """Load every *.json advisory under a file or directory."""
    p = Path(path)
    if not p.exists():
        raise AdvisoryError(f"Advisory path not found: {p}")
    files = sorted(p.rglob("*.json")) if p.is_dir() else [p]
    vulns: list[Vulnerability] = []
    for f in files:
        try:
            raw = json.loads(f.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise AdvisoryError(f"{f}: invalid JSON: {exc}") from exc
        records = raw if isinstance(raw, list) else [raw]
        for rec in records:
            if not isinstance(rec, dict):
                continue
            if "affected" in rec:
                vulns.extend(_from_osv(rec, str(f)))
            else:
                vulns.extend(_from_simple(rec, str(f)))
    return vulns
