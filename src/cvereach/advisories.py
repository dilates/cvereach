"""Fetch OSV advisories into a pinned, offline, reproducible cache."""

from __future__ import annotations

import hashlib
import json
import urllib.request
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

API = "https://api.osv.dev/v1/query"
Fetcher = Callable[[str, dict[str, Any] | None], Any]


class AdvisoryFetchError(ValueError):
    """Raised when advisories cannot be fetched or written."""


def _post(url: str, payload: dict[str, Any] | None = None) -> Any:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    request = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json"}
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.loads(response.read().decode("utf-8"))
    except OSError as exc:  # pragma: no cover - network dependent
        raise AdvisoryFetchError(f"cannot reach {url}: {exc}") from exc


def _digest(raw: Any) -> str:
    encoded = json.dumps(raw, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _canonical(raw: Any) -> str:
    return json.dumps(raw, indent=2, sort_keys=True) + "\n"


def snapshot_dir(out: str | Path, snapshot: str) -> Path:
    """Return the pinned snapshot directory for a date."""
    return Path(out) / snapshot


def advisories_dir(out: str | Path, snapshot: str) -> Path:
    """Return the directory holding the pinned advisory documents."""
    return snapshot_dir(out, snapshot) / "advisories"


def fetch(
    ecosystem: str,
    packages: Sequence[tuple[str, str]],
    out: str | Path,
    snapshot: str,
    offline: bool = False,
    force: bool = False,
    fetcher: Fetcher | None = None,
    timestamp: str = "",
) -> Path:
    """Pin OSV advisories for ``packages`` and return their directory.

    A snapshot already on disk is reused as-is, so repeated runs never change
    the advisory set. Pass ``force`` to refresh it; pass ``offline`` to refuse
    network access entirely.
    """
    root = snapshot_dir(out, snapshot)
    manifest = root / "manifest.json"
    target = advisories_dir(out, snapshot)
    if manifest.is_file() and not force:
        return target
    if offline:
        raise AdvisoryFetchError(f"snapshot {snapshot} is not cached under {root}")
    fetch_one = fetcher or _post
    records: list[dict[str, Any]] = []
    for name, version in sorted(packages):
        payload: dict[str, Any] = {"package": {"name": name, "ecosystem": ecosystem}}
        if version:
            payload["version"] = version
        raw = fetch_one(API, payload)
        vulns = raw.get("vulns", []) if isinstance(raw, dict) else []
        ids: list[str] = []
        for vuln in vulns:
            if not isinstance(vuln, dict):
                continue
            vuln_id = str(vuln.get("id", ""))
            if not vuln_id:
                continue
            ids.append(vuln_id)
            directory = target / name
            directory.mkdir(parents=True, exist_ok=True)
            (directory / f"{vuln_id}.json").write_text(_canonical(vuln), encoding="utf-8")
        records.append({"name": name, "version": version, "advisories": sorted(ids)})
    root.mkdir(parents=True, exist_ok=True)
    document = {
        "snapshot": snapshot,
        "ecosystem": ecosystem,
        "fetched_utc": timestamp,
        "packages": records,
        "digest": _digest(records),
    }
    manifest.write_text(_canonical(document), encoding="utf-8")
    return target
