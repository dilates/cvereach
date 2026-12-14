"""EPSS scores and CISA KEV membership, cached for reproducible offline reuse."""

from __future__ import annotations

import json
import urllib.parse
import urllib.request
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

EPSS_URL = "https://api.first.org/data/v1/epss"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
Fetcher = Callable[[str], Any]


class EnrichmentError(ValueError):
    """Raised when exploitation data cannot be fetched or read."""


@dataclass(frozen=True)
class Enrichment:
    """Exploitation signals known for one advisory."""

    epss: float | None = None
    kev: bool | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly mapping of the signals."""
        return {"epss": self.epss, "kev": self.kev}


def _http(url: str) -> Any:
    try:
        with urllib.request.urlopen(url, timeout=30) as response:
            return json.loads(response.read().decode("utf-8"))
    except OSError as exc:  # pragma: no cover - network dependent
        raise EnrichmentError(f"cannot reach {url}: {exc}") from exc


def load_cache(path: str | Path | None) -> dict[str, Enrichment]:
    """Read the enrichment cache, returning an empty map when it does not exist."""
    if path is None:
        return {}
    file = Path(path)
    if not file.is_file():
        return {}
    try:
        raw = json.loads(file.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise EnrichmentError(f"invalid enrichment cache {file}: {exc}") from exc
    epss = raw.get("epss") or {}
    kev = {str(item) for item in raw.get("kev") or []}
    result: dict[str, Enrichment] = {}
    for vuln_id in sorted({str(key) for key in epss} | kev):
        score = epss.get(vuln_id)
        result[vuln_id] = Enrichment(
            epss=float(score) if score is not None else None,
            kev=vuln_id in kev,
        )
    return result


def _save(path: Path, data: dict[str, Enrichment], timestamp: str) -> None:
    payload = {
        "fetched_utc": timestamp,
        "epss": {
            vuln_id: entry.epss
            for vuln_id, entry in sorted(data.items())
            if entry.epss is not None
        },
        "kev": sorted(vuln_id for vuln_id, entry in data.items() if entry.kev),
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _fetch_epss(ids: Sequence[str], fetcher: Fetcher) -> dict[str, float]:
    if not ids:
        return {}
    query = urllib.parse.urlencode({"cve": ",".join(sorted(ids))})
    try:
        raw = fetcher(f"{EPSS_URL}?{query}")
    except EnrichmentError:
        raise
    except OSError as exc:  # pragma: no cover - network dependent
        raise EnrichmentError(f"EPSS lookup failed: {exc}") from exc
    scores: dict[str, float] = {}
    for row in raw.get("data", []) if isinstance(raw, dict) else []:
        if not isinstance(row, dict):
            continue
        vuln_id = str(row.get("cve", ""))
        if not vuln_id:
            continue
        value = row.get("epss")
        if value is None:
            continue
        try:
            scores[vuln_id] = float(value)
        except (TypeError, ValueError):
            continue
    return scores


def _fetch_kev(fetcher: Fetcher) -> set[str]:
    try:
        raw = fetcher(KEV_URL)
    except EnrichmentError:
        raise
    except OSError as exc:  # pragma: no cover - network dependent
        raise EnrichmentError(f"CISA KEV lookup failed: {exc}") from exc
    entries = raw.get("vulnerabilities", []) if isinstance(raw, dict) else []
    return {
        str(entry.get("cveID"))
        for entry in entries
        if isinstance(entry, dict) and entry.get("cveID")
    }


def fetch(
    ids: Sequence[str],
    cache_path: str | Path,
    offline: bool = False,
    fetcher: Fetcher | None = None,
    timestamp: str = "",
) -> dict[str, Enrichment]:
    """Fetch missing signals into the cache and return the entries for ``ids``."""
    wanted = sorted({item for item in ids if item})
    cached = load_cache(cache_path)
    if offline:
        return {vuln_id: cached.get(vuln_id, Enrichment()) for vuln_id in wanted}
    fetch_one = fetcher or _http
    scores = _fetch_epss(wanted, fetch_one)
    kev = _fetch_kev(fetch_one)
    merged = dict(cached)
    for vuln_id in wanted:
        previous = merged.get(vuln_id, Enrichment())
        merged[vuln_id] = Enrichment(
            epss=scores.get(vuln_id, previous.epss),
            kev=vuln_id in kev,
        )
    _save(Path(cache_path), merged, timestamp)
    return {vuln_id: merged.get(vuln_id, Enrichment()) for vuln_id in wanted}
