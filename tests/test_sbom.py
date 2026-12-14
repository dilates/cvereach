"""Tests for SBOM and advisory parsing."""

from __future__ import annotations

from pathlib import Path

import pytest

from cvereach.osv import load_vulns
from cvereach.sbom import SbomError, load_sbom, parse_purl

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def test_parse_purl() -> None:
    assert parse_purl("pkg:pypi/requests@2.31.0") == ("PyPI", "requests", "2.31.0")
    assert parse_purl("pkg:generic/openssl@3.0.1") == ("generic", "openssl", "3.0.1")
    assert parse_purl("pkg:npm/%40scope/pkg@1.0.0?type=module") == ("npm", "pkg", "1.0.0")


def test_load_cyclonedx() -> None:
    fmt, components = load_sbom(EXAMPLES / "sbom.json")
    assert fmt == "cyclonedx"
    names = {c.name for c in components}
    assert {"openssl", "zlib", "requests"} <= names


def test_load_spdx(tmp_path: Path) -> None:
    doc = tmp_path / "spdx.json"
    doc.write_text(
        '{"spdxVersion":"SPDX-2.3","packages":[{"name":"left-pad","versionInfo":"1.3.0",'
        '"externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:npm/left-pad@1.3.0"}]}]}',
        encoding="utf-8",
    )
    fmt, components = load_sbom(doc)
    assert fmt == "spdx"
    assert components[0].ecosystem == "npm"


def test_load_vulns_osv() -> None:
    vulns = load_vulns(EXAMPLES / "vulns")
    ids = {v.id for v in vulns}
    assert "CVE-2022-1292" in ids
    ssl = next(v for v in vulns if v.id == "CVE-2022-1292")
    assert ssl.symbols == ("SSL_read",)


def test_bad_sbom_raises(tmp_path: Path) -> None:
    with pytest.raises(SbomError):
        load_sbom(tmp_path / "missing.json")
