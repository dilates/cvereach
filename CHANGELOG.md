# Changelog

All notable changes are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] - 2026-12-13

### Added
- OpenVEX 0.2.0, CSV and JUnit XML outputs (`--format`, `report.csv`,
  `report.junit.xml`, `vex.openvex.json`).
- `cvereach list` filters and sorts findings from a facts document.
- `cvereach explain <CVE>` prints the full evidence trail for one advisory.
- `cvereach doctor` checks input health and reports advisory symbol coverage.
- Symbol-coverage metric in `facts.json` and `--min-symbol-coverage` CI gate.
- `cvereach.toml` project config (`--config`) supplying scan defaults.
- Policy engine (`.cvereach/policy.toml`) with `--fail-on policy`: KEV ban,
  EPSS and severity ceilings, denied packages, suppression-reason enforcement.
- `--fix-plan` writes a grouped, risk-ordered remediation plan.
- Call graphs are built automatically when `--source` is given without `--graph`.
- `cvereach list` accepts `--state`, `--severity`, `--kev`, `--min-epss`,
  `--component`, `--sort` and `--limit`.

## [0.2.0] - 2026-12-13

### Added
- `cvereach graph` builds call graphs from Python, JavaScript/TypeScript and Go sources.
- Import-usage tier: dependencies referenced by no source file are `not_affected`
  (`code_not_present`); imported packages without symbol data are `affected` at low confidence.
- `cvereach advisories fetch` pins OSV results into a dated, offline snapshot.
- `cvereach lockfile` converts package-lock.json, uv.lock, poetry.lock, Cargo.lock and go.mod
  into CycloneDX SBOMs.
- EPSS and CISA KEV enrichment (`cvereach enrich`, `--enrichment`, `--fail-on risk`).
- Baseline mode (`--baseline`) reports only new, changed and resolved verdicts.
- Suppressions (`--ignore`) with justification, owner and expiry; expired entries warn.
- Upgrade advice from `fixed_in`, and `introduced_by` dependency chains from SBOM graphs.
- Multi-target scans (`--sbom` repeatable) with one combined, per-target report.
- `--embed-vex` writes the SBOM with VEX analysis inline.
- Per-verdict `confidence`, `usage` and suppression metadata in facts, SARIF and reports.

## [0.1.0] - 2026-12-13

### Added
- SBOM ingestion: CycloneDX 1.6 and SPDX 2.3 JSON.
- Advisory ingestion: native OSV records and a minimal cvereach format.
- Call-graph ingestion and deterministic multi-source BFS reachability.
- Verdicts: `affected`, `not_affected` (`code_not_present` / `code_not_reachable`),
  `under_investigation`.
- Outputs: `facts.json`, CycloneDX 1.6 `vex.json`, SARIF 2.1.0, Markdown and HTML reports.
- CI gate via `--fail-on affected|any|none`.
- Byte-reproducible facts with `SOURCE_DATE_EPOCH` support.
