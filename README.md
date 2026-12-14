# cvereach

**Is the vulnerability actually reachable?**

Local-first CVE reachability analysis. Feed it an SBOM, a directory of advisories, and a call
graph; it tells you whether the vulnerable symbols are **actually called**, then emits
[CycloneDX VEX](https://cyclonedx.org/capabilities/vex/) proving it.

```console
$ cvereach --sbom bom.json --vulns advisories/ --graph graph.json
                  cvereach
┌─────────────────────┬───────┐
│ metric              │ value │
├─────────────────────┼───────┤
│ components          │     4 │
│ advisories          │     3 │
│ matched             │     3 │
│ affected            │     1 │
│ not_affected        │     2 │
│ under_investigation │     0 │
└─────────────────────┴───────┘
affected CVE-2022-1292 in openssl@3.0.1: reachable via n_main -> n_cfg -> n_read (depth 2)
```

Every other SCA tool tells you a package version is *in range*. Most of those CVEs are never
called. cvereach answers the only question that changes a decision: **can an attacker reach the
code?**

## Why another one?

Reachability analysis is fragmented and immature. The OSS options are small and the mature ones
are closed. cvereach is open, offline, deterministic, and produces artifacts you can audit.

| | cvereach | vulnreach | DepRisk | Endor / Semgrep |
|---|---|---|---|---|
| Open source | ✅ | ✅ | ✅ | ❌ |
| Fully offline | ✅ | ✅ | ⚠️ live registry | ❌ |
| Byte-reproducible facts | ✅ | ❌ | ❌ | — |
| CycloneDX VEX out | ✅ | ❌ | ❌ | ✅ (paid) |
| SARIF / CI gate | ✅ | ❌ | ✅ | ✅ |
| Evidence path per verdict | ✅ | ✅ | ❌ | — |

## Install

```console
pipx install .            # or: uv tool install .
```

Python 3.11+. `scan` never touches the network; `advisories fetch` and `enrich` are explicit online steps with pinned caches.

## Quickstart

```console
cvereach scan \
  --sbom examples/sbom.json \
  --vulns examples/vulns \
  --graph examples/graph.json \
  --out out
```

Need the inputs? cvereach can build them:

```console
cvereach graph src/ --out graph.json                  # Python, JS/TS, Go call graph
cvereach lockfile package-lock.json --out sbom.json    # lockfile -> CycloneDX SBOM
cvereach advisories fetch --sbom sbom.json --out advisories
cvereach enrich --id CVE-2022-1292                      # cache EPSS + CISA KEV
```

Outputs:

| file | contents |
|---|---|
| `facts.json` | deterministic source of truth (verdicts, evidence, stats) |
| `vex.json` | CycloneDX 1.6 VEX, `affected` / `not_affected` + justification |
| `report.sarif` | SARIF 2.1.0 for GitHub code scanning |
| `report.md` | plain Markdown report |
| `report.html` | self-contained dark HTML report |
| `sbom.vex.json` | SBOM with the VEX analysis embedded (`--embed-vex`) |

## Inputs

**SBOM** — CycloneDX JSON (`bomFormat`) or SPDX JSON (`spdxVersion`).

**Advisories** — a file or directory of JSON. Native [OSV](https://ossf.github.io/osv-schema/)
records work as-is; the reachability signal comes from `affected[].ecosystem_specific.symbols`.
A minimal format is also accepted:

```json
{
  "id": "CVE-2022-1292",
  "package": "openssl",
  "ecosystem": "generic",
  "summary": "command injection in c_rehash",
  "symbols": ["SSL_read"],
  "severity": "7.5",
  "fixed_in": ["3.0.3"]
}
```

**Call graph** — any analyser that can emit this shape:

```json
{
  "nodes": [{ "id": "n_main", "name": "main", "file": "src/main.c", "line": 12, "is_root": true }],
  "edges": [{ "from": "n_main", "to": "n_cfg" }],
  "roots": ["n_main"]
}
```

Omit `is_root` / `roots` to treat every node as a possible entry point (conservative).
Or let cvereach build one from source: `cvereach graph <dir>` (Python AST, JS/TS and Go).

## Verdicts

| state | meaning | VEX justification |
|---|---|---|
| `affected` | vulnerable symbol reachable from a root; path given | — |
| `not_affected` | symbol absent from the graph | `code_not_present` |
| `not_affected` | symbol present but no path from any root | `code_not_reachable` |
| `not_affected` | package imported by no source file (`--source`) | `code_not_present` |
| `affected` | imported, but advisory lists no symbols (low confidence) | — |
| `under_investigation` | no graph, or advisory lists no symbols | — |

## Confidence tiers

Reachability is layered, strongest first: symbol path from a root, then import
usage, then no evidence. Every verdict records its `confidence`, the `usage`
signal it used and, when there is a parent chain, who `introduced_by` it.

## Working with results

```console
# suppress with a justification + expiry, re-checked on every run
cvereach scan ... --ignore .cvereach/ignore.toml

# only report what changed since the last run
cvereach scan ... --baseline out/facts.json

# rank by exploitability: fail on KEV or EPSS >= threshold
cvereach scan ... --enrichment .cvereach/enrichment.json \
  --fail-on risk --epss-threshold 0.3

# monorepo: one report per service, grouped by target
cvereach scan --sbom services/*/sbom.json --vulns advisories --out report
```

cvereach never guesses. If it cannot prove reachability from the evidence, it says so.

## Reporting and policy

`--format` adds machine-readable outputs next to the HTML report:

| `--format` | File | Use |
| --- | --- | --- |
| `csv` | `report.csv` | spreadsheets, tickets |
| `junit` | `report.junit.xml` | CI test reports (affected counts as a failure) |
| `openvex` | `vex.openvex.json` | OpenVEX for scanners that speak it |

```bash
cvereach scan --sbom sbom.json --vulns advisories --graph graph.json \
  --format csv --format junit --format openvex --fix-plan
```

`--fix-plan` writes `fixes.md`: the findings grouped by package with the
minimal upgrade per group, ordered by exploitability.

### Reading results without the report

```bash
cvereach list out/facts.json --state affected --sort epss
cvereach explain CVE-2022-1292 --facts out/facts.json
```

`list` filters by state, severity, KEV membership, EPSS floor or component;
`explain` prints the full evidence trail for one advisory.

### Input health

```bash
cvereach doctor --sbom sbom.json --vulns advisories --source src
```

`doctor` checks that the inputs parse, reports call-graph size and symbol
coverage, and exits non-zero when something is unusable. Symbol coverage — the
share of matched findings decided by symbol evidence rather than the import
tier — is also recorded in `facts.json` and can be gated:

```bash
cvereach scan ... --min-symbol-coverage 0.6
```

### Configuration

`cvereach.toml` in the working directory (or `--config path`) supplies scan
defaults; flags still win.

```toml
[scan]
sbom = ["sbom.json"]
vulns = "advisories"
source = "src"          # a call graph is built automatically when none is given
fail_on = "affected"
min_symbol_coverage = 0.6
formats = ["csv", "openvex"]
```

### Policy

`.cvereach/policy.toml` states what the project will not tolerate, and
`--fail-on policy` turns it into a gate.

```toml
[policy]
forbid_kev = true
max_epss = 0.5
max_severity = "high"
deny_packages = ["left-pad"]
require_suppression_reason = true
```

Violations appear in the summary and fail the build.

## Exit codes

| code | meaning |
|---|---|
| `0` | scan completed, gate passed |
| `1` | gate failed (`--fail-on affected`, the default) |
| `2` | usage or input error |

`--fail-on any` fails on any matched advisory; `--fail-on none` never fails.

## Determinism

`facts.json` is byte-identical for identical inputs. Session ids are `uuid5` of the config;
timestamps honour `SOURCE_DATE_EPOCH`:

```console
SOURCE_DATE_EPOCH=1700000000 cvereach --sbom ... --vulns ... --out out
```

## Limitations

- Reachability is only as good as the supplied call graph. cvereach does not build one.
- Dynamic dispatch, reflection, callbacks and function pointers may create edges a static graph
  misses. Treat `not_affected` as *evidence-backed*, not *proof*.
- Matching is by symbol name and package name. Overloads and same-named symbols across packages
  are resolved conservatively (any match counts).
- Version-range evaluation is not performed: advisories supplied are assumed to apply to the
  component version. Pair with an SCA tool if you need range filtering.

## Threat model

cvereach is an offline analyser. It reads untrusted JSON and writes files. It does not execute
the code it analyses, does not make network calls, and does not follow symlinks outside its
inputs. Malformed input fails closed with exit code `2`.

## License

BSD-3-Clause.
 