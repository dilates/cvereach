# Formats

## SBOM

### CycloneDX 1.6

Reads `components[]` and `metadata.component`. The `purl` supplies the ecosystem.

### SPDX 2.3

Reads `packages[]`; the purl is taken from `externalRefs[]` where
`referenceType == "purl"`.

## Advisories

### OSV

Any OSV record. The affected symbols come from `affected[].ecosystem_specific.symbols`;
`affected[].ranges[].events[].fixed` populates `fixed_in`.

```json
{
  "id": "CVE-2022-1292",
  "summary": "...",
  "affected": [
    {
      "package": { "ecosystem": "generic", "name": "openssl" },
      "ranges": [{ "type": "SEMVER", "events": [{ "fixed": "3.0.3" }] }],
      "ecosystem_specific": { "symbols": ["SSL_read"] }
    }
  ]
}
```

### Minimal

```json
{
  "id": "CVE-2022-1292",
  "package": "openssl",
  "ecosystem": "generic",
  "summary": "...",
  "symbols": ["SSL_read"],
  "severity": "7.5",
  "fixed_in": ["3.0.3"]
}
```

`package` may also be a purl.

## Call graph

```json
{
  "nodes": [
    { "id": "n_main", "name": "main", "file": "src/main.c", "line": 12, "is_root": true },
    { "id": "n_read", "name": "ssl3.SSL_read", "file": "src/tls.c", "line": 88 }
  ],
  "edges": [{ "from": "n_main", "to": "n_read" }],
  "roots": ["n_main"]
}
```

`roots` defaults to nodes with `is_root: true`, then to every node.

## Symbol matching

`--match` controls how a node name is compared to an advisory symbol:

| mode | matches |
|---|---|
| `exact` | `node.name == symbol` |
| `suffix` (default) | last segment of `node.name` equals `symbol` (`.`, `::`, `:`, `/`, `$` separators) |
| `prefix` | `node.name.startswith(symbol)` |

## facts.json

See `src/cvereach/facts.py`. `schema_version` is `1`. The document is sorted-key JSON and is
byte-identical for identical inputs.

## Verdicts (v0.2)

Each verdict carries the original fields plus, when known:

| field | meaning |
|---|---|
| `confidence` | `high` for symbol-level evidence, `low` for import-level |
| `usage` | `imported`, `not_imported` or `unknown` |
| `introduced_by` | dependency chain, e.g. `app@1 -> mid@1 -> lib@2` |
| `fix` | first fixed release, from the advisory |
| `epss` / `kev` | cached exploitability signals |
| `suppressed` / `original_state` | present when a suppression changed the verdict |

The `changes` array (baseline mode) holds `new`, `changed` and `resolved` entries how a
verdict differs from a previous `facts.json`.
