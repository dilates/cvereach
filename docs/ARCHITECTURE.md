# Architecture

## Principles

1. **Facts before narrative.** `facts.json` is the source of truth. Markdown, HTML, VEX and
   SARIF are rendered from it.
2. **Determinism.** Collections are sorted at serialisation; the facts digest excludes the
   session id; timestamps honour `SOURCE_DATE_EPOCH`.
3. **Fail closed.** Unknown formats and missing symbols are explicit states.
4. **Offline.** No runtime network access.
5. **Evidence.** Every verdict carries the reason and, when reachable, the call path.

## Pipeline

```
sbom.load_sbom ─┐
osv.load_vulns ─┼─► verdict.decide ─► FactsDoc ─► vex ─► FactsDoc payload
callgraph.load ─┘        ▲                     ├─► sarif
                         │                     ├─► report.markdown
                 reach.analyse                 └─► report.html
```

## Modules

| module | responsibility |
|---|---|
| `models` | typed dataclasses: component, vulnerability, graph, reach result, verdict |
| `sbom` | CycloneDX / SPDX parsing, purl → ecosystem |
| `osv` | advisory loading, OSV and minimal formats |
| `callgraph` | graph loading and the symbol-name index |
| `reach` | symbol matching, adjacency, multi-source BFS |
| `verdict` | package matching and state decisions |
| `facts` | the reproducible facts document |
| `vex` | CycloneDX 1.6 VEX with a deterministic `uuid5` serial |
| `sarif` | SARIF 2.1.0 output |
| `report` | Markdown and HTML rendering |
| `pipeline` | orchestration and the content digest |
| `cli` | typer entry point and exit codes |

## Reachability

Multi-source BFS from the configured roots over the caller → callee adjacency. The first target
node reached wins; ties are broken deterministically by sorted traversal, so the returned path is
stable across runs. A symbol that exists but has no path from any root is `code_not_reachable`;
a symbol that does not exist in the graph is `code_not_present`.

## Extending

- New SBOM format: add a branch in `sbom.load_sbom`.
- New advisory format: add a branch in `osv.load_vulns`.
- New output: render from `FactsDoc`, never recompute verdicts.
