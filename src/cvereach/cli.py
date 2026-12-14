"""Command line interface for cvereach.

Exit codes: 0 ok, 1 gate failure, 2 usage or input error.
"""

from __future__ import annotations

import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any, NoReturn

import typer
from rich.console import Console
from rich.table import Table

from . import __version__
from .advisories import AdvisoryFetchError
from .advisories import fetch as fetch_advisories
from .baseline import BaselineError
from .callgraph import GraphError, load_graph
from .config import find_config, load_config, pick
from .enrich import EnrichmentError
from .enrich import fetch as fetch_enrichment
from .fixplan import build_plan
from .graphbuild import GraphBuildError, build_graph, write_graph
from .ignore import IgnoreError
from .lockfiles import LockfileError, load_lockfile, sbom_from_lockfile
from .models import ScanConfig
from .osv import AdvisoryError, load_vulns
from .outputs import to_csv, to_junit, to_openvex
from .pipeline import ScanOutputs, run_scans
from .policy import SEVERITY_RANK, PolicyError, evaluate, load_policy
from .sbom import SbomError, load_sbom
from .verdict import STATE_AFFECTED
from .vex import merge_into_sbom

app = typer.Typer(
    name="cvereach",
    help="Offline CVE reachability analysis and CycloneDX VEX from an SBOM and a call graph.",
    no_args_is_help=True,
    add_completion=False,
)

console = Console()
err_console = Console(stderr=True, style="red")

MATCH_MODES = ("exact", "prefix", "suffix")
FAIL_MODES = ("none", "any", "affected", "risk", "policy")
OUTPUT_FORMATS = ("csv", "junit", "openvex")
STATE_ORDER = {"affected": 0, "under_investigation": 1, "not_affected": 2}


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"cvereach {__version__}")
        raise typer.Exit()


@app.callback()
def _root(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            callback=_version_callback,
            is_eager=True,
            help="Show the version and exit.",
        ),
    ] = False,
) -> None:
    """Answer whether a vulnerability is actually reachable, and say why."""


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _die(message: str) -> NoReturn:
    err_console.print(f"error: {message}")
    raise typer.Exit(2)


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _take(supplied: Any, settings: dict[str, Any], key: str) -> Any:
    """Return the explicit value, or the config value, or None."""
    if supplied is not None:
        return supplied
    return settings.get(key)


def _as_path(value: Any) -> Path | None:
    return None if value is None else Path(str(value))


def _text(value: Any) -> str | None:
    return None if value is None else str(value)


def _summary(outputs: ScanOutputs, out_dir: Path, violations: list[str]) -> None:
    stats = outputs.facts.stats
    table = Table(title="cvereach", show_header=True, header_style="bold")
    table.add_column("Result", style="cyan")
    table.add_column("Value", justify="right")
    for key in (
        "components",
        "advisories",
        "matched",
        "affected",
        "not_affected",
        "under_investigation",
    ):
        table.add_row(key.replace("_", " "), str(stats.get(key, 0)))
    if "suppressed" in stats:
        table.add_row("suppressed", str(stats["suppressed"]))
    if "symbol_coverage" in stats:
        table.add_row("symbol coverage", f"{float(stats['symbol_coverage']) * 100:.1f}%")
    if outputs.facts.changes:
        table.add_row("baseline changes", str(len(outputs.facts.changes)))
    console.print(table)

    affected = [item for item in outputs.facts.verdicts if item.state == STATE_AFFECTED]
    for item in affected:
        console.print(f"[red]{item.vuln_id}[/red] {item.component}@{item.version}: {item.detail}")
    for violation in violations:
        console.print(f"[yellow]policy[/yellow] {violation}")
    for warning in stats.get("suppression_warnings", []) or []:
        console.print(f"[yellow]suppression[/yellow] {warning}")
    console.print(f"wrote outputs to [bold]{out_dir}[/bold]")


def _gate_failed(
    outputs: ScanOutputs,
    fail_on: str,
    threshold: float,
    policy_path: Path | None,
) -> bool:
    verdicts = outputs.facts.verdicts
    if fail_on == "none":
        return False
    if fail_on == "any":
        return bool(verdicts)
    if fail_on == "risk":
        return any(
            item.state == STATE_AFFECTED
            and (bool(item.kev) or (item.epss or 0.0) >= threshold)
            for item in verdicts
        )
    if fail_on == "policy":
        return bool(evaluate(load_policy(policy_path), verdicts)) if policy_path else False
    return any(item.state == STATE_AFFECTED for item in verdicts)


def _payloads(
    outputs: ScanOutputs,
    out_dir: Path,
    embed: bool,
    sbom: Path | None,
    formats: list[str],
    fix_plan: bool,
) -> None:
    verdicts = outputs.facts.verdicts
    _write(out_dir / "facts.json", outputs.facts.to_json())
    _write(out_dir / "vex.json", json.dumps(outputs.vex, indent=2, sort_keys=True) + "\n")
    _write(out_dir / "report.sarif", json.dumps(outputs.sarif, indent=2, sort_keys=True) + "\n")
    _write(out_dir / "report.md", outputs.markdown)
    _write(out_dir / "report.html", outputs.html)

    for fmt in formats:
        if fmt == "csv":
            _write(out_dir / "report.csv", to_csv(verdicts))
        elif fmt == "junit":
            _write(out_dir / "report.junit.xml", to_junit(verdicts))
        elif fmt == "openvex":
            document = to_openvex(verdicts, f"urn:uuid:{outputs.facts.session_id}", outputs.facts.created_utc)
            _write(out_dir / "vex.openvex.json", json.dumps(document, indent=2, sort_keys=True) + "\n")

    if fix_plan:
        _write(out_dir / "fixes.md", build_plan(verdicts))

    if embed and sbom is not None:
        try:
            source = json.loads(sbom.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            _die(f"cannot embed VEX, {sbom} is unreadable: {exc}")
        merged = merge_into_sbom(source, outputs.vex)
        _write(out_dir / "sbom.vex.json", json.dumps(merged, indent=2, sort_keys=True) + "\n")


@app.command()
def scan(
    sbom: Annotated[
        list[Path] | None,
        typer.Option("--sbom", help="SBOM file (repeat for a monorepo)."),
    ] = None,
    vulns: Annotated[
        Path | None,
        typer.Option("--vulns", help="Advisory file or directory of advisories."),
    ] = None,
    graph: Annotated[
        Path | None,
        typer.Option("--graph", help="Call graph JSON (built from --source when omitted)."),
    ] = None,
    out_dir: Annotated[Path | None, typer.Option("--out", help="Output directory.")] = None,
    match: Annotated[
        str | None,
        typer.Option("--match", help="Symbol match mode: exact, prefix or suffix."),
    ] = None,
    root: Annotated[
        list[str] | None,
        typer.Option("--root", help="Call-graph entry point (repeatable)."),
    ] = None,
    source: Annotated[
        Path | None,
        typer.Option("--source", help="Project source tree for import and call-graph analysis."),
    ] = None,
    lang: Annotated[
        str | None,
        typer.Option("--lang", help="Source language: python, javascript or go."),
    ] = None,
    ignore: Annotated[Path | None, typer.Option("--ignore", help="Suppression file.")] = None,
    baseline: Annotated[
        Path | None,
        typer.Option("--baseline", help="Previous facts.json to diff against."),
    ] = None,
    enrichment: Annotated[
        Path | None,
        typer.Option("--enrichment", help="EPSS and CISA KEV cache file."),
    ] = None,
    policy_path: Annotated[
        Path | None,
        typer.Option("--policy", help="Policy file (default: .cvereach/policy.toml)."),
    ] = None,
    config_path: Annotated[
        Path | None,
        typer.Option("--config", help="Config file (default: nearest cvereach.toml)."),
    ] = None,
    formats: Annotated[
        list[str] | None,
        typer.Option("--format", help="Extra output: csv, junit or openvex (repeatable)."),
    ] = None,
    fix_plan: Annotated[
        bool,
        typer.Option("--fix-plan", help="Write fixes.md with a remediation plan."),
    ] = False,
    embed_vex: Annotated[
        bool,
        typer.Option("--embed-vex", help="Merge VEX analysis into a copy of the SBOM."),
    ] = False,
    fail_on: Annotated[
        str | None,
        typer.Option("--fail-on", help="Gate: none, any, affected, risk or policy."),
    ] = None,
    epss_threshold: Annotated[
        float | None,
        typer.Option("--epss-threshold", help="EPSS score treated as high risk."),
    ] = None,
    min_symbol_coverage: Annotated[
        float | None,
        typer.Option("--min-symbol-coverage", help="Fail below this symbol resolution ratio."),
    ] = None,
    json_out: Annotated[
        bool,
        typer.Option("--json", help="Print the facts document as JSON."),
    ] = False,
) -> None:
    """Analyse an SBOM against advisories and write VEX, SARIF and reports."""
    settings = load_config(config_path or find_config())

    sbom_value = _take(sbom, settings, "sbom")
    if not isinstance(sbom_value, list) or not sbom_value:
        _die("no SBOM supplied; pass --sbom or set sbom in cvereach.toml")
    sbom_paths = [Path(str(item)) for item in sbom_value]

    vulns_value = _take(vulns, settings, "vulns")
    if vulns_value is None:
        _die("no advisories supplied; pass --vulns or set vulns in cvereach.toml")

    match = str(pick(match, settings, "match", "suffix"))
    fail_on = str(pick(fail_on, settings, "fail_on", "affected"))
    threshold = float(pick(epss_threshold, settings, "epss_threshold", 0.1))
    min_coverage = pick(min_symbol_coverage, settings, "min_symbol_coverage")
    if min_coverage is not None:
        min_coverage = float(min_coverage)
    out_dir = Path(str(pick(out_dir, settings, "out", "out")))
    formats = [str(item) for item in (formats if formats is not None else settings.get("formats", []))]
    roots = [str(item) for item in (root if root is not None else settings.get("root", []))]

    if match not in MATCH_MODES:
        _die(f"unknown --match {match!r}; choose from {', '.join(MATCH_MODES)}")
    if fail_on not in FAIL_MODES:
        _die(f"unknown --fail-on {fail_on!r}; choose from {', '.join(FAIL_MODES)}")
    for fmt in formats:
        if fmt not in OUTPUT_FORMATS:
            _die(f"unknown --format {fmt!r}; choose from {', '.join(OUTPUT_FORMATS)}")

    configs = []
    for sbom_path in sbom_paths:
        configs.append(
            ScanConfig(
                sbom=str(sbom_path),
                vulns=str(vulns_value),
                graph=_text(_take(graph, settings, "graph")),
                match=match,
                roots=tuple(roots),
                source=_text(_take(source, settings, "source")),
                lang=_take(lang, settings, "lang"),
                ignore=_text(_take(ignore, settings, "ignore")),
                baseline=_text(_take(baseline, settings, "baseline")),
                enrichment=_text(_take(enrichment, settings, "enrichment")),
            )
        )

    try:
        outputs = run_scans(configs)
    except (SbomError, AdvisoryError, GraphBuildError, IgnoreError, BaselineError, ValueError) as exc:
        _die(str(exc))

    policy_file = _as_path(policy_path if policy_path is not None else settings.get("policy"))
    if policy_file is None and Path(".cvereach/policy.toml").exists():
        policy_file = Path(".cvereach/policy.toml")
    violations: list[str] = []
    if policy_file is not None:
        try:
            violations = evaluate(load_policy(policy_file), outputs.facts.verdicts)
        except PolicyError as exc:
            _die(str(exc))
    if fail_on == "policy" and policy_file is None:
        _die("--fail-on policy needs a policy file")

    _payloads(outputs, out_dir, embed_vex, sbom_paths[0], formats, fix_plan)

    coverage_failed = False
    coverage = float(outputs.facts.stats.get("symbol_coverage", 1.0))
    if min_coverage is not None and coverage < min_coverage:
        err_console.print(
            f"error: symbol coverage {coverage:.1%} is below the {min_coverage:.1%} minimum"
        )
        coverage_failed = True

    if json_out:
        print(outputs.facts.to_json(), end="")
    else:
        _summary(outputs, out_dir, violations)

    if _gate_failed(outputs, fail_on, threshold, policy_file) or coverage_failed:
        raise typer.Exit(1)


@app.command()
def graph(
    path: Annotated[Path, typer.Argument(help="Source tree to analyse.")],
    out: Annotated[Path, typer.Option("--out", help="Where to write the call graph.")] = Path(
        "graph.json"
    ),
    lang: Annotated[
        str | None,
        typer.Option("--lang", help="Source language: python, javascript or go."),
    ] = None,
) -> None:
    """Extract a call graph from a source tree."""
    try:
        callgraph, stats = build_graph(path, lang)
    except GraphBuildError as exc:
        _die(str(exc))
    written = write_graph(callgraph, out)
    table = Table(title="call graph", show_header=True)
    table.add_column("Field", style="cyan")
    table.add_column("Value", justify="right")
    table.add_row("language", stats.language)
    table.add_row("files", str(stats.files))
    table.add_row("nodes", str(stats.nodes))
    table.add_row("edges", str(stats.edges))
    table.add_row("roots", str(len(callgraph.roots)))
    console.print(table)
    console.print(f"wrote [bold]{written}[/bold]")


@app.command()
def lockfile(
    path: Annotated[Path, typer.Argument(help="Lockfile to convert.")],
    out: Annotated[Path | None, typer.Option("--out", help="Write the SBOM here.")] = None,
    name: Annotated[str | None, typer.Option("--name", help="Project name.")] = None,
) -> None:
    """Convert a lockfile into a CycloneDX SBOM."""
    try:
        data = load_lockfile(path)
        document = sbom_from_lockfile(path, name)
    except LockfileError as exc:
        _die(str(exc))
    text = json.dumps(document, indent=2, sort_keys=True) + "\n"
    if out is None:
        sys.stdout.write(text)
        return
    _write(out, text)
    console.print(
        f"[green]{data.format}[/green]: {len(data.components)} components, "
        f"{len(data.graph.edges)} dependency edges -> [bold]{out}[/bold]"
    )


@app.command()
def enrich(
    ids: Annotated[
        list[str] | None,
        typer.Option("--id", help="Vulnerability id to enrich (repeatable)."),
    ] = None,
    ids_file: Annotated[
        Path | None,
        typer.Option("--ids-file", help="File with one vulnerability id per line."),
    ] = None,
    cache: Annotated[
        Path,
        typer.Option("--cache", help="Cache file to read and update."),
    ] = Path(".cvereach/enrichment.json"),
    offline: Annotated[
        bool,
        typer.Option("--offline", help="Use the cache only, no network."),
    ] = False,
) -> None:
    """Fetch EPSS scores and CISA KEV membership into a local cache."""
    wanted = list(ids or [])
    if ids_file is not None:
        try:
            wanted.extend(line.strip() for line in ids_file.read_text().splitlines() if line.strip())
        except OSError as exc:
            _die(str(exc))
    if not wanted:
        _die("no vulnerability ids supplied; use --id or --ids-file")
    try:
        enriched = fetch_enrichment(wanted, cache, offline=offline, timestamp=_now())
    except EnrichmentError as exc:
        _die(str(exc))
    scored = sum(1 for item in enriched.values() if item.epss is not None)
    known = sum(1 for item in enriched.values() if item.kev)
    console.print(
        f"enriched {len(enriched)} of {len(wanted)} ids: {scored} with EPSS, {known} in KEV"
        f" -> [bold]{cache}[/bold]"
    )


advisories_app = typer.Typer(help="Fetch OSV advisories into a pinned offline snapshot.")
app.add_typer(advisories_app, name="advisories")


@advisories_app.command("fetch")
def advisories_fetch(
    package: Annotated[
        list[str] | None,
        typer.Option("--package", help="Package name or name=version (repeatable)."),
    ] = None,
    sbom: Annotated[
        Path | None,
        typer.Option("--sbom", help="Derive packages from a CyDX SBOM."),
    ] = None,
    ecosystem: Annotated[
        str | None,
        typer.Option("--ecosystem", help="OSV ecosystem, e.g. PyPI or npm."),
    ] = None,
    out: Annotated[Path, typer.Option("--out", help="Snapshot output directory.")] = Path(
        "advisories"
    ),
    snapshot: Annotated[
        str | None,
        typer.Option("--snapshot", help="Snapshot label (default: today)."),
    ] = None,
    offline: Annotated[bool, typer.Option("--offline", help="Fail instead of fetching.")] = False,
    force: Annotated[bool, typer.Option("--force", help="Refetch an existing snapshot.")] = False,
) -> None:
    """Query OSV and pin the results as byte-stable JSON."""
    packages: list[tuple[str, str]] = []
    for item in package or []:
        name, _, version = item.partition("=")
        packages.append((name, version))

    if sbom is not None:
        try:
            _, components = load_sbom(sbom)
        except SbomError as exc:
            _die(str(exc))
        found = {component.ecosystem for component in components if component.ecosystem}
        if ecosystem is None:
            if len(found) != 1:
                _die(f"SBOM mixes ecosystems {sorted(found)}; pass --ecosystem")
            ecosystem = next(iter(found))
        for component in components:
            if component.ecosystem == ecosystem:
                packages.append((component.name, component.version))

    if not packages:
        _die("no packages supplied; use --package or --sbom")
    if ecosystem is None:
        _die("--ecosystem is required when packages come from --package")

    try:
        wrote = fetch_advisories(
            ecosystem,
            sorted(set(packages)),
            out,
            snapshot or _now()[:10],
            offline=offline,
            force=force,
            timestamp=_now(),
        )
    except AdvisoryFetchError as exc:
        _die(str(exc))
    console.print(f"advisories snapshot ready at [bold]{wrote}[/bold]")


def _load_facts(path: Path) -> dict[str, Any]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        _die(f"cannot read {path}: {exc}")
    if not isinstance(payload, dict):
        _die(f"{path} is not a cvereach facts document")
    return payload


def _verdicts(payload: dict[str, Any]) -> list[dict[str, Any]]:
    rows = payload.get("verdicts", [])
    return [row for row in rows if isinstance(row, dict)]


@app.command("list")
def list_findings(
    facts_path: Annotated[Path, typer.Argument(help="facts.json from a scan.")],
    state: Annotated[str | None, typer.Option("--state", help="Filter by state.")] = None,
    severity: Annotated[str | None, typer.Option("--severity", help="Filter by severity.")] = None,
    kev: Annotated[bool, typer.Option("--kev", help="Only CISA KEV entries.")] = False,
    min_epss: Annotated[float | None, typer.Option("--min-epss", help="Minimum EPSS score.")] = None,
    component: Annotated[str | None, typer.Option("--component", help="Component name filter.")] = None,
    sort: Annotated[
        str,
        typer.Option("--sort", help="Sort by state, epss, severity or component."),
    ] = "state",
    limit: Annotated[int, typer.Option("--limit", help="Maximum rows to show.")] = 50,
) -> None:
    """List findings from a facts document, filtered and sorted."""
    rows = _verdicts(_load_facts(facts_path))
    if state is not None:
        rows = [row for row in rows if str(row.get("state")) == state]
    if severity is not None:
        rows = [row for row in rows if str(row.get("severity") or "").lower() == severity.lower()]
    if kev:
        rows = [row for row in rows if row.get("kev")]
    if min_epss is not None:
        rows = [row for row in rows if float(row.get("epss") or 0.0) >= min_epss]
    if component is not None:
        needle = component.lower()
        rows = [row for row in rows if needle in str(row.get("component", "")).lower()]

    if sort == "state":
        rows.sort(key=lambda row: (STATE_ORDER.get(str(row.get("state")), 3), str(row.get("vuln_id"))))
    elif sort == "epss":
        rows.sort(key=lambda row: -float(row.get("epss") or 0.0))
    elif sort == "severity":
        rows.sort(key=lambda row: -SEVERITY_RANK.get(str(row.get("severity") or "unknown").lower(), 0))
    elif sort == "component":
        rows.sort(key=lambda row: str(row.get("component")))
    else:
        _die("unknown --sort value; choose state, epss, severity or component")

    total = len(rows)
    rows = rows[: max(limit, 0)]
    table = Table(title=f"findings ({total})", show_header=True)
    for column in ("Vulnerability", "Component", "Version", "State", "EPSS", "Fix"):
        table.add_column(column)
    for row in rows:
        epss = row.get("epss")
        table.add_row(
            str(row.get("vuln_id", "")),
            str(row.get("component", "")),
            str(row.get("version", "")),
            str(row.get("state", "")),
            f"{float(epss):.2f}" if isinstance(epss, int | float) else "-",
            str(row.get("fix") or "-"),
        )
    console.print(table)


@app.command()
def explain(
    cve: Annotated[str, typer.Argument(help="Vulnerability id, e.g. CVE-2022-1292.")],
    facts_path: Annotated[
        Path,
        typer.Option("--facts", help="facts.json from a scan."),
    ] = Path("out/facts.json"),
) -> None:
    """Show the full evidence trail for one vulnerability."""
    payload = _load_facts(facts_path)
    wanted = cve.upper()
    matches = [row for row in _verdicts(payload) if str(row.get("vuln_id", "")).upper() == wanted]
    if not matches:
        _die(f"{cve} is not in {facts_path}")

    advisories = payload.get("vulnerabilities", [])
    for advisory in advisories if isinstance(advisories, list) else []:
        if isinstance(advisory, dict) and str(advisory.get("id", "")).upper() == wanted:
            console.print(f"[bold]{wanted}[/bold] {advisory.get('summary', '')}")
            if advisory.get("severity"):
                console.print(f"severity: {advisory['severity']}")

    for row in matches:
        table = Table(title=f"{wanted} in {row.get('component')}@{row.get('version')}")
        table.add_column("Field", style="cyan")
        table.add_column("Value")
        fields = (
            "state",
            "confidence",
            "justification",
            "detail",
            "usage",
            "severity",
            "epss",
            "kev",
            "fix",
            "suppressed",
            "original_state",
        )
        for field in fields:
            value = row.get(field)
            if value not in (None, "", []):
                table.add_row(field, str(value))
        introduced = row.get("introduced_by") or []
        if introduced:
            table.add_row("introduced by", " -> ".join(str(item) for item in introduced))
        reach = row.get("reach")
        if isinstance(reach, dict) and reach.get("path"):
            table.add_row("call path", " -> ".join(str(item) for item in reach["path"]))
        console.print(table)


@app.command()
def doctor(
    sbom: Annotated[Path | None, typer.Option("--sbom", help="SBOM to check.")] = None,
    vulns: Annotated[Path | None, typer.Option("--vulns", help="Advisories to check.")] = None,
    graph: Annotated[Path | None, typer.Option("--graph", help="Call graph to check.")] = None,
    source: Annotated[Path | None, typer.Option("--source", help="Source tree to check.")] = None,
    lang: Annotated[str | None, typer.Option("--lang", help="Source language.")] = None,
) -> None:
    """Check inputs and report how much of the analysis can be proven."""
    checks: list[tuple[str, str, str]] = []

    components: list[Any] = []
    if sbom is None:
        checks.append(("sbom", "warn", "no SBOM supplied"))
    else:
        try:
            _, components = load_sbom(sbom)
            ecosystems = {component.ecosystem for component in components if component.ecosystem}
            checks.append(
                ("sbom", "ok", f"{len(components)} components, {len(ecosystems)} ecosystems")
            )
        except SbomError as exc:
            checks.append(("sbom", "error", str(exc)))

    advisories = []
    if vulns is None:
        checks.append(("advisories", "warn", "no advisories supplied"))
    else:
        try:
            advisories = load_vulns(vulns)
            with_symbols = sum(1 for advisory in advisories if advisory.symbols)
            share = with_symbols / len(advisories) if advisories else 0.0
            checks.append(
                (
                    "advisories",
                    "ok",
                    f"{len(advisories)} advisories, {share:.0%} list affected symbols",
                )
            )
        except AdvisoryError as exc:
            checks.append(("advisories", "error", str(exc)))

    if graph is not None:
        try:
            built = load_graph(graph)
            checks.append(("graph", "ok", f"{len(built.nodes)} nodes, {len(built.edges)} edges"))
        except GraphError as exc:
            checks.append(("graph", "error", str(exc)))
    elif source is not None:
        try:
            built, stats = build_graph(source, lang)
            checks.append(
                (
                    "graph",
                    "ok",
                    f"built from source: {stats.nodes} nodes, {stats.edges} edges",
                )
            )
        except GraphBuildError as exc:
            checks.append(("graph", "error", str(exc)))
    else:
        checks.append(("graph", "warn", "no call graph and no source tree: reachability unproven"))

    if source is not None and not source.is_dir():
        checks.append(("source", "error", f"{source} is not a directory"))

    table = Table(title="doctor", show_header=True)
    table.add_column("Check", style="cyan")
    table.add_column("Result")
    table.add_column("Detail")
    for name, status, detail in checks:
        colour = {"ok": "green", "warn": "yellow", "error": "red"}[status]
        table.add_row(name, f"[{colour}]{status}[/{colour}]", detail)
    console.print(table)

    if any(status == "error" for _, status, _ in checks):
        raise typer.Exit(1)


def main() -> None:
    try:
        app()
    except KeyboardInterrupt:
        sys.exit(130)
