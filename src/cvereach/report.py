"""Render scan results as Markdown and a self-contained HTML report."""

from __future__ import annotations

import html
from typing import Any

from .facts import FactsDoc

STATE_LABEL = {
    "affected": "Affected",
    "not_affected": "Not affected",
    "under_investigation": "Under investigation",
}
STATE_CLASS = {
    "affected": "a",
    "under_investigation": "i",
    "not_affected": "n2",
}
STATE_ORDER = {"affected": 0, "under_investigation": 1, "not_affected": 2}

_HTML_HEAD = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>cvereach report</title>
<style>
:root {
  --bg: #0b0f14;
  --panel: #121821;
  --line: #1f2a37;
  --text: #e6edf3;
  --muted: #8b98a9;
  --affected: #ff5f56;
  --not: #3fb950;
  --invest: #d29922;
  --accent: #58a6ff;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--text);
  font: 14px/1.5 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}
main { max-width: 1100px; margin: 0 auto; padding: 40px 24px 80px; }
h1 { font-size: 22px; letter-spacing: 0.02em; margin: 0 0 4px; }
h2 { font-size: 16px; margin: 36px 0 12px; color: var(--accent); }
p.sub { color: var(--muted); margin: 0 0 24px; }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 12px; }
.card { background: var(--panel); border: 1px solid var(--line); border-radius: 10px; padding: 14px; }
.card b { display: block; font-size: 22px; }
.card span { color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: 0.08em; }
table { width: 100%; border-collapse: collapse; background: var(--panel); border: 1px solid var(--line); border-radius: 10px; overflow: hidden; }
th, td { padding: 10px 12px; text-align: left; vertical-align: top; border-bottom: 1px solid var(--line); }
th { font-size: 11px; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); }
tr:last-child td { border-bottom: 0; }
.pill { display: inline-block; padding: 1px 8px; border-radius: 999px; font-size: 11px; border: 1px solid; }
.pill.a { color: var(--affected); border-color: var(--affected); }
.pill.n2 { color: var(--not); border-color: var(--not); }
.pill.i { color: var(--invest); border-color: var(--invest); }
.tag { display: inline-block; margin: 0 4px 4px 0; padding: 1px 7px; border-radius: 6px; font-size: 11px; background: #1b2534; color: var(--muted); }
.tag.kev { background: #2a1418; color: var(--affected); }
.path { color: var(--muted); font-size: 12px; }
.note { color: var(--muted); font-size: 12px; margin-top: 6px; }
</style>
</head>
<body>
<main>
"""


def _esc(value: Any) -> str:
    return html.escape(str(value))


def _data(facts: FactsDoc) -> dict[str, Any]:
    return facts.payload()


def _multi(data: dict[str, Any]) -> bool:
    targets = data.get("session", {}).get("config", {}).get("targets") or []
    return len(targets) > 1


def _target(ref: str, multi: bool) -> str:
    if multi and "/" in ref:
        return ref.split("/", 1)[0]
    return ""


def _tags(verdict: dict[str, Any]) -> list[str]:
    tags: list[str] = []
    if verdict.get("suppressed"):
        tags.append(f"suppressed (was {verdict.get('original_state')})")
    if verdict.get("kev"):
        tags.append("CISA KEV")
    epss = verdict.get("epss")
    if epss is not None:
        tags.append(f"EPSS {float(epss):.2f}")
    if verdict.get("fix"):
        tags.append(str(verdict["fix"]))
    chain = verdict.get("introduced_by") or ()
    if chain:
        tags.append("via " + " -> ".join(str(item) for item in chain))
    return tags


def _rows(data: dict[str, Any]) -> list[dict[str, Any]]:
    multi = _multi(data)
    verdicts = list(data.get("verdicts") or [])
    verdicts.sort(
        key=lambda v: (
            STATE_ORDER.get(str(v.get("state")), 3),
            str(v.get("vuln_id")),
            str(v.get("component_ref")),
        )
    )
    rows: list[dict[str, Any]] = []
    for verdict in verdicts:
        rows.append(
            {
                "vuln": str(verdict.get("vuln_id", "")),
                "component": str(verdict.get("component", "")),
                "version": str(verdict.get("version", "")),
                "target": _target(str(verdict.get("component_ref", "")), multi),
                "state": str(verdict.get("state", "")),
                "confidence": str(verdict.get("confidence", "high")),
                "evidence": str(verdict.get("detail", "")),
                "tags": _tags(verdict),
            }
        )
    return rows


def _summary_lines(data: dict[str, Any]) -> list[str]:
    stats = data.get("stats") or {}
    keys = [
        ("components", "components"),
        ("advisories", "advisories"),
        ("matched", "matched advisories"),
        ("affected", "affected"),
        ("not_affected", "not affected"),
        ("under_investigation", "under investigation"),
        ("suppressed", "suppressed"),
    ]
    lines = []
    for key, label in keys:
        value = stats.get(key)
        if value:
            lines.append(f"- {label}: {value}")
    return lines or ["- no findings"]


def render_markdown(facts: FactsDoc) -> str:
    data = _data(facts)
    rows = _rows(data)
    multi = _multi(data)
    lines = ["# cvereach report", ""]
    lines.extend(_summary_lines(data))
    changes = data.get("changes") or []
    if changes:
        lines.append(f"- changes since baseline: {len(changes)}")
    lines.append("")
    if rows:
        header = "| Vulnerability | Component | State | Confidence | Evidence |"
        divider = "| --- | --- | --- | --- | --- |"
        if multi:
            header = "| Target | " + header[2:]
            divider = "| --- |" + divider[4:]
        lines.extend([header, divider])
        for row in rows:
            cells = [
                f"`{row['vuln']}`",
                f"{row['component']}@{row['version']}",
                STATE_LABEL.get(row["state"], row["state"]),
                row["confidence"],
                row["evidence"],
            ]
            if multi:
                cells.insert(0, row["target"] or "-")
            lines.append("| " + " | ".join(cells) + " |")
    else:
        lines.append("No advisories matched the components in this SBOM.")

    if changes:
        lines.extend(["", "## Changes since baseline", ""])
        for change in changes:
            lines.append(
                f"- `{change['vuln_id']}` {change['component']}@{change['version']}: "
                f"{change['previous']} -> {change['current']} ({change['kind']})"
            )
    lines.append("")
    return "\n".join(lines)


def _cards(data: dict[str, Any]) -> str:
    stats = data.get("stats") or {}
    keys = [
        ("components", "components"),
        ("matched", "matched"),
        ("affected", "affected"),
        ("not_affected", "not affected"),
        ("under_investigation", "investigate"),
        ("suppressed", "suppressed"),
    ]
    cards = []
    for key, label in keys:
        cards.append(f'<div class="card"><b>{_esc(stats.get(key, 0))}</b><span>{_esc(label)}</span></div>')
    return '<div class="cards">' + "".join(cards) + "</div>"


def _table(rows: list[dict[str, Any]], multi: bool) -> str:
    head = ["Vulnerability", "Component", "State", "Confidence", "Evidence"]
    if multi:
        head.insert(0, "Target")
    parts = ["<table><thead><tr>"]
    parts.extend(f"<th>{_esc(item)}</th>" for item in head)
    parts.append("</tr></thead><tbody>")
    for row in rows:
        parts.append("<tr>")
        if multi:
            parts.append(f"<td>{_esc(row['target'] or '-')}</td>")
        parts.append(f"<td><code>{_esc(row['vuln'])}</code></td>")
        parts.append(f"<td>{_esc(row['component'])}@{_esc(row['version'])}</td>")
        cls = STATE_CLASS.get(row["state"], "i")
        label = STATE_LABEL.get(row["state"], row["state"])
        parts.append(f'<td><span class="pill {cls}">{_esc(label)}</span></td>')
        parts.append(f"<td>{_esc(row['confidence'])}</td>")
        evidence = _esc(row["evidence"])
        tags = row["tags"]
        if tags:
            rendered = "".join(
                f'<span class="tag{" kev" if tag == "CISA KEV" else ""}">{_esc(tag)}</span>'
                for tag in tags
            )
            parts.append(f'<td>{evidence}<div class="note">{rendered}</div></td>')
        else:
            parts.append(f"<td>{evidence}</td>")
        parts.append("</tr>")
    parts.append("</tbody></table>")
    return "".join(parts)


def render_html(facts: FactsDoc) -> str:
    data = _data(facts)
    rows = _rows(data)
    multi = _multi(data)
    changes = data.get("changes") or []

    out = [_HTML_HEAD, "<h1>cvereach</h1>"]
    out.append('<p class="sub">Reachability-aware vulnerability report</p>')
    out.append(_cards(data))

    if multi:
        grouped: dict[str, list[dict[str, Any]]] = {}
        for row in rows:
            grouped.setdefault(row["target"] or "target", []).append(row)
        for target in sorted(grouped):
            out.append(f"<h2>{_esc(target)}</h2>")
            out.append(_table(grouped[target], False))
    elif rows:
        out.append("<h2>Findings</h2>")
        out.append(_table(rows, False))
    else:
        out.append("<p class='sub'>No advisories matched the components in this SBOM.</p>")

    if changes:
        out.append("<h2>Changes since baseline</h2><table><thead><tr>")
        out.append("<th>Vulnerability</th><th>Component</th><th>Was</th><th>Now</th><th>Kind</th>")
        out.append("</tr></thead><tbody>")
        for change in changes:
            out.append("<tr>")
            out.append(f"<td><code>{_esc(change['vuln_id'])}</code></td>")
            out.append(f"<td>{_esc(change['component'])}@{_esc(change['version'])}</td>")
            out.append(f"<td>{_esc(change['previous'])}</td>")
            out.append(f"<td>{_esc(change['current'])}</td>")
            out.append(f"<td>{_esc(change['kind'])}</td>")
            out.append("</tr>")
        out.append("</tbody></table>")

    out.append("</main></body></html>")
    return "".join(out)
