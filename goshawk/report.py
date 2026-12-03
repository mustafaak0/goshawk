"""Render an :class:`Analysis` as terminal text, Markdown (with a Mermaid diagram), JSON or Graphviz DOT.

All output is plain ASCII so that it survives any console encoding; labels from the model
are the only place where non-ASCII characters can appear.
"""

from __future__ import annotations

import json
import textwrap
from collections.abc import Sequence
from typing import Any

from . import __version__
from .analysis import Analysis
from .checks import Finding
from .graph import Node, Step
from .model import Asset, NetworkModel, Rule
from .paths import Path
from .remediate import Remediation
from .surface import HostSurface

SECTION_ASSETS = "assets"
SECTION_PATHS = "paths"
SECTION_REMEDIATION = "remediation"
SECTION_FINDINGS = "findings"
ALL_SECTIONS = (SECTION_ASSETS, SECTION_PATHS, SECTION_REMEDIATION, SECTION_FINDINGS)
FORMATS = ("text", "markdown", "json", "dot", "mermaid")

_WIDTH = 104


# -- small helpers ---------------------------------------------------------------------------


def level_label(level: str) -> str:
    return "NOT REACHABLE" if level == "none" else level.upper()


def _location(asset: Asset) -> str:
    return f"{asset.host}:{asset.port}" if asset.port is not None else asset.host


def _indent(text: str, indent: int) -> str:
    pad = " " * indent
    return textwrap.fill(
        text, width=_WIDTH, initial_indent=pad, subsequent_indent=pad, break_long_words=False, break_on_hyphens=False
    )


def _mitre_ids(path: Path) -> str:
    ids: list[str] = []
    for step in path.steps:
        for technique in step.mitre:
            if technique.id not in ids:
                ids.append(technique.id)
    return ", ".join(ids) if ids else "-"


def _rule_ports(rule: Rule) -> list[str] | None:
    if rule.ports is None:
        return None
    return [str(low) if low == high else f"{low}-{high}" for low, high in rule.ports]


def _shown(analysis: Analysis, result) -> tuple[list[Path], int]:
    paths = result.paths[: analysis.options.top_paths]
    return paths, len(result.paths) - len(paths)


# -- dictionaries (the JSON report and the basis of the Markdown one) -----------------------


def model_dict(model: NetworkModel) -> dict[str, Any]:
    return {
        "name": model.name,
        "description": model.description,
        "source": model.source,
        "policy": {"default": model.policy.default, "intra_zone": model.policy.intra_zone},
        "zones": [{"id": zone.id, "label": zone.label, "trust": zone.trust} for zone in model.zones.values()],
        "vulns": [
            {
                "id": vuln.id,
                "name": vuln.name,
                "type": vuln.type,
                "likelihood": vuln.likelihood,
                "mitre": vuln.mitre,
                "fix": vuln.fix,
                "description": vuln.description,
            }
            for vuln in model.vulns.values()
        ],
        "hosts": [
            {
                "id": host.id,
                "zone": host.zone,
                "ip": host.ip,
                "os": host.os,
                "label": host.label,
                "services": [
                    {
                        "name": service.name,
                        "port": service.port,
                        "proto": service.proto,
                        "auth": {"method": service.auth_method, "lockout": service.lockout, "mfa": service.mfa},
                        "default_creds": service.default_creds,
                        "remote_exec": service.remote_exec,
                        "runs_as": service.runs_as,
                        "exec_as": service.exec_as,
                        "vulns": list(service.vulns),
                    }
                    for service in host.services
                ],
                "secrets": [
                    {
                        "id": secret.id,
                        "kind": secret.kind,
                        "privilege": secret.privilege,
                        "grants": [
                            {"host": grant.host, "port": grant.port, "privilege": grant.privilege}
                            for grant in secret.grants
                        ],
                        "note": secret.note,
                    }
                    for secret in host.secrets
                ],
                "local_vulns": list(host.local_vulns),
                "entry_vectors": list(host.entry_vectors),
                "tags": list(host.tags),
            }
            for host in model.hosts.values()
        ],
        "rules": [
            {
                "id": rule.id,
                "from": list(rule.sources),
                "to": list(rule.destinations),
                "port": _rule_ports(rule),
                "proto": rule.proto,
                "action": rule.action,
                "note": rule.note,
            }
            for rule in model.rules
        ],
        "assets": [
            {
                "id": asset.id,
                "label": asset.label,
                "host": asset.host,
                "port": asset.port,
                "privilege": asset.privilege,
                "impact": asset.impact,
                "description": asset.description,
            }
            for asset in model.assets
        ],
        "attackers": [
            {
                "id": attacker.id,
                "label": attacker.label,
                "zone": attacker.zone,
                "host": attacker.host,
                "privilege": attacker.privilege,
            }
            for attacker in model.attackers
        ],
    }


def _step_dict(nodes: dict[str, Node], step: Step) -> dict[str, Any]:
    return {
        "source": step.source_key,
        "source_label": nodes[step.source_key].label,
        "target": step.target_key,
        "target_label": nodes[step.target_key].label,
        "kind": step.kind,
        "title": step.title,
        "detail": step.detail,
        "likelihood": round(step.likelihood, 4),
        "mitre": [{"id": item.id, "name": item.name, "tactic": item.tactic} for item in step.mitre],
        "via": f"{step.via[0]}:{step.via[1]}" if step.via else None,
        "firewall_rule": step.rule,
        "vuln": step.vuln,
        "secrets": list(step.secrets),
        "entry_vector": step.vector,
        "fixes": [{"key": fix.key, "kind": fix.kind, "description": fix.description} for fix in step.fixes],
    }


def _path_attacker(nodes: dict[str, Node], path: Path) -> str:
    """Label of the attacker entry a path starts from."""
    return nodes[path.steps[0].source_key].label if path.steps else "?"


def _path_dict(nodes: dict[str, Node], path: Path) -> dict[str, Any]:
    return {
        "attacker": _path_attacker(nodes, path),
        "probability": round(path.probability, 4),
        "risk": path.risk,
        "level": path.level,
        "steps": [_step_dict(nodes, step) for step in path.steps],
    }


def finding_dict(finding: Finding) -> dict[str, Any]:
    return {
        "code": finding.code,
        "severity": finding.severity,
        "message": finding.message,
        "host": finding.host,
        "port": finding.port,
        "detail": finding.detail,
        "advice": finding.advice,
    }


def remediation_dict(item: Remediation) -> dict[str, Any]:
    return {
        "key": item.fix.key,
        "kind": item.fix.kind,
        "description": item.fix.description,
        "steps_removed": item.steps_removed,
        "risk_before": item.risk_before,
        "risk_after": item.risk_after,
        "risk_cut": item.risk_cut,
        "paths_before": item.paths_before,
        "paths_after": item.paths_after,
        "protected": list(item.protected),
        "improved": list(item.improved),
    }


def surface_dict(surface: HostSurface) -> dict[str, Any]:
    host = surface.host
    return {
        "id": host.id,
        "zone": host.zone,
        "ip": host.ip,
        "os": host.os,
        "label": host.label,
        "criticality": host.criticality,
        "services": surface.services,
        "reachable_from": surface.reachable_from,
        "secrets": surface.secrets,
        "local_vulns": list(host.local_vulns),
        "entry_vectors": surface.entry_vectors,
        "assets": surface.assets,
        "footholds": surface.footholds,
        "steps_in": surface.steps_in,
        "steps_out": surface.steps_out,
    }


def to_dict(analysis: Analysis, surfaces: Sequence[HostSurface] | None = None) -> dict[str, Any]:
    nodes = analysis.graph.nodes
    data: dict[str, Any] = {
        "tool": {"name": "goshawk", "version": __version__},
        "generated_at": analysis.generated_at,
        "options": {
            "max_paths": analysis.options.max_paths,
            "max_depth": analysis.options.max_depth,
            "attacker": analysis.options.attacker,
        },
        "model": model_dict(analysis.model),
        "warnings": list(analysis.warnings),
        "summary": {
            "assets": len(analysis.assets),
            "assets_reachable": analysis.reachable_assets,
            "paths": analysis.total_paths,
            "paths_may_be_truncated": analysis.limited(),
            "worst_risk": analysis.worst_level,
            "assets_by_level": analysis.by_level,
            "total_risk": analysis.total_risk,
            "findings": len(analysis.findings),
        },
        "assets": [
            {
                "id": result.asset.id,
                "label": result.asset.label,
                "host": result.asset.host,
                "port": result.asset.port,
                "privilege": result.asset.privilege,
                "impact": result.asset.impact,
                "description": result.asset.description,
                "risk": result.risk,
                "level": result.level,
                "reachable": result.reachable,
                "paths_found": len(result.paths),
                "exhaustive": result.exhaustive,
                "paths": [_path_dict(nodes, path) for path in result.paths],
            }
            for result in analysis.assets
        ],
        "findings": [finding_dict(finding) for finding in analysis.findings],
        "remediations": [remediation_dict(item) for item in analysis.remediations],
        "graph": {
            "nodes": len(analysis.graph.nodes),
            "steps": len(analysis.graph.steps),
            "fixes": len(analysis.graph.fixes),
        },
    }
    if surfaces is not None:
        data["hosts"] = [surface_dict(surface) for surface in surfaces]
    return data


def to_json(
    analysis: Analysis,
    *,
    surfaces: Sequence[HostSurface] | None = None,
    indent: int = 2,
    ascii_only: bool = False,
) -> str:
    return json.dumps(to_dict(analysis, surfaces), indent=indent, ensure_ascii=ascii_only) + "\n"


# -- diagrams ----------------------------------------------------------------------------------


def _diagram_steps(analysis: Analysis, paths_per_asset: int | None) -> list[Step]:
    limit = analysis.options.top_paths if paths_per_asset is None else paths_per_asset
    steps: list[Step] = []
    seen: set[tuple[str, str, str]] = set()
    for result in analysis.assets:
        for path in result.paths[:limit]:
            for step in path.steps:
                marker = (step.source_key, step.target_key, step.kind)
                if marker not in seen:
                    seen.add(marker)
                    steps.append(step)
    return steps


def _diagram_id(key: str) -> str:
    return "n_" + "".join(character if character.isalnum() else "_" for character in key)


def _diagram_nodes(analysis: Analysis, steps: Sequence[Step]) -> dict[str, Node]:
    nodes: dict[str, Node] = {}
    for step in steps:
        for key in (step.source_key, step.target_key):
            nodes.setdefault(key, analysis.graph.nodes[key])
    return nodes


def to_mermaid(analysis: Analysis, *, paths_per_asset: int | None = None) -> str:
    steps = _diagram_steps(analysis, paths_per_asset)
    if not steps:
        return 'flowchart LR\n  none["No attack path to any asset"]\n'
    nodes = _diagram_nodes(analysis, steps)
    lines = ["flowchart LR"]
    for key, node in nodes.items():
        lines.append(f'  {_diagram_id(key)}["{node.label.replace(chr(34), "#quot;")}"]')
    drawn: set[tuple[str, str, str]] = set()
    for step in steps:
        edge = (step.source_key, step.target_key, step.verb)
        if edge in drawn:
            continue
        drawn.add(edge)
        lines.append(
            f'  {_diagram_id(step.source_key)} -->|"{step.verb} {step.likelihood:.2f}"| {_diagram_id(step.target_key)}'
        )
    lines.append("  classDef attacker fill:#fdd0a2,stroke:#a63603")
    lines.append("  classDef foothold fill:#c6dbef,stroke:#2171b5")
    lines.append("  classDef asset fill:#de2d26,stroke:#67000d,color:#ffffff")
    for kind in ("attacker", "foothold", "asset"):
        members = [_diagram_id(key) for key, node in nodes.items() if node.kind == kind]
        if members:
            lines.append(f"  class {','.join(members)} {kind}")
    return "\n".join(lines) + "\n"


def to_dot(analysis: Analysis, *, paths_per_asset: int | None = None) -> str:
    steps = _diagram_steps(analysis, paths_per_asset)
    nodes = _diagram_nodes(analysis, steps)
    fill = {"attacker": "#fdd0a2", "foothold": "#c6dbef", "asset": "#de2d26"}
    lines = [
        "digraph goshawk {",
        "  rankdir=LR;",
        '  node [shape=box style="rounded,filled" fontname="Helvetica"];',
        '  edge [fontname="Helvetica" fontsize=10];',
    ]
    for key, node in nodes.items():
        fontcolor = ",fontcolor=white" if node.kind == "asset" else ""
        label = node.label.replace('"', '\\"')
        lines.append(f'  "{key}" [label="{label}" fillcolor="{fill[node.kind]}"{fontcolor}];')
    drawn: set[tuple[str, str, str]] = set()
    for step in steps:
        edge = (step.source_key, step.target_key, step.verb)
        if edge in drawn:
            continue
        drawn.add(edge)
        lines.append(f'  "{step.source_key}" -> "{step.target_key}" [label="{step.verb} {step.likelihood:.2f}"];')
    lines.append("}")
    return "\n".join(lines) + "\n"


# -- text --------------------------------------------------------------------------------------


def _header(analysis: Analysis) -> list[str]:
    model = analysis.model
    lines = [f"goshawk {__version__} - attack path analysis"]
    source = f" ({model.source})" if model.source else ""
    lines.append(f"Model   : {model.name}{source}")
    if model.description:
        lines.append(f"         {model.description}")
    services = sum(len(host.services) for host in model.hosts.values())
    lines.append(
        f"Scale   : {len(model.zones)} zones, {len(model.hosts)} hosts, {services} services, "
        f"{len(model.assets)} assets, {len(model.attackers)} attacker entries, {len(model.rules)} firewall rules"
    )
    lines.append(f"Policy  : default {model.policy.default}, intra-zone {model.policy.intra_zone}")
    plus = "+" if analysis.limited() else ""
    lines.append(
        f"Result  : {analysis.total_paths}{plus} paths to {analysis.reachable_assets} of {len(analysis.assets)} assets"
        f" | worst risk {analysis.worst_level}"
    )
    if analysis.options.attacker:
        lines.append(f"Attacker: {analysis.options.attacker}")
    for warning in analysis.warnings:
        lines.append(f"Warning : {warning}")
    return lines


def _assets_block(analysis: Analysis) -> list[str]:
    lines = ["", "ASSETS"]
    if not analysis.assets:
        lines.append("  (the model defines no assets)")
        return lines
    lines.append(f"  {'Risk':<14}{'Score':>5}  {'Asset':<20}{'Impact':<10}{'Paths':<7}Location")
    for result in sorted(analysis.assets, key=lambda item: (-item.risk, item.asset.id)):
        asset = result.asset
        paths = f"{len(result.paths)}{'+' if not result.exhaustive else ''}"
        impact = f"{asset.impact}/5"
        lines.append(
            f"  {level_label(result.level):<14}{result.risk:>5}  {asset.id:<20}"
            f"{impact:<10}{paths:<7}{_location(asset)}  {asset.label}"
        )
    return lines


def _path_lines(analysis: Analysis, path: Path, number: int, total: int) -> list[str]:
    attacker = _path_attacker(analysis.graph.nodes, path)
    lines = [
        "",
        f"  Path {number} of {total}  from {attacker}  p={path.probability:.2f}  risk {path.risk}  "
        f"ATT&CK {_mitre_ids(path)}",
    ]
    for index, step in enumerate(path.steps, 1):
        lines.append(f"   {index:>2}. {step.kind:<20} {step.likelihood:.2f}  {step.title}")
        if step.detail:
            lines.append(_indent(step.detail, 10))
    return lines


def _paths_block(analysis: Analysis) -> list[str]:
    lines = ["", "ATTACK PATHS"]
    for result in sorted(analysis.assets, key=lambda item: (-item.risk, item.asset.id)):
        asset = result.asset
        lines.append("")
        lines.append(f"[{level_label(result.level)} {result.risk}/100] {asset.id} - {asset.label or asset.id}")
        lines.append(f"  {_location(asset)}, impact {asset.impact}/5, {len(result.paths)} path(s) found")
        if asset.description:
            lines.append(_indent(asset.description, 2))
        if not result.paths:
            note = (
                "no attacker entry can reach this asset"
                if result.exhaustive
                else "no path found within the search limits"
            )
            lines.append(f"  {note}")
            continue
        shown, hidden = _shown(analysis, result)
        for number, path in enumerate(shown, 1):
            lines.extend(_path_lines(analysis, path, number, len(result.paths)))
        if hidden:
            lines.append(f"  ... {hidden} more path(s); raise --top to list them")
    return lines


def _remediation_block(analysis: Analysis) -> list[str]:
    lines = ["", "REMEDIATION RANKING (each fix applied on its own, everything else unchanged)"]
    if not analysis.remediations:
        lines.append("  (no fix on any path)")
        return lines
    lines.append(f"  {'Risk cut':>8}  {'Steps':<7}{'Protects':<22}{'Risk after the fix':<34}Fix")
    for item in analysis.remediations[: analysis.options.max_remediations]:
        protects = ", ".join(item.protected) or "-"
        lines.append(
            f"  {item.risk_cut:>8}  {item.steps_removed:<7}{protects:<22}{(', '.join(item.changes) or '-'):<34}"
            f"[{item.fix.kind}] {item.fix.description}"
        )
    hidden = len(analysis.remediations) - analysis.options.max_remediations
    if hidden > 0:
        lines.append(f"  ... {hidden} more; raise --top to list them")
    return lines


def _findings_block(analysis: Analysis) -> list[str]:
    lines = ["", f"FINDINGS (segmentation and hygiene) - {len(analysis.findings)}"]
    if not analysis.findings:
        lines.append("  (nothing to report)")
        return lines
    for finding in analysis.findings:
        where = f"{finding.host}:{finding.port}" if finding.host and finding.port else (finding.host or "-")
        lines.append(f"  {finding.severity.upper():<8}  {finding.code:<26} {where:<20} {finding.message}")
        if finding.detail:
            lines.append(_indent(finding.detail, 11))
        if finding.advice:
            lines.append(_indent("Fix: " + finding.advice, 11))
    return lines


def to_text(analysis: Analysis, sections: Sequence[str] = ALL_SECTIONS) -> str:
    lines = _header(analysis)
    if SECTION_ASSETS in sections or SECTION_PATHS in sections:
        lines.extend(_assets_block(analysis))
    if SECTION_PATHS in sections:
        lines.extend(_paths_block(analysis))
    if SECTION_REMEDIATION in sections:
        lines.extend(_remediation_block(analysis))
    if SECTION_FINDINGS in sections:
        lines.extend(_findings_block(analysis))
    return "\n".join(lines) + "\n"


def surface_to_text(surfaces: Sequence[HostSurface]) -> str:
    lines = ["HOST EXPOSURE (sorted by asset impact, then inbound steps)"]
    for surface in surfaces:
        host = surface.host
        title = f"{host.id}"
        if host.label and host.label != host.id:
            title += f" - {host.label}"
        title += f"  [{host.zone}]"
        if host.ip or host.os:
            title += f"  {' '.join(part for part in (host.ip, host.os) if part)}"
        lines.extend(["", title])
        lines.append(f"  services      : {'; '.join(surface.services) or '-'}")
        lines.append(f"  reachable from: {', '.join(surface.reachable_from) or 'no other zone'}")
        lines.append(f"  secrets       : {'; '.join(surface.secrets) or '-'}")
        extras = []
        if host.local_vulns:
            extras.append(f"local privilege escalation: {', '.join(host.local_vulns)}")
        if surface.entry_vectors:
            extras.append(f"entry vectors: {', '.join(surface.entry_vectors)}")
        for extra in extras:
            lines.append(f"  {extra}")
        lines.append(f"  graph         : {surface.steps_in} steps in, {surface.steps_out} steps out")
        if surface.assets:
            lines.append(f"  assets        : {'; '.join(surface.assets)}")
    return "\n".join(lines) + "\n"


# -- markdown ----------------------------------------------------------------------------------


def _md_cell(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def to_markdown(analysis: Analysis, sections: Sequence[str] = ALL_SECTIONS) -> str:
    model = analysis.model
    lines = [f"# Attack path analysis: {model.name}", ""]
    source = f" from `{model.source}`" if model.source else ""
    lines.append(f"*Generated by goshawk {__version__} on {analysis.generated_at}{source}.*")
    lines.append("")
    if model.description:
        lines.append(model.description)
        lines.append("")
    services = sum(len(host.services) for host in model.hosts.values())
    levels = analysis.by_level
    lines.extend(
        [
            "## Summary",
            "",
            "| Metric | Value |",
            "|---|---|",
            f"| Zones / hosts / services | {len(model.zones)} / {len(model.hosts)} / {services} |",
            f"| Firewall rules | {len(model.rules)} "
            f"(default {model.policy.default}, intra-zone {model.policy.intra_zone}) |",
            f"| Attacker entries | {len(model.attackers)} |",
            f"| Assets reachable | {analysis.reachable_assets} of {len(analysis.assets)} |",
            f"| Attack paths | {analysis.total_paths}{' (at least)' if analysis.limited() else ''} |",
            f"| Worst risk | **{analysis.worst_level}** (critical {levels['critical']}, high {levels['high']}, "
            f"medium {levels['medium']}, low {levels['low']}, unreachable {levels['none']}) |",
            f"| Findings | {len(analysis.findings)} |",
            "",
        ]
    )
    if analysis.options.attacker:
        lines.extend([f"Paths were searched from the attacker entry `{analysis.options.attacker}` only.", ""])

    if SECTION_ASSETS in sections or SECTION_PATHS in sections:
        lines.extend(["## Assets", "", "| Asset | Location | Impact | Worst risk | Paths |", "|---|---|---|---|---|"])
        for result in sorted(analysis.assets, key=lambda item: (-item.risk, item.asset.id)):
            asset = result.asset
            paths = f"{len(result.paths)}{'+' if not result.exhaustive else ''}"
            lines.append(
                f"| `{asset.id}` {_md_cell(asset.label)} | `{_location(asset)}` | {asset.impact}/5 | "
                f"**{level_label(result.level)}** {result.risk}/100 | {paths} |"
            )
        lines.append("")

    if SECTION_PATHS in sections:
        lines.extend(["## Attack paths", ""])
        for result in sorted(analysis.assets, key=lambda item: (-item.risk, item.asset.id)):
            asset = result.asset
            lines.extend([f"### `{asset.id}` - {level_label(result.level)} {result.risk}/100", ""])
            lines.append(f"**{asset.label}** on `{_location(asset)}`, impact {asset.impact}/5.")
            if asset.description:
                lines.append("")
                lines.append(asset.description)
            lines.append("")
            if not result.paths:
                note = (
                    "No attacker entry can reach this asset."
                    if result.exhaustive
                    else "No path was found within the search limits."
                )
                lines.extend([note, ""])
                continue
            shown, hidden = _shown(analysis, result)
            lines.append(
                f"{len(result.paths)} path(s) found; the best takes {result.best.length} step(s) "
                f"and succeeds with probability {result.best.probability:.2f}."
            )
            lines.append("")
            for number, path in enumerate(shown, 1):
                attacker = _md_cell(_path_attacker(analysis.graph.nodes, path))
                lines.extend(
                    [
                        f"**Path {number} of {len(result.paths)}** - from *{attacker}*, "
                        f"p={path.probability:.2f}, risk {path.risk}, ATT&CK {_mitre_ids(path)}",
                        "",
                        "| # | Step | ATT&CK | p | Why it works |",
                        "|---|---|---|---|---|",
                    ]
                )
                for index, step in enumerate(path.steps, 1):
                    ids = ", ".join(item.id for item in step.mitre) or "-"
                    lines.append(
                        f"| {index} | {_md_cell(step.title)} | {ids} | {step.likelihood:.2f} | "
                        f"{_md_cell(step.detail)} |"
                    )
                lines.append("")
            if hidden:
                lines.append(f"... and {hidden} more path(s) in the JSON output.")
                lines.append("")

    if SECTION_REMEDIATION in sections:
        lines.extend(
            [
                "## Remediation ranking",
                "",
                "Each fix is applied on its own, with everything else unchanged. "
                "*Risk cut* is the total worst-case risk it removes across all assets.",
                "",
                "| Risk cut | Steps removed | Fully protects | Risk after the fix | Fix |",
                "|---|---|---|---|---|",
            ]
        )
        if not analysis.remediations:
            lines.append("| - | - | - | - | No fix sits on a path |")
        for item in analysis.remediations[: analysis.options.max_remediations]:
            protects = ", ".join(f"`{name}`" for name in item.protected) or "-"
            changes = ", ".join(f"`{change}`" for change in item.changes) or "-"
            lines.append(
                f"| **{item.risk_cut}** | {item.steps_removed} | {protects} | {changes} | "
                f"`{item.fix.kind}` {_md_cell(item.fix.description)} |"
            )
        lines.append("")

    if SECTION_FINDINGS in sections:
        lines.extend(["## Findings", "", "| Severity | Code | Where | Problem | Advice |", "|---|---|---|---|---|"])
        if not analysis.findings:
            lines.append("| - | - | - | Nothing to report | - |")
        for finding in analysis.findings:
            where = f"`{finding.host}:{finding.port}`" if finding.host and finding.port else f"`{finding.host or '-'}`"
            detail = _md_cell(finding.detail)
            lines.append(
                f"| {finding.severity.upper()} | `{finding.code}` | {where} | {_md_cell(finding.message)}"
                f"{'. ' + detail if detail else ''} | {_md_cell(finding.advice)} |"
            )
        lines.append("")

    if SECTION_PATHS in sections:
        lines.extend(
            [
                "## Attack graph",
                "",
                "The best path(s) to each asset (edge labels: step and likelihood).",
                "",
                "```mermaid",
                to_mermaid(analysis).rstrip(),
                "```",
                "",
            ]
        )
    return "\n".join(lines).rstrip() + "\n"


def surface_to_markdown(surfaces: Sequence[HostSurface]) -> str:
    lines = [
        "# Host exposure",
        "",
        "| Host | Zone | Services | Reachable from | Secrets | Assets | Steps in / out |",
        "|---|---|---|---|---|---|---|",
    ]
    for surface in surfaces:
        host = surface.host
        name = f"`{host.id}`" + (f" {_md_cell(host.label)}" if host.label and host.label != host.id else "")
        services = _md_cell("; ".join(surface.services))
        reachable = _md_cell(", ".join(surface.reachable_from))
        secrets = _md_cell("; ".join(surface.secrets))
        assets = _md_cell("; ".join(surface.assets))
        lines.append(
            f"| {name} | `{host.zone}` | {services} | {reachable} | "
            f"{secrets} | {assets} | {surface.steps_in} / {surface.steps_out} |"
        )
    return "\n".join(lines) + "\n"


# -- dispatcher --------------------------------------------------------------------------------


def render(analysis: Analysis, fmt: str, sections: Sequence[str] = ALL_SECTIONS) -> str:
    if fmt == "text":
        return to_text(analysis, sections)
    if fmt == "markdown":
        return to_markdown(analysis, sections)
    if fmt == "json":
        return to_json(analysis)
    if fmt == "dot":
        return to_dot(analysis)
    if fmt == "mermaid":
        return to_mermaid(analysis)
    raise ValueError(f"unknown format {fmt!r}")
