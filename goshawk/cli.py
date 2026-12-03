"""Command-line interface: ``goshawk <command> model.json``."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .analysis import LEVELS, Options, analyze
from .model import ModelError, load_model
from .remediate import rank_remediations
from .report import (
    FORMATS,
    SECTION_ASSETS,
    SECTION_FINDINGS,
    SECTION_PATHS,
    SECTION_REMEDIATION,
    render,
    surface_to_markdown,
    surface_to_text,
    to_json,
)
from .surface import host_surfaces
from .techniques import CATALOGUE, ENTRY_VECTORS, VULN_TYPES

_TEXT_FORMATS = ("text", "markdown", "json")
_RISK_SCALE = (
    "Risk = 100 x success probability x impact / 5, with the probability being the product of the "
    "step likelihoods. Levels: critical >= 60, high >= 35, medium >= 12, low > 0."
)


def _positive(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return number


def _add_common(parser: argparse.ArgumentParser, formats: Sequence[str]) -> None:
    parser.add_argument("model", help="network model (JSON file)")
    parser.add_argument("--attacker", help="only search from this attacker entry (id)")
    parser.add_argument("--format", "-f", choices=formats, default="text", help="output format (default: text)")
    parser.add_argument("--output", "-o", type=Path, help="write the result to this file instead of stdout")


def _add_search_limits(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--max-paths", type=_positive, default=10, metavar="N", help="paths enumerated per asset (default: 10)"
    )
    parser.add_argument(
        "--max-depth", type=_positive, default=10, metavar="N", help="maximum steps per path (default: 10)"
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="goshawk",
        description="Network attack-path analysis: model zones, hosts, services and firewall rules, "
        "and get every path an attacker can take to your assets.",
        epilog=_RISK_SCALE,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    paths = commands.add_parser("paths", help="enumerate the attack paths to every asset", description=_RISK_SCALE)
    _add_common(paths, FORMATS)
    _add_search_limits(paths)
    paths.add_argument("--top", type=_positive, default=3, metavar="N", help="paths shown per asset (default: 3)")
    paths.add_argument("--asset", action="append", metavar="ID", help="only report this asset (repeatable)")
    paths.add_argument("--remediation", action="store_true", help="also print the remediation ranking")
    paths.add_argument("--findings", action="store_true", help="also print the findings")
    paths.add_argument(
        "--fail-on",
        choices=LEVELS[1:],
        metavar="LEVEL",
        help="exit with status 1 when an asset is at or above this risk level (low, medium, high, critical)",
    )

    fix = commands.add_parser(
        "fix", help="rank remediations by the risk they remove", description="What-if analysis: " + _RISK_SCALE
    )
    _add_common(fix, _TEXT_FORMATS)
    _add_search_limits(fix)
    fix.add_argument("--top", type=_positive, default=8, metavar="N", help="fixes to list (default: 8)")

    check = commands.add_parser("check", help="report segmentation mistakes and hygiene problems in the model")
    _add_common(check, _TEXT_FORMATS)

    surface = commands.add_parser("surface", help="per-host exposure: services, reachability, stored credentials")
    _add_common(surface, _TEXT_FORMATS)

    report = commands.add_parser("report", help="everything: paths, remediations, findings and a diagram")
    _add_common(report, _TEXT_FORMATS)
    _add_search_limits(report)
    report.add_argument("--top", type=_positive, default=3, metavar="N", help="paths shown per asset (default: 3)")
    report.add_argument(
        "--fail-on",
        choices=LEVELS[1:],
        metavar="LEVEL",
        help="exit with status 1 when an asset is at or above this risk level",
    )

    commands.add_parser("techniques", help="list the attack step kinds this tool understands")
    return parser


def _techniques_text() -> str:
    lines = [f"Attack step kinds understood by goshawk {__version__}", ""]
    for technique in CATALOGUE.values():
        ids = ", ".join(item.id for item in technique.mitre) or "-"
        lines.append(f"  {technique.id:<20} {technique.likelihood:.2f}  {ids:<22} {technique.title}")
        lines.append(f"  {'':<20} {'':<6}  {'':<22} {technique.summary}")
        lines.append(f"  {'':<20} {'':<6}  {'':<22} Defense: {technique.defense}")
        lines.append("")
    lines.append(f'  entry vectors (host "entry_vectors"): {", ".join(ENTRY_VECTORS)}')
    lines.append(f'  vulnerability types ("vulns" section): {", ".join(VULN_TYPES)}')
    return "\n".join(lines) + "\n"


def _emit(text: str, output: Path | None) -> None:
    if output is not None:
        if output.parent != Path(""):
            output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(text, encoding="utf-8", newline="\n")
        return
    try:
        sys.stdout.write(text)
    except UnicodeEncodeError:  # redirected to a console or pipe with a narrower encoding
        sys.stdout.reconfigure(errors="replace")
        sys.stdout.write(text)


def _load(path: str):
    """Load a model, or return None after listing every problem that was found."""
    try:
        return load_model(path)
    except ModelError as exc:
        print(f"goshawk: {len(exc.errors)} problem(s) in {path}:", file=sys.stderr)
        for error in exc.errors:
            print(f"  - {error}", file=sys.stderr)
        return None


def _sections_for(args: argparse.Namespace) -> list[str]:
    """Which parts of the report a command prints."""
    if args.command == "paths":
        sections = [SECTION_ASSETS, SECTION_PATHS]
        if args.remediation:
            sections.append(SECTION_REMEDIATION)
        if args.findings:
            sections.append(SECTION_FINDINGS)
        return sections
    if args.command == "fix":
        return [SECTION_REMEDIATION]
    if args.command == "check":
        return [SECTION_FINDINGS]
    return [SECTION_ASSETS, SECTION_PATHS, SECTION_REMEDIATION, SECTION_FINDINGS]


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI; returns the process exit status."""
    args = build_parser().parse_args(argv)
    if args.command == "techniques":
        _emit(_techniques_text(), None)
        return 0

    model = _load(args.model)
    if model is None:
        return 2
    attacker_ids = {attacker.id for attacker in model.attackers}
    if args.attacker and args.attacker not in attacker_ids:
        print(
            f"goshawk: unknown attacker entry '{args.attacker}' (known: {', '.join(sorted(attacker_ids))})",
            file=sys.stderr,
        )
        return 2

    analysis = analyze(
        model,
        Options(
            max_paths=getattr(args, "max_paths", 10),
            max_depth=getattr(args, "max_depth", 10),
            top_paths=getattr(args, "top", 3),
            max_remediations=args.top if args.command == "fix" else 8,
            attacker=args.attacker,
        ),
    )

    if args.command == "surface":
        surfaces = host_surfaces(model, analysis.graph)
        if args.format == "text":
            text = surface_to_text(surfaces)
        elif args.format == "markdown":
            text = surface_to_markdown(surfaces)
        else:
            text = to_json(analysis, surfaces=surfaces, ascii_only=args.output is None)
        _emit(text, args.output)
        return 0

    selected = getattr(args, "asset", None)
    if selected:
        unknown = [asset_id for asset_id in selected if analysis.result_for(asset_id) is None]
        if unknown:
            print(f"goshawk: unknown asset(s): {', '.join(unknown)}", file=sys.stderr)
            return 2
        analysis.assets = [result for result in analysis.assets if result.asset.id in selected]
        analysis.remediations = rank_remediations(
            analysis.graph,
            analysis.assets,
            max_paths=analysis.options.max_paths,
            max_depth=analysis.options.max_depth,
            attacker=args.attacker,
        )

    if args.format == "json":
        text = to_json(analysis, ascii_only=args.output is None)
    else:
        text = render(analysis, args.format, _sections_for(args))

    _emit(text, args.output)
    fail_on = getattr(args, "fail_on", None)
    if fail_on and analysis.worst_at_least(fail_on):
        print(
            f"goshawk: worst asset risk is {analysis.worst_level}, at or above the --fail-on level '{fail_on}'",
            file=sys.stderr,
        )
        return 1
    return 0
