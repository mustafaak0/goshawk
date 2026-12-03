"""Puts the pieces together: graph, paths, findings and remediations for one model."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from .checks import Finding, run_checks
from .graph import AttackGraph, build_graph
from .model import NetworkModel
from .paths import LEVEL_ORDER, LEVELS, AssetResult, analyze_assets, summarize
from .remediate import Remediation, rank_remediations


@dataclass(frozen=True)
class Options:
    max_paths: int = 10  # paths enumerated per asset
    max_depth: int = 10  # steps per path
    top_paths: int = 3  # paths shown per asset in the text and markdown reports
    max_remediations: int = 8  # fixes listed in the reports
    attacker: str | None = None  # restrict the search to one attacker id


@dataclass
class Analysis:
    model: NetworkModel
    graph: AttackGraph
    assets: list[AssetResult]
    findings: list[Finding]
    remediations: list[Remediation]
    options: Options
    generated_at: str
    warnings: list[str] = field(default_factory=list)

    def result_for(self, asset_id: str) -> AssetResult | None:
        for result in self.assets:
            if result.asset.id == asset_id:
                return result
        return None

    @property
    def total_paths(self) -> int:
        return sum(len(result.paths) for result in self.assets)

    @property
    def reachable_assets(self) -> int:
        return sum(1 for result in self.assets if result.reachable)

    @property
    def by_level(self) -> dict[str, int]:
        return summarize(self.assets)

    @property
    def worst_level(self) -> str:
        return max((result.level for result in self.assets), key=LEVEL_ORDER.get, default="none")

    @property
    def total_risk(self) -> int:
        return sum(result.risk for result in self.assets)

    def worst_at_least(self, level: str) -> bool:
        """True when any asset is at or above the given risk level (used by ``--fail-on``)."""
        return any(LEVEL_ORDER[result.level] >= LEVEL_ORDER[level] for result in self.assets)

    def limited(self) -> bool:
        """True when a search stopped at a limit, i.e. there may be more paths than listed."""
        return any(not result.exhaustive for result in self.assets)


def analyze(model: NetworkModel, options: Options | None = None) -> Analysis:
    """Build the attack graph and compute everything the reports need."""
    options = options or Options()
    graph = build_graph(model)
    assets = analyze_assets(
        graph,
        max_paths=options.max_paths,
        max_depth=options.max_depth,
        attacker=options.attacker,
    )
    findings = run_checks(model, graph)
    remediations = rank_remediations(
        graph, assets, max_paths=options.max_paths, max_depth=options.max_depth, attacker=options.attacker
    )
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return Analysis(model, graph, assets, findings, remediations, options, generated_at, list(model.warnings))


__all__ = [
    "LEVELS",
    "LEVEL_ORDER",
    "Analysis",
    "Options",
    "analyze",
    "analyze_assets",
    "build_graph",
    "run_checks",
    "rank_remediations",
]
