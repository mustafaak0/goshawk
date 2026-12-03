"""What-if ranking of remediations: apply one fix at a time and see what it buys.

Every step in the graph carries the fixes that would remove it (a patch, a firewall rule, a
credential to delete, an authentication setting). For each fix the graph is rebuilt without
the matching steps and the paths to every asset are recomputed, so fixes can be ranked by
how much risk they actually remove rather than by gut feeling.
"""

from __future__ import annotations

from dataclasses import dataclass

from .graph import AttackGraph, Fix
from .paths import AssetResult, analyze_assets


@dataclass(frozen=True)
class Remediation:
    fix: Fix
    steps_removed: int
    risk_before: dict[str, int]  # asset id -> worst-case risk with the fix not applied
    risk_after: dict[str, int]  # asset id -> worst-case risk once the fix is applied
    paths_before: int
    paths_after: int

    @property
    def risk_cut(self) -> int:
        """Total risk removed across all assets (sum of the per-asset worst-case scores)."""
        return sum(self.risk_before.values()) - sum(self.risk_after.values())

    @property
    def protected(self) -> tuple[str, ...]:
        """Assets that cannot be reached at all once the fix is applied."""
        return tuple(asset for asset, risk in self.risk_after.items() if risk == 0 and self.risk_before[asset] > 0)

    @property
    def improved(self) -> tuple[str, ...]:
        """Assets whose worst-case risk went down."""
        return tuple(asset for asset, risk in self.risk_after.items() if risk < self.risk_before[asset])

    @property
    def changes(self) -> tuple[str, ...]:
        """Readable ``asset before->after`` entries for every asset the fix improves."""
        return tuple(f"{asset} {self.risk_before[asset]}->{self.risk_after[asset]}" for asset in self.improved)


def rank_remediations(
    graph: AttackGraph,
    baseline: list[AssetResult],
    *,
    max_paths: int = 10,
    max_depth: int = 10,
    max_expansions: int = 100_000,
    attacker: str | None = None,
) -> list[Remediation]:
    """Score every fix that sits on at least one of the baseline paths, best first.

    ``baseline`` decides which assets count: the risk of an asset that is not part of it is
    neither read from the baseline nor looked up after the fix.
    """
    risk_before = {result.asset.id: result.risk for result in baseline}
    paths_before = sum(len(result.paths) for result in baseline)
    used = {fix.key for result in baseline for path in result.paths for step in path.steps for fix in step.fixes}
    results: list[Remediation] = []
    for key in sorted(used, key=lambda fix_key: (graph.fixes[fix_key].description, fix_key)):
        fix = graph.fixes[key]
        reduced = graph.without_fix(key)
        after = [
            result
            for result in analyze_assets(
                reduced, max_paths=max_paths, max_depth=max_depth, max_expansions=max_expansions, attacker=attacker
            )
            if result.asset.id in risk_before
        ]
        results.append(
            Remediation(
                fix=fix,
                steps_removed=len(graph.steps) - len(reduced.steps),
                risk_before=risk_before,
                risk_after={result.asset.id: result.risk for result in after},
                paths_before=paths_before,
                paths_after=sum(len(result.paths) for result in after),
            )
        )
    results.sort(key=lambda item: (-item.risk_cut, -len(item.protected), item.fix.description))
    return results
