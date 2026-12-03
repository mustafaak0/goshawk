"""Search for attack paths through the graph and score them.

A *path* is a sequence of steps from an attacker entry point to an asset. Its success
probability is the product of the step likelihoods, and its risk score folds in the impact
of the asset: ``risk = 100 x probability x impact / 5``.
"""

from __future__ import annotations

import heapq
from collections.abc import Sequence
from dataclasses import dataclass
from itertools import count

from .graph import AttackGraph, Step, attacker_key
from .model import Asset

LEVEL_ORDER = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
LEVELS = ("none", "low", "medium", "high", "critical")


def risk_level(score: int) -> str:
    if score >= 60:
        return "critical"
    if score >= 35:
        return "high"
    if score >= 12:
        return "medium"
    if score > 0:
        return "low"
    return "none"


def risk_score(probability: float, impact: int) -> int:
    return int(100 * probability * impact / 5 + 0.5)  # rounded half up, so 76.5 becomes 77


@dataclass(frozen=True)
class Path:
    asset: str
    steps: tuple[Step, ...]
    probability: float
    risk: int

    @property
    def level(self) -> str:
        return risk_level(self.risk)

    @property
    def length(self) -> int:
        return len(self.steps)


@dataclass
class AssetResult:
    asset: Asset
    paths: list[Path]  # best first
    exhaustive: bool  # False when the search stopped at a limit, so more paths may exist

    @property
    def best(self) -> Path | None:
        return self.paths[0] if self.paths else None

    @property
    def risk(self) -> int:
        return max((path.risk for path in self.paths), default=0)

    @property
    def level(self) -> str:
        return risk_level(self.risk)

    @property
    def reachable(self) -> bool:
        return bool(self.paths)


def _is_subsequence(shorter: Sequence[str], longer: Sequence[str]) -> bool:
    """True when every node of ``shorter`` appears in ``longer`` in the same order."""
    position = 0
    for key in longer:
        if position < len(shorter) and shorter[position] == key:
            position += 1
    return position == len(shorter)


def _search(
    graph: AttackGraph,
    asset: Asset,
    sources: list[str],
    max_paths: int,
    max_depth: int,
    max_expansions: int,
) -> tuple[list[Path], bool]:
    """Best-first enumeration of simple paths from the sources to the asset.

    Paths come back sorted by success probability because every step multiplies it by a
    factor below one. Detours are dropped: a path that visits the same nodes as an
    already accepted path plus at least one extra one can never be the better choice.
    Returns the paths and whether the search ran to exhaustion.
    """
    goal = f"asset:{asset.id}"
    tie = count()
    heap: list[tuple[float, int, str, tuple[Step, ...]]] = [(-1.0, next(tie), key, ()) for key in sources]
    heapq.heapify(heap)
    paths: list[Path] = []
    accepted: list[list[str]] = []
    expansions = 0
    while heap:
        if len(paths) >= max_paths:
            return paths, False
        negative, _, key, steps = heapq.heappop(heap)
        if key == goal:
            nodes = [steps[0].source_key] + [step.target_key for step in steps]
            if any(len(other) < len(nodes) and _is_subsequence(other, nodes) for other in accepted):
                continue
            accepted.append(nodes)
            probability = -negative
            paths.append(Path(asset.id, steps, probability, risk_score(probability, asset.impact)))
            continue
        if expansions >= max_expansions:
            return paths, False
        expansions += 1
        visited = {key}
        visited.update(step.source_key for step in steps)
        for step in graph.out.get(key, ()):
            if step.target_key in visited or len(steps) >= max_depth:
                continue
            heapq.heappush(heap, (negative * step.likelihood, next(tie), step.target_key, steps + (step,)))
    return paths, True


def analyze_assets(
    graph: AttackGraph,
    *,
    max_paths: int = 10,
    max_depth: int = 10,
    max_expansions: int = 100_000,
    attacker: str | None = None,
) -> list[AssetResult]:
    """Find the best paths to every asset of the model, optionally from one attacker only."""
    sources = [attacker_key(attacker)] if attacker else [node.key for node in graph.attackers()]
    results = []
    for asset in graph.model.assets:
        paths, exhaustive = _search(graph, asset, sources, max_paths, max_depth, max_expansions)
        results.append(AssetResult(asset, paths, exhaustive))
    return results


def summarize(results: list[AssetResult]) -> dict[str, int]:
    """Count of assets per worst-case risk level, including those with no path at all."""
    summary = dict.fromkeys(LEVELS, 0)
    for result in results:
        summary[result.level] += 1
    return summary
