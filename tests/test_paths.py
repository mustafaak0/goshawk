from __future__ import annotations

import json

import pytest

from goshawk.graph import asset_key, attacker_key, build_graph, foothold_key
from goshawk.model import load_model
from goshawk.paths import LEVEL_ORDER, LEVELS, _is_subsequence, analyze_assets, risk_level, risk_score, summarize


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def results(data, **options):
    return analyze_assets(build_graph(load_model(data)), **options)


def by_id(asset_results):
    return {result.asset.id: result for result in asset_results}


def nodes_of(path):
    return [path.steps[0].source_key] + [step.target_key for step in path.steps]


# -- the base model -------------------------------------------------------------------------------


def test_best_path_of_the_base_model(tiny):
    pii = by_id(results(tiny))["pii"]
    assert len(pii.paths) == 1  # the detour through root is pruned
    best = pii.best
    assert [step.kind for step in best.steps] == ["exploit", "stolen-credential"]
    assert best.probability == pytest.approx(0.9 * 0.85)
    assert best.risk == 77
    assert best.level == "critical"
    assert best.length == 2
    assert pii.exhaustive is True
    assert pii.reachable is True


def test_detours_are_pruned(tiny):
    pii = by_id(results(tiny))["pii"]
    assert foothold_key("web", "root") not in nodes_of(pii.best)


def test_unreachable_asset(tiny):
    crown = by_id(results(tiny))["crown"]
    assert crown.paths == []
    assert crown.best is None
    assert crown.risk == 0
    assert crown.level == "none"
    assert crown.reachable is False
    assert crown.exhaustive is True  # nothing was cut short: there really is no path


def test_results_keep_the_model_order(tiny):
    assert [result.asset.id for result in results(tiny)] == ["pii", "crown"]


# -- scoring --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("score", "level"),
    [
        (0, "none"),
        (1, "low"),
        (11, "low"),
        (12, "medium"),
        (34, "medium"),
        (35, "high"),
        (59, "high"),
        (60, "critical"),
        (100, "critical"),
    ],
)
def test_risk_levels(score, level):
    assert risk_level(score) == level


def test_levels_are_ordered():
    assert [LEVEL_ORDER[level] for level in LEVELS] == [0, 1, 2, 3, 4]


def test_risk_score_folds_in_impact():
    assert risk_score(0.765, 5) == 77
    assert risk_score(0.5, 1) == 10
    assert risk_score(0.255, 4) == 20
    assert risk_score(1.0, 3) == 60


def test_impact_changes_the_level_but_not_the_path(tiny):
    tiny["assets"][0]["impact"] = 1
    pii = by_id(results(tiny))["pii"]
    assert pii.best.risk == 15
    assert pii.level == "medium"


# -- search behaviour ------------------------------------------------------------------------------


def test_alternative_routes_come_back_best_first(tiny):
    tiny["hosts"].insert(
        1,
        {
            "id": "vpn",
            "zone": "dmz",
            "services": [{"name": "vpn", "port": 443, "auth": "none", "remote_exec": True}],
            "secrets": [{"id": "db-password", "grants": [{"host": "db", "port": 5432}]}],
        },
    )
    tiny["rules"].insert(0, {"id": "vpn-in", "from": "internet", "to": "vpn", "port": 443})
    pii = by_id(results(tiny))["pii"]
    assert len(pii.paths) == 2
    assert [path.risk for path in pii.paths] == [81, 77]  # 0.95 x 0.85 first, then 0.90 x 0.85
    assert pii.risk == 81
    assert nodes_of(pii.paths[0])[1] == foothold_key("vpn", "user")


def test_paths_never_repeat_a_node(flat_path):
    for result in results(read(flat_path)):
        for path in result.paths:
            assert len(set(nodes_of(path))) == len(nodes_of(path))


def test_paths_are_sorted_by_probability(flat_path):
    for result in results(read(flat_path)):
        probabilities = [path.probability for path in result.paths]
        assert probabilities == sorted(probabilities, reverse=True)


def test_max_paths_limit(flat_path):
    data = read(flat_path)
    limited = by_id(results(data, max_paths=2))
    assert all(len(result.paths) <= 2 for result in limited.values())
    assert limited["ad-database"].exhaustive is False
    assert limited["ad-database"].risk == 85  # the best path is always found
    assert by_id(results(data))["ad-database"].exhaustive is True


def test_max_depth(tiny):
    assert by_id(results(tiny, max_depth=2))["pii"].reachable
    pii = by_id(results(tiny, max_depth=1))["pii"]
    assert pii.paths == []
    assert pii.exhaustive is True


def test_expansion_budget_stops_the_search(tiny):
    pii = by_id(results(tiny, max_expansions=1))["pii"]
    assert pii.exhaustive is False


def test_attacker_filter(tiny):
    tiny["attackers"].append({"id": "insider", "label": "Insider", "host": "db", "privilege": "root"})
    everything = by_id(results(tiny))
    assert everything["crown"].best.probability == 1.0
    assert everything["crown"].risk == 80
    external = by_id(results(tiny, attacker="ext"))
    assert external["crown"].paths == []
    assert [nodes_of(path)[0] for path in external["pii"].paths] == [attacker_key("ext")]
    insider = by_id(results(tiny, attacker="insider"))
    assert [nodes_of(path)[0] for path in insider["crown"].paths] == [attacker_key("insider")]


def test_unknown_attacker_yields_no_paths(tiny):
    assert all(result.paths == [] for result in results(tiny, attacker="ghost"))


def test_subsequence_helper():
    assert _is_subsequence(["a", "c"], ["a", "b", "c", "d"])
    assert _is_subsequence(["a"], ["a"])
    assert not _is_subsequence(["c", "a"], ["a", "b", "c"])
    assert not _is_subsequence(["a", "e"], ["a", "b", "c"])


def test_summarize(tiny):
    summary = summarize(results(tiny))
    assert summary == {"none": 1, "low": 0, "medium": 0, "high": 0, "critical": 1}
    assert summarize([]) == dict.fromkeys(LEVELS, 0)


def test_shipped_examples(corp_path, hardened_path, flat_path):
    corp = by_id(results(read(corp_path)))
    assert {name: result.risk for name, result in corp.items()} == {
        "customer-pii": 77,
        "ad-database": 26,
        "backups": 23,
        "finance-shares": 20,
    }
    assert sum(len(result.paths) for result in corp.values()) == 12

    hardened = by_id(results(read(hardened_path)))
    assert {name: result.level for name, result in hardened.items()} == {
        "customer-pii": "none",
        "ad-database": "none",
        "finance-shares": "medium",
        "backups": "none",
    }

    flat = by_id(results(read(flat_path)))
    assert flat["exec-backups"].risk == 95
    assert flat["ad-database"].risk == 85
    assert set(nodes_of(flat["ad-database"].best)) >= {asset_key("ad-database")}
