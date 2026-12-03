from __future__ import annotations

import pytest

from goshawk.firewall import Decision, Firewall
from goshawk.model import load_model


def make_model(*rules, default="deny", intra_zone="allow") -> dict:
    return {
        "name": "fw",
        "policy": {"default": default, "intra_zone": intra_zone},
        "zones": [{"id": "internet", "trust": 0}, {"id": "a", "trust": 1}, {"id": "b", "trust": 1}],
        "hosts": [{"id": "h1", "zone": "a"}, {"id": "h2", "zone": "a"}, {"id": "h3", "zone": "b"}],
        "rules": list(rules),
        "attackers": [{"id": "ext", "zone": "internet"}],
    }


RULES = (
    {"id": "web", "from": "internet", "to": "h1", "port": 443},
    {"id": "no-a-to-b", "from": "a", "to": "b", "action": "deny"},
    {"id": "shadowed", "from": "h2", "to": "h3", "port": 22},
    {"id": "range", "from": "b", "to": "a", "port": {"from": 8000, "to": 8080}},
    {"id": "udp-only", "from": "internet", "to": "h2", "port": 53, "proto": "udp"},
)


@pytest.fixture
def firewall():
    return Firewall(load_model(make_model(*RULES)))


def test_first_matching_rule_decides(firewall):
    decision = firewall.decide(None, "internet", "h1", 443)
    assert decision == Decision(True, "allowed by rule 'web'", "web")


def test_default_policy_denies_unmatched_traffic(firewall):
    decision = firewall.decide(None, "internet", "h1", 22)
    assert decision.allowed is False
    assert decision.reason == "blocked by the default policy"
    assert decision.rule_id is None


def test_earlier_rule_shadows_later_one(firewall):
    # 'shadowed' would allow h2 -> h3:22, but 'no-a-to-b' (zone a to zone b) matches first.
    decision = firewall.decide("h2", "a", "h3", 22)
    assert decision == Decision(False, "blocked by rule 'no-a-to-b'", "no-a-to-b")


def test_port_range(firewall):
    assert firewall.can_reach("h3", "b", "h1", 8000)
    assert firewall.can_reach("h3", "b", "h1", 8080)
    assert not firewall.can_reach("h3", "b", "h1", 8081)
    assert firewall.decide("h3", "b", "h1", 8080).reason == "allowed by rule 'range'"


def test_protocol_must_match(firewall):
    assert firewall.can_reach(None, "internet", "h2", 53, "udp")
    assert not firewall.can_reach(None, "internet", "h2", 53, "tcp")


def test_intra_zone_traffic_follows_the_zone_policy(firewall):
    decision = firewall.decide("h1", "a", "h2", 22)
    assert decision == Decision(True, "allowed by the intra-zone policy of 'a'", None)


def test_intra_zone_deny(firewall):
    strict = Firewall(load_model(make_model(*RULES, intra_zone="deny")))
    assert strict.decide("h1", "a", "h2", 22).allowed is False
    assert "intra-zone" in strict.decide("h1", "a", "h2", 22).reason


def test_default_allow_policy(firewall):
    open_model = Firewall(load_model(make_model(*RULES, default="allow")))
    assert open_model.decide(None, "internet", "h1", 22).reason == "allowed by the default policy"


def test_wildcard_and_list_selectors():
    firewall = Firewall(
        load_model(
            make_model(
                {"id": "any", "from": "*", "to": ["h1", "h3"]},
                {"id": "explicit", "from": ["internet", "b"], "to": "h2", "port": [22, 443]},
            )
        )
    )
    assert firewall.decide("h2", "a", "h1", 9999).rule_id == "any"
    assert firewall.decide("h3", "b", "h2", 22).rule_id == "explicit"
    assert firewall.decide("h2", "a", "h2", 9999).rule_id is None  # same zone, no rule


def test_zone_rule_before_host_rule_wins():
    # A host rule placed after a zone rule never fires for that zone's traffic.
    model = make_model(
        {"id": "zone", "from": "a", "to": "b", "action": "deny"}, {"id": "host", "from": "h1", "to": "h3", "port": 22}
    )
    firewall = Firewall(load_model(model))
    assert firewall.decide("h1", "a", "h3", 22).rule_id == "zone"


def test_decisions_are_cached_and_consistent(firewall):
    first = firewall.decide("h1", "a", "h3", 22)
    second = firewall.decide("h1", "a", "h3", 22)
    assert first is second


def test_unnamed_rules_are_described():
    firewall = Firewall(load_model(make_model({"from": "internet", "to": "h1", "port": 443})))
    decision = firewall.decide(None, "internet", "h1", 443)
    assert decision.reason == "allowed by an unnamed rule"
    assert decision.rule_id is None
