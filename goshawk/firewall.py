"""Firewall evaluation: can host A open a connection to host B on a given port?

The rules of a model are an ordered list. The first rule whose ``from``, ``to``, ``port``
and ``proto`` all match a flow decides between ``allow`` and ``deny``. When no rule matches,
traffic between two hosts of the same zone follows ``policy.intra_zone`` and everything
else follows ``policy.default``.
"""

from __future__ import annotations

from dataclasses import dataclass

from .model import NetworkModel, Rule


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str  # human readable, quoted in reports as the evidence for a step
    rule_id: str | None


class _Compiled:
    __slots__ = ("rule", "sources", "destinations", "any_source", "any_destination")

    def __init__(self, rule: Rule) -> None:
        self.rule = rule
        self.sources = frozenset(selector for selector in rule.sources if selector != "*")
        self.destinations = frozenset(selector for selector in rule.destinations if selector != "*")
        self.any_source = "*" in rule.sources
        self.any_destination = "*" in rule.destinations

    def matches(self, selectors: frozenset, any_selector: bool, host: str | None, zone: str) -> bool:
        return any_selector or zone in selectors or (host is not None and host in selectors)


class Firewall:
    """Answers reachability questions for one model; results are cached per flow."""

    def __init__(self, model: NetworkModel) -> None:
        self._rules = [_Compiled(rule) for rule in model.rules]
        self._zones = {host.id: host.zone for host in model.hosts.values()}
        self._default = model.policy.default
        self._intra_zone = model.policy.intra_zone
        self._cache: dict[tuple[str | None, str, str, int, str], Decision] = {}

    def decide(
        self,
        source_host: str | None,
        source_zone: str,
        dest_host: str,
        port: int,
        proto: str = "tcp",
    ) -> Decision:
        """``source_host`` is None for an attacker that is only present in a zone."""
        key = (source_host, source_zone, dest_host, port, proto)
        decision = self._cache.get(key)
        if decision is None:
            decision = self._decide(source_host, source_zone, dest_host, port, proto)
            self._cache[key] = decision
        return decision

    def can_reach(
        self,
        source_host: str | None,
        source_zone: str,
        dest_host: str,
        port: int,
        proto: str = "tcp",
    ) -> bool:
        return self.decide(source_host, source_zone, dest_host, port, proto).allowed

    def _decide(
        self,
        source_host: str | None,
        source_zone: str,
        dest_host: str,
        port: int,
        proto: str,
    ) -> Decision:
        dest_zone = self._zones[dest_host]
        for compiled in self._rules:
            rule = compiled.rule
            if not compiled.matches(compiled.sources, compiled.any_source, source_host, source_zone):
                continue
            if not compiled.matches(compiled.destinations, compiled.any_destination, dest_host, dest_zone):
                continue
            if rule.proto is not None and rule.proto != proto:
                continue
            if rule.ports is not None and not any(low <= port <= high for low, high in rule.ports):
                continue
            name = f"rule '{rule.id}'" if rule.id else "an unnamed rule"
            if rule.action == "allow":
                return Decision(True, f"allowed by {name}", rule.id or None)
            return Decision(False, f"blocked by {name}", rule.id or None)
        if source_zone == dest_zone:
            if self._intra_zone == "allow":
                return Decision(True, f"allowed by the intra-zone policy of '{dest_zone}'", None)
            return Decision(False, f"blocked by the intra-zone policy of '{dest_zone}'", None)
        if self._default == "allow":
            return Decision(True, "allowed by the default policy", None)
        return Decision(False, "blocked by the default policy", None)
