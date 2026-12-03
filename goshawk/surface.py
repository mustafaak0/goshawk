"""Per-host exposure: what each host exposes, what it holds and how it sits in the graph."""

from __future__ import annotations

from dataclasses import dataclass, field

from .firewall import Firewall
from .graph import AttackGraph, Node
from .model import Host, NetworkModel, Service


@dataclass
class HostSurface:
    host: Host
    services: list[str]
    reachable_from: list[str]  # zones whose hosts can reach at least one of the services
    secrets: list[str]
    assets: list[str]
    footholds: list[str]
    steps_in: int
    steps_out: int
    entry_vectors: list[str] = field(default_factory=list)


def describe_service(service: Service, vuln_names: dict[str, str]) -> str:
    notes = []
    if service.auth_method != "unknown":
        notes.append(f"auth {service.auth_method}")
    if service.lockout is False:
        notes.append("no lockout")
    if service.mfa:
        notes.append("mfa")
    if service.default_creds:
        notes.append("default creds")
    if service.remote_exec:
        notes.append(f"remote-exec as {service.exec_as}")
    for vuln_id in service.vulns:
        notes.append(f"vuln {vuln_names.get(vuln_id, vuln_id)}")
    text = f"{service.port}/{service.proto} {service.name}"
    return f"{text} ({'; '.join(notes)})" if notes else text


def host_surfaces(model: NetworkModel, graph: AttackGraph) -> list[HostSurface]:
    firewall = Firewall(model)
    vuln_names = {vuln_id: vuln.name for vuln_id, vuln in model.vulns.items()}
    in_degree = graph.in_degree()
    footholds: dict[str, list[Node]] = {}
    for node in graph.nodes.values():
        if node.kind in ("foothold", "attacker") and node.host is not None:
            footholds.setdefault(node.host, []).append(node)
    assets: dict[str, list[str]] = {}
    for asset in model.assets:
        assets.setdefault(asset.host, []).append(f"{asset.id} (impact {asset.impact})")

    surfaces = []
    # A zone with an attacker entry counts as a source even when it has no hosts at all.
    attacker_zones = {attacker.zone for attacker in model.attackers if attacker.host is None}
    for host in model.hosts.values():
        reachable = []
        for zone in model.zones.values():
            neighbours = [other for other in model.hosts.values() if other.zone == zone.id and other.id != host.id]
            if not neighbours and zone.id not in attacker_zones:
                continue  # nobody else sits in this zone
            source = neighbours[0].id if neighbours else None
            if any(
                firewall.can_reach(source, zone.id, host.id, service.port, service.proto) for service in host.services
            ):
                reachable.append(zone.id)
        nodes = footholds.get(host.id, [])
        surfaces.append(
            HostSurface(
                host=host,
                services=[describe_service(service, vuln_names) for service in host.services],
                reachable_from=reachable,
                secrets=[
                    f"{secret.id} ({secret.privilege}) -> "
                    + ", ".join(f"{grant.host}:{grant.port or '*'}" for grant in secret.grants)
                    for secret in host.secrets
                ],
                assets=assets.get(host.id, []),
                footholds=[f"{node.host} ({node.privilege})" for node in nodes if node.kind == "foothold"],
                steps_in=sum(in_degree.get(node.key, 0) for node in nodes)
                + sum(in_degree.get(f"asset:{asset.id}", 0) for asset in model.assets if asset.host == host.id),
                steps_out=sum(len(graph.steps_from(node.key)) for node in nodes),
                entry_vectors=list(host.entry_vectors),
            )
        )
    impact = {asset.id: asset.impact for asset in model.assets}
    surfaces.sort(
        key=lambda surface: (
            -max((impact.get(name.split(" ", 1)[0], 0) for name in surface.assets), default=0),
            -surface.steps_in,
            surface.host.id,
        )
    )
    return surfaces
