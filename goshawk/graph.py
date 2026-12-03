"""The attack graph: every way an attacker can get from an entry point to an asset.

Nodes are attacker entry points, *footholds* (a host the attacker runs code on, at ``user``
or ``root`` privilege) and assets. Edges - "steps" - are generated mechanically from the
model: a step exists when the firewall lets the traffic through *and* the service can be
used somehow, through a vulnerability, a credential the attacker already holds, missing
authentication, default credentials or guessable passwords.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Iterator
from dataclasses import dataclass

from .firewall import Decision, Firewall
from .model import Asset, Host, NetworkModel, Secret, Service, Vuln
from .techniques import (
    CATALOGUE,
    T1552_001,
    MitreTechnique,
    credential_mitre,
    mitre_lookup,
)

PRIVILEGE_RANK = {"user": 1, "root": 2}


@dataclass(frozen=True)
class Node:
    kind: str  # "attacker", "foothold" or "asset"
    key: str
    label: str
    host: str | None = None
    zone: str | None = None
    privilege: str | None = None


@dataclass(frozen=True)
class Fix:
    """A remediation that removes every step carrying it (used for the what-if ranking)."""

    key: str
    kind: str  # "patch", "segment", "secret" or "hardening"
    description: str
    target: str


@dataclass(frozen=True)
class Step:
    """One edge of the graph: a single action by the attacker."""

    source_key: str
    target_key: str
    kind: str
    title: str
    detail: str
    likelihood: float
    mitre: tuple[MitreTechnique, ...] = ()
    via: tuple[str, int] | None = None  # (host id, port) of the service that is used
    rule: str | None = None  # firewall rule that allowed the traffic
    vuln: str | None = None
    secrets: tuple[str, ...] = ()
    vector: str | None = None
    fixes: tuple[Fix, ...] = ()

    @property
    def verb(self) -> str:
        return CATALOGUE[self.kind].verb if self.kind in CATALOGUE else self.kind


def foothold_key(host: str, privilege: str) -> str:
    return f"host:{host}:{privilege}"


def asset_key(asset: str) -> str:
    return f"asset:{asset}"


def attacker_key(attacker: str) -> str:
    return f"attacker:{attacker}"


@dataclass
class AttackGraph:
    model: NetworkModel
    nodes: dict[str, Node]
    steps: list[Step]
    out: dict[str, list[Step]]
    fixes: dict[str, Fix]

    def add(self, step: Step) -> None:
        self.steps.append(step)
        self.out.setdefault(step.source_key, []).append(step)
        for fix in step.fixes:
            self.fixes.setdefault(fix.key, fix)

    def steps_from(self, key: str) -> list[Step]:
        return self.out.get(key, [])

    def in_degree(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for step in self.steps:
            counts[step.target_key] = counts.get(step.target_key, 0) + 1
        return counts

    def without_fix(self, key: str) -> AttackGraph:
        """A copy of the graph without every step that the given fix removes."""
        steps = [step for step in self.steps if all(fix.key != key for fix in step.fixes)]
        out: dict[str, list[Step]] = {}
        for step in steps:
            out.setdefault(step.source_key, []).append(step)
        return AttackGraph(self.model, self.nodes, steps, out, self.fixes)

    def attackers(self) -> list[Node]:
        return [node for node in self.nodes.values() if node.kind == "attacker"]

    def assets(self) -> list[Node]:
        return [node for node in self.nodes.values() if node.kind == "asset"]

    def footholds(self) -> list[Node]:
        return [node for node in self.nodes.values() if node.kind == "foothold"]


@dataclass(frozen=True)
class _Way:
    """How a reachable service can be used."""

    kind: str  # exploit | auth-bypass | no-auth | default-credentials | stolen-credential | brute-force
    likelihood: float
    vuln: Vuln | None = None
    secrets: tuple[Secret, ...] = ()
    privileges: tuple[str, ...] = ()  # for stolen credentials: what each grant allows on the target

    @property
    def access(self) -> bool:
        """The way lets the attacker *use* the service (and read whatever it serves)."""
        return self.kind != "exploit"


_VECTOR_TITLES = {
    "phishing": "Phish a user on {host} with a malicious attachment",
    "spearphishing-link": "Phish a user on {host} with a malicious link",
    "drive-by": "Compromise {host} through a drive-by download",
}


class _StepBuilder:
    def __init__(self, model: NetworkModel, graph: AttackGraph) -> None:
        self.model = model
        self.graph = graph
        self.firewall = Firewall(model)

    # -- nodes ---------------------------------------------------------------------------

    def entry_nodes(self) -> list[Node]:
        nodes: list[Node] = []
        for attacker in self.model.attackers:
            zone = self.model.hosts[attacker.host].zone if attacker.host is not None else attacker.zone
            node = Node("attacker", attacker_key(attacker.id), attacker.label, attacker.host, zone, attacker.privilege)
            self.graph.nodes[node.key] = node
            nodes.append(node)
        for asset in self.model.assets:
            node = Node(
                "asset", asset_key(asset.id), asset.label or asset.id, asset.host, self.model.hosts[asset.host].zone
            )
            self.graph.nodes[node.key] = node
        return nodes

    def foothold(self, host_id: str, privilege: str) -> Node:
        key = foothold_key(host_id, privilege)
        node = self.graph.nodes.get(key)
        if node is None:
            node = Node("foothold", key, f"{host_id} ({privilege})", host_id, self.model.hosts[host_id].zone, privilege)
            self.graph.nodes[key] = node
        return node

    # -- steps ---------------------------------------------------------------------------

    def steps(self, node: Node) -> Iterator[Step]:
        if node.kind == "asset":
            return
        if node.kind == "attacker":
            if node.host is not None:
                yield Step(
                    node.key,
                    self.foothold(node.host, node.privilege).key,
                    "start",
                    f"Attacker already controls {node.host} as {node.privilege}",
                    "Starting position given by the model.",
                    1.0,
                )
                return
            yield from self._entry_vector_steps(node)
        secrets = self._secrets_held(node.host, node.privilege)
        for target in self.model.hosts.values():
            if target.id == node.host:
                continue
            for service in target.services:
                decision = self.firewall.decide(node.host, node.zone or "", target.id, service.port, service.proto)
                if decision.allowed:
                    yield from self._remote_steps(node, target, service, decision, secrets)
        if node.host is not None:
            yield from self._local_steps(node)

    def _secrets_held(self, host_id: str | None, privilege: str | None) -> tuple[Secret, ...]:
        if host_id is None:
            return ()
        rank = PRIVILEGE_RANK[privilege or "user"]
        return tuple(secret for secret in self.model.hosts[host_id].secrets if PRIVILEGE_RANK[secret.privilege] <= rank)

    def _entry_vector_steps(self, node: Node) -> Iterator[Step]:
        for host in self.model.hosts.values():
            for vector in host.entry_vectors:
                technique = CATALOGUE[vector]
                yield Step(
                    node.key,
                    self.foothold(host.id, "user").key,
                    vector,
                    _VECTOR_TITLES[vector].format(host=host.id),
                    f"{technique.summary} Gains code execution as user.",
                    technique.likelihood,
                    technique.mitre,
                    vector=vector,
                    fixes=(
                        Fix(
                            f"vector:{host.id}:{vector}",
                            "hardening",
                            f"Reduce {vector} exposure on {host.id} "
                            f"(mail/web filtering, EDR, patching, user awareness)",
                            host.id,
                        ),
                    ),
                )

    def _ways(self, secrets: tuple[Secret, ...], target: Host, service: Service) -> list[_Way]:
        ways: list[_Way] = []
        for vuln_id in service.vulns:
            vuln = self.model.vulns[vuln_id]
            kind = "exploit" if vuln.type == "rce" else "auth-bypass"
            ways.append(_Way(kind, vuln.likelihood or CATALOGUE[kind].likelihood, vuln=vuln))
        if service.auth_method in ("none", "anonymous"):
            ways.append(_Way("no-auth", CATALOGUE["no-auth"].likelihood))
        if service.default_creds:
            ways.append(_Way("default-credentials", CATALOGUE["default-credentials"].likelihood))
        matching: list[Secret] = []
        privileges: list[str] = []
        for secret in secrets:
            for grant in secret.grants:
                if grant.host == target.id and grant.port in (None, service.port):
                    if secret not in matching:
                        matching.append(secret)
                    if grant.privilege:
                        privileges.append(grant.privilege)
        if matching:
            ways.append(
                _Way(
                    "stolen-credential",
                    CATALOGUE["stolen-credential"].likelihood,
                    secrets=tuple(matching),
                    privileges=tuple(privileges),
                )
            )
        if service.auth_method == "password" and service.lockout is False and not service.mfa:
            ways.append(_Way("brute-force", CATALOGUE["brute-force"].likelihood))
        return ways

    def _exec_privilege(self, way: _Way, service: Service) -> str | None:
        """Privilege gained on the target host, or None when the way does not give code execution."""
        if way.kind == "exploit":
            return service.runs_as
        if not service.remote_exec:
            return None
        if not way.privileges:
            return service.exec_as
        candidates = [
            privilege for privilege in way.privileges if PRIVILEGE_RANK[privilege] >= PRIVILEGE_RANK[service.exec_as]
        ]
        if not candidates:
            return None
        return max(candidates, key=PRIVILEGE_RANK.get)

    def _remote_steps(
        self,
        node: Node,
        target: Host,
        service: Service,
        decision: Decision,
        secrets: tuple[Secret, ...],
    ) -> Iterator[Step]:
        ways = self._ways(secrets, target, service)
        if not ways:
            return
        endpoint = f"{target.id}:{service.port}"
        segment = Fix(
            f"segment:{node.zone}->{target.id}:{service.proto}/{service.port}",
            "segment",
            f"Block {node.zone} -> {endpoint} ({service.proto}/{service.port})",
            endpoint,
        )
        for way in ways:
            privilege = self._exec_privilege(way, service)
            if privilege is not None:
                foothold = self.foothold(target.id, privilege)
                yield self._step(node, target, foothold, way, service, decision, segment, privilege, None)
            if way.access:
                for asset in self.model.assets:
                    if asset.host == target.id and asset.port == service.port:
                        yield self._step(
                            node,
                            target,
                            self.graph.nodes[asset_key(asset.id)],
                            way,
                            service,
                            decision,
                            segment,
                            privilege,
                            asset,
                        )

    def _step(
        self,
        node: Node,
        target: Host,
        target_node: Node,
        way: _Way,
        service: Service,
        decision: Decision,
        segment: Fix,
        privilege: str | None,
        asset: Asset | None,
    ) -> Step:
        endpoint = f"{target.id}:{service.port}"
        network = f"Traffic {decision.reason}."
        names = ", ".join(f"'{secret.id}'" for secret in way.secrets)
        kinds = "/".join(sorted({secret.kind for secret in way.secrets}))
        vuln = way.vuln
        if way.kind == "auth-bypass":
            how = f"through {vuln.name}"
        elif way.kind == "no-auth":
            how = "without authentication"
        elif way.kind == "default-credentials":
            how = "with default credentials"
        elif way.kind == "stolen-credential":
            how = f"with {names} from {node.host}"
        else:
            how = "with a guessed password"

        if way.kind == "exploit":
            external = node.kind == "attacker" and node.host is None and self.model.zones[node.zone].trust == 0
            technique = CATALOGUE["exploit-public" if external else "exploit"]
            title = f"Exploit {vuln.name} on {endpoint} ({service.name})"
            detail = f"{vuln.description + ' ' if vuln.description else ''}Runs code as {privilege}. {network}"
            fixes = (
                Fix(
                    f"vuln:{target.id}:{service.port}:{vuln.id}",
                    "patch",
                    vuln.fix or f"Patch {vuln.name} on {endpoint}",
                    endpoint,
                ),
                segment,
            )
        elif way.kind == "auth-bypass":
            technique = CATALOGUE["auth-bypass"]
            title = f"Bypass authentication on {endpoint} ({service.name}) with {vuln.name}"
            detail = f"{vuln.description + ' ' if vuln.description else ''}No credential is needed. {network}"
            fixes = (
                Fix(
                    f"vuln:{target.id}:{service.port}:{vuln.id}",
                    "patch",
                    vuln.fix or f"Patch {vuln.name} on {endpoint}",
                    endpoint,
                ),
                segment,
            )
        elif way.kind == "no-auth":
            technique = CATALOGUE["no-auth"]
            title = f"Use the unauthenticated {service.name} service on {endpoint}"
            detail = f"The service requires no authentication (CWE-306). {network}"
            fixes = (
                Fix(
                    f"auth:{endpoint}:authenticate",
                    "hardening",
                    f"Require authentication for {service.name} on {endpoint}",
                    endpoint,
                ),
                segment,
            )
        elif way.kind == "default-credentials":
            technique = CATALOGUE["default-credentials"]
            title = f"Log in to {endpoint} ({service.name}) with default credentials"
            detail = f"The service still accepts its vendor default account. {network}"
            fixes = (
                Fix(
                    f"auth:{endpoint}:default-credentials",
                    "hardening",
                    f"Replace the default credentials of {service.name} on {endpoint}",
                    endpoint,
                ),
                segment,
            )
        elif way.kind == "stolen-credential":
            technique = CATALOGUE["stolen-credential"]
            title = f"Log in to {endpoint} ({service.name}) with {names} from {node.host}"
            detail = (
                f"Secret {names} ({kinds}) is stored on {node.host}, "
                f"readable with {node.privilege} privilege. {network}"
            )
            fixes = tuple(
                Fix(
                    f"secret:{secret.ref}",
                    "secret",
                    f"Remove or scope down secret '{secret.id}' on {secret.host} (it grants access to {endpoint})",
                    secret.host,
                )
                for secret in way.secrets
            ) + (segment,)
        else:  # brute-force
            technique = CATALOGUE["brute-force"]
            title = f"Guess a password on {endpoint} ({service.name})"
            detail = f"Password login with neither account lockout nor MFA. {network}"
            fixes = (
                Fix(
                    f"auth:{endpoint}:lockout",
                    "hardening",
                    f"Enable account lockout and MFA on {service.name} at {endpoint}",
                    endpoint,
                ),
                segment,
            )

        if asset is not None:
            title = f"Read {asset.label} from {endpoint} ({service.name}) {how}"
        elif way.kind != "exploit":
            title = f"Run code on {target.id} through {service.name} ({endpoint}) {how}"
            detail += f" Gains {privilege} privilege."

        mitre = mitre_lookup(vuln.mitre) if vuln is not None and vuln.mitre else technique.mitre
        if way.kind == "stolen-credential":
            mitre = credential_mitre(service.port, way.secrets[0].kind) + (
                (T1552_001,) if node.host is not None else ()
            )
        return Step(
            node.key,
            target_node.key,
            way.kind,
            title,
            detail,
            way.likelihood,
            mitre,
            via=(target.id, service.port),
            rule=decision.rule_id,
            vuln=vuln.id if vuln is not None else None,
            secrets=tuple(secret.ref for secret in way.secrets),
            fixes=fixes,
        )

    def _local_steps(self, node: Node) -> Iterator[Step]:
        host = self.model.hosts[node.host]
        rank = PRIVILEGE_RANK[node.privilege or "user"]
        if rank < PRIVILEGE_RANK["root"]:
            for vuln_id in host.local_vulns:
                vuln = self.model.vulns[vuln_id]
                technique = CATALOGUE["privesc"]
                yield Step(
                    node.key,
                    self.foothold(host.id, "root").key,
                    "privesc",
                    f"Escalate to root on {host.id} via {vuln.name}",
                    f"{vuln.description + ' ' if vuln.description else ''}Turns a {node.privilege} session into root.",
                    vuln.likelihood or technique.likelihood,
                    mitre_lookup(vuln.mitre) or technique.mitre,
                    vuln=vuln.id,
                    fixes=(
                        Fix(
                            f"vuln:{host.id}:local:{vuln.id}",
                            "patch",
                            vuln.fix or f"Fix {vuln.name} on {host.id}",
                            host.id,
                        ),
                    ),
                )
        for asset in self.model.assets:
            if asset.host != host.id:
                continue
            if asset.port is not None:
                service = host.service(asset.port)
                needed = asset.privilege or (service.runs_as if service else "root")
            else:
                needed = asset.privilege or "root"
            if rank >= PRIVILEGE_RANK[needed]:
                yield Step(
                    node.key,
                    asset_key(asset.id),
                    "local-access",
                    f"Read {asset.label} from {host.id} as {node.privilege}",
                    f"The asset lives on {host.id}; {needed} privilege is enough to read it.",
                    CATALOGUE["local-access"].likelihood,
                    CATALOGUE["local-access"].mitre,
                )


def build_graph(model: NetworkModel) -> AttackGraph:
    """Generate every step the model allows, starting from the attacker entry points."""
    graph = AttackGraph(model, {}, [], {}, {})
    builder = _StepBuilder(model, graph)
    queue: deque = deque(builder.entry_nodes())
    expanded = set()
    while queue:
        node = queue.popleft()
        if node.key in expanded:
            continue
        expanded.add(node.key)
        for step in builder.steps(node):
            graph.add(step)
            if step.target_key not in expanded:
                queue.append(graph.nodes[step.target_key])
    return graph
