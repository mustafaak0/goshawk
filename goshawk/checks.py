"""Static checks of the model itself: segmentation mistakes and hygiene problems.

The attack paths answer "how bad is it"; these findings answer "what is obviously wrong",
even when it does not lie on a path - an SSH port open to the internet behind a strong
password, a flat segment where every workstation can reach the domain controller's admin
shares, a database reachable from the office LAN because of a forgotten rule.
"""

from __future__ import annotations

from dataclasses import dataclass

from .firewall import Firewall
from .graph import AttackGraph
from .model import SENSITIVE_PORTS, Host, NetworkModel, Service

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SEVERITIES = ("info", "low", "medium", "high", "critical")


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str
    message: str
    host: str | None = None
    port: int | None = None
    detail: str = ""
    advice: str = ""


def _guessable(service: Service) -> bool:
    return service.auth_method == "password" and service.lockout is False and not service.mfa


def _pivot_targets(host: Host, hosts) -> tuple[list[str], list[str]]:
    """Where the secrets a normal user can read on ``host`` lead: code execution vs. data access only."""
    exec_targets: list[str] = []
    data_targets: list[str] = []
    for secret in host.secrets:
        if secret.privilege != "user":
            continue
        for grant in secret.grants:
            if grant.host == host.id:
                continue
            target = hosts.get(grant.host)
            if target is None:
                continue
            endpoint = f"{grant.host}:{grant.port or '*'} ({secret.id})"
            service = target.service(grant.port) if grant.port is not None else None
            gives_exec = (
                service is not None
                and service.remote_exec
                and (grant.privilege is None or _rank(grant.privilege) >= _rank(service.exec_as))
            )
            (exec_targets if gives_exec else data_targets).append(endpoint)
    return exec_targets, data_targets


def _rank(privilege: str) -> int:
    return {"user": 1, "root": 2}[privilege]


def _pairs(count: int) -> str:
    return f"{count} host/port pair" + ("" if count == 1 else "s")


def run_checks(model: NetworkModel, graph: AttackGraph) -> list[Finding]:
    """Run every check and return the findings, most severe first."""
    firewall = Firewall(model)
    findings: list[Finding] = []
    seen = set()

    def add(finding: Finding) -> None:
        marker = (finding.code, finding.host, finding.port, finding.message)
        if marker not in seen:
            seen.add(marker)
            findings.append(finding)

    # -- what each attacker entry can reach directly ------------------------------------------
    for attacker in model.attackers:
        if attacker.host is not None:
            continue
        external = model.zones[attacker.zone].trust == 0
        for host in model.hosts.values():
            for service in host.services:
                decision = firewall.decide(None, attacker.zone, host.id, service.port, service.proto)
                if not decision.allowed:
                    continue
                endpoint = f"{host.id}:{service.port}"
                route = f"{attacker.zone} -> {endpoint} ({service.proto}) is {decision.reason}."
                sensitive = SENSITIVE_PORTS.get(service.port)
                if sensitive:
                    add(
                        Finding(
                            "exposed-admin-port",
                            "high",
                            f"{service.name} on {endpoint} is reachable from {attacker.label}",
                            host.id,
                            service.port,
                            route,
                            "Do not expose management protocols to untrusted zones; "
                            "put them behind a VPN or a bastion host.",
                        )
                    )
                elif external and host.zone != attacker.zone:
                    add(
                        Finding(
                            "internet-exposed-service",
                            "low",
                            f"{service.name} on {endpoint} ({model.zones[host.zone].label}) "
                            f"is reachable from {attacker.label}",
                            host.id,
                            service.port,
                            route,
                            "Make sure the service belongs in the DMZ and is hardened, patched and monitored.",
                        )
                    )
                for vuln_id in service.vulns:
                    vuln = model.vulns[vuln_id]
                    add(
                        Finding(
                            "vulnerable-service-exposed",
                            "high",
                            f"{vuln.name} can be exploited from {attacker.label} on {endpoint}",
                            host.id,
                            service.port,
                            vuln.description or f"Vulnerability {vuln.id} is referenced by the service.",
                            vuln.fix or "Patch the service or remove the exposure.",
                        )
                    )

    # -- service hygiene ------------------------------------------------------------------------
    for host in model.hosts.values():
        for service in host.services:
            endpoint = f"{host.id}:{service.port}"
            if service.auth_method == "unknown":
                add(
                    Finding(
                        "auth-unspecified",
                        "info",
                        f"Authentication of {service.name} on {endpoint} is not modelled",
                        host.id,
                        service.port,
                        "Without an 'auth' section the service is neither assumed open nor guessable.",
                        "Declare 'auth' so stolen-credential and brute-force steps can be evaluated.",
                    )
                )
            if _guessable(service):
                add(
                    Finding(
                        "guessable-passwords",
                        "medium",
                        f"Passwords of {service.name} on {endpoint} can be guessed (no lockout, no MFA)",
                        host.id,
                        service.port,
                        "Password authentication with lockout disabled and MFA off.",
                        "Enforce account lockout and MFA, and rate-limit logins.",
                    )
                )
            if service.default_creds:
                add(
                    Finding(
                        "default-credentials",
                        "high",
                        f"{service.name} on {endpoint} still accepts default credentials",
                        host.id,
                        service.port,
                        "Vendor default accounts were never changed.",
                        "Change or disable default accounts and scan for them regularly.",
                    )
                )
            if service.auth_method in ("none", "anonymous"):
                if service.remote_exec:
                    add(
                        Finding(
                            "unauthenticated-remote-exec",
                            "critical",
                            f"{service.name} on {endpoint} runs code for anyone without authentication",
                            host.id,
                            service.port,
                            "Whoever reaches the port gets code execution; no credential is needed at all.",
                            "Disable the service, put authentication in front of it "
                            "and restrict who can reach the port.",
                        )
                    )
                elif model.zones[host.zone].trust >= 2:
                    add(
                        Finding(
                            "unauthenticated-service",
                            "medium",
                            f"{service.name} on {endpoint} requires no authentication",
                            host.id,
                            service.port,
                            "The host sits in a trusted zone, "
                            "so the missing authentication was probably never intended.",
                            "Enable authentication on the service.",
                        )
                    )
            if service.runs_as == "root":
                add(
                    Finding(
                        "service-runs-as-root",
                        "low",
                        f"{service.name} on {endpoint} runs as root",
                        host.id,
                        service.port,
                        "Exploiting the service gives administrator privileges immediately.",
                        "Run the service under a dedicated unprivileged account.",
                    )
                )

        # -- credentials stored on the host ------------------------------------------------------
        exec_targets, data_targets = _pivot_targets(host, model.hosts)
        if exec_targets or data_targets:
            if exec_targets:
                detail = f"{', '.join(exec_targets)} gives code execution"
                if data_targets:
                    detail += f"; {', '.join(data_targets)} gives data access only"
                add(
                    Finding(
                        "credential-pivot",
                        "high",
                        f"Credentials on {host.id} are readable by any user and give code execution elsewhere",
                        host.id,
                        None,
                        detail,
                        "Keep privileged credentials off this host, scope them to a single target and rotate them.",
                    )
                )
            else:
                add(
                    Finding(
                        "credential-pivot",
                        "low",
                        f"Credentials on {host.id} are readable by any user and open data on other hosts",
                        host.id,
                        None,
                        ", ".join(data_targets),
                        "Store credentials only at root privilege, scope them to a single target and rotate them.",
                    )
                )

        # -- what a phished user gets ------------------------------------------------------------
        if host.entry_vectors:
            loot = []
            for secret in host.secrets:
                if secret.privilege == "user":
                    loot.append(f"secret '{secret.id}'")
            for asset in model.assets:
                if asset.host == host.id:
                    service = host.service(asset.port) if asset.port is not None else None
                    needed = asset.privilege or (service.runs_as if service else "root")
                    if needed == "user":
                        loot.append(f"asset '{asset.id}'")
            if loot:
                add(
                    Finding(
                        "entry-vector-exposure",
                        "medium",
                        f"A phished user on {host.id} directly obtains {', '.join(loot)}",
                        host.id,
                        None,
                        f"Entry vectors: {', '.join(host.entry_vectors)}.",
                        "Keep privileged credentials and sensitive data off workstations that users read mail on.",
                    )
                )

    # -- assets served without authentication -------------------------------------------------
    for asset in model.assets:
        if asset.port is None:
            continue
        service = model.hosts[asset.host].service(asset.port)
        if service is not None and service.auth_method in ("none", "anonymous"):
            add(
                Finding(
                    "asset-without-auth",
                    "critical",
                    f"Asset '{asset.label}' on {asset.host}:{asset.port} is served without authentication",
                    asset.host,
                    asset.port,
                    "Whoever reaches the port can read the asset.",
                    "Put authentication in front of the asset and restrict network access to it.",
                )
            )

    # -- flat segments ---------------------------------------------------------------------------
    for zone in model.zones.values():
        members = [host for host in model.hosts.values() if host.zone == zone.id]
        pairs = []
        reasons = {}
        for source in members:
            for target in members:
                if source.id == target.id:
                    continue
                for service in target.services:
                    decision = firewall.decide(source.id, zone.id, target.id, service.port, service.proto)
                    if service.remote_exec and decision.allowed:
                        pairs.append(f"{source.id} -> {target.id}:{service.port}")
                        reasons.setdefault(pairs[-1], decision.reason)
        if pairs:
            add(
                Finding(
                    "flat-segment",
                    "medium",
                    f"Hosts inside '{zone.id}' can reach each other's remote-execution services ({_pairs(len(pairs))})",
                    None,
                    None,
                    f"For example {pairs[0]} is {reasons[pairs[0]]}.",
                    "Segment the zone with host firewalls or micro-segmentation; "
                    "only admin hosts should reach remote-execution ports.",
                )
            )

    # -- unrestricted rules --------------------------------------------------------------------
    for rule in model.rules:
        if rule.action == "allow" and rule.ports is None:
            sources = ", ".join(rule.sources)
            destinations = ", ".join(rule.destinations)
            add(
                Finding(
                    "unrestricted-rule",
                    "low",
                    f"Rule '{rule.id or 'unnamed'}' allows every port from {sources} to {destinations}",
                    None,
                    None,
                    rule.note or "No 'port' is given, so the rule matches any service.",
                    "Narrow the rule to the ports the source really needs.",
                )
            )

    findings.sort(
        key=lambda finding: (-SEVERITY_ORDER[finding.severity], finding.code, finding.host or "", finding.port or 0)
    )
    return findings
