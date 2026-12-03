"""The network model: zones, hosts, services, credentials, firewall rules, assets and attackers.

A model is a JSON document (the format is documented in ``docs/model-format.md``).
:func:`load_model` parses and validates it and collects *every* problem it finds instead of
stopping at the first one, so a typo in the last rule does not cost a second round trip.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .techniques import ENTRY_VECTORS, VULN_TYPES

ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
PRIVILEGES = ("user", "root")
AUTH_METHODS = ("none", "anonymous", "password", "key", "ntlm", "kerberos", "certificate", "token", "unknown")
SECRET_KINDS = ("password", "key", "hash", "token", "certificate")
PROTOCOLS = ("tcp", "udp", "icmp")
ACTIONS = ("allow", "deny")
POLICIES = ("allow", "deny")

# Ports whose exposure to an untrusted zone is almost always a mistake.
SENSITIVE_PORTS = {
    22: "ssh",
    23: "telnet",
    135: "rpc",
    139: "netbios",
    445: "smb",
    1433: "mssql",
    2375: "docker-api",
    3306: "mysql",
    3389: "rdp",
    5432: "postgres",
    5900: "vnc",
    5985: "winrm",
    5986: "winrm",
    6379: "redis",
    9200: "elasticsearch",
    27017: "mongodb",
}


class ModelError(ValueError):
    """The model could not be loaded; ``errors`` lists every problem that was found."""

    def __init__(self, errors: Sequence[str], origin: str = "") -> None:
        self.errors = list(errors)
        self.origin = origin
        prefix = f"{origin}: " if origin else ""
        super().__init__(prefix + "\n".join(self.errors))


@dataclass(frozen=True)
class Zone:
    id: str
    label: str
    trust: int


@dataclass(frozen=True)
class Service:
    """A process listening on a host. Everything about how it can be abused lives here."""

    name: str
    port: int
    proto: str = "tcp"
    auth_method: str = "unknown"
    lockout: bool | None = None  # None: not modelled, so online guessing is not assumed
    mfa: bool = False
    default_creds: bool = False
    remote_exec: bool = False  # a valid credential lets the attacker run code through the service
    runs_as: str = "user"  # privilege of the service account (what an exploit gives)
    exec_as: str = "user"  # privilege a valid login gives when ``remote_exec`` is set
    vulns: tuple[str, ...] = ()


@dataclass(frozen=True)
class Grant:
    """What a secret is good for: a host, optionally narrowed to one service port."""

    host: str
    port: int | None = None
    privilege: str | None = None


@dataclass(frozen=True)
class Secret:
    """Credential material stored on a host, readable by whoever holds ``privilege`` on it."""

    id: str
    host: str
    kind: str = "password"
    privilege: str = "user"
    grants: tuple[Grant, ...] = ()
    note: str = ""

    @property
    def ref(self) -> str:
        return f"{self.host}/{self.id}"


@dataclass(frozen=True)
class Vuln:
    """A weakness. ``rce`` and ``auth-bypass`` are referenced by services, ``privesc`` by hosts."""

    id: str
    type: str
    name: str
    likelihood: float | None = None
    mitre: str | None = None
    fix: str = ""
    description: str = ""


@dataclass(frozen=True)
class Host:
    id: str
    zone: str
    ip: str = ""
    os: str = ""
    label: str = ""
    criticality: int = 3
    services: tuple[Service, ...] = ()
    secrets: tuple[Secret, ...] = ()
    local_vulns: tuple[str, ...] = ()
    entry_vectors: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()

    def service(self, port: int) -> Service | None:
        for service in self.services:
            if service.port == port:
                return service
        return None


@dataclass(frozen=True)
class Asset:
    """Something worth protecting. With ``port`` it is served by that service, otherwise it lives on disk."""

    id: str
    host: str
    port: int | None = None
    privilege: str | None = None
    impact: int = 3
    label: str = ""
    description: str = ""


@dataclass(frozen=True)
class Attacker:
    """An entry point: either a network position (``zone``) or a host that is already owned (``host``)."""

    id: str
    label: str
    zone: str | None = None
    host: str | None = None
    privilege: str = "user"


PortRange = tuple[int, int]


@dataclass(frozen=True)
class Rule:
    """A firewall rule. The first rule that matches a flow decides; selectors are zone or host ids."""

    id: str
    sources: tuple[str, ...]
    destinations: tuple[str, ...]
    action: str = "allow"
    ports: tuple[PortRange, ...] | None = None  # None: any port
    proto: str | None = None
    note: str = ""


@dataclass(frozen=True)
class Policy:
    default: str = "deny"  # traffic between different zones that no rule matches
    intra_zone: str = "allow"  # traffic between two hosts of the same zone that no rule matches


@dataclass
class NetworkModel:
    name: str
    zones: dict[str, Zone]
    hosts: dict[str, Host]
    assets: tuple[Asset, ...]
    rules: tuple[Rule, ...]
    vulns: dict[str, Vuln]
    attackers: tuple[Attacker, ...]
    policy: Policy
    description: str = ""
    source: str = ""
    warnings: list[str] = field(default_factory=list)


class _Invalid(Exception):
    def __init__(self, path: str, message: str) -> None:
        super().__init__(message)
        self.path = path
        self.message = message


def _fail(path: str, message: str) -> None:
    raise _Invalid(path, message)


def _mapping(value: Any, path: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        _fail(path, "must be an object")
    return value


def _list(value: Any, path: str) -> list[Any]:
    if not isinstance(value, list):
        _fail(path, "must be an array")
    return value


_REQUIRED = object()  # sentinel: the field must be present


def _text(value: Any, path: str, default: Any = _REQUIRED) -> Any:
    if value is None:
        if default is _REQUIRED:
            _fail(path, "is required")
        return default
    if not isinstance(value, str) or not value.strip():
        _fail(path, "must be a non-empty string")
    return value.strip()


def _identifier(value: Any, path: str) -> str:
    text = _text(value, path)
    if not ID_PATTERN.match(text):
        _fail(path, "must start with a letter or digit and use only letters, digits, '-', '_' and '.' (max 64)")
    return text


def _integer(value: Any, path: str, low: int, high: int, default: Any = _REQUIRED) -> Any:
    if value is None:
        if default is _REQUIRED:
            _fail(path, "is required")
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        _fail(path, "must be an integer")
    if not low <= value <= high:
        _fail(path, f"must be between {low} and {high}")
    return value


def _number(value: Any, path: str, low: float, high: float) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        _fail(path, "must be a number")
    if not low <= value <= high:
        _fail(path, f"must be between {low} and {high}")
    return float(value)


def _boolean(value: Any, path: str, default: bool | None = None) -> bool | None:
    if value is None:
        return default
    if not isinstance(value, bool):
        _fail(path, "must be true or false")
    return value


def _choice(value: Any, path: str, choices: Sequence[str], default: Any = _REQUIRED) -> Any:
    if value is None:
        if default is _REQUIRED:
            _fail(path, "is required")
        return default
    text = _text(value, path).lower()
    if text not in choices:
        _fail(path, f"must be one of: {', '.join(choices)}")
    return text


def _port_spec(value: Any, path: str) -> tuple[PortRange, ...] | None:
    """Accepts 443, [80, 443] and {"from": 8000, "to": 8080} (also inside the list)."""

    def one(item: Any, where: str) -> PortRange:
        if isinstance(item, dict):
            start = _integer(item.get("from", item.get("min")), f"{where}.from", 1, 65535)
            end = _integer(item.get("to", item.get("max")), f"{where}.to", 1, 65535)
            if start > end:
                _fail(where, "the range start must not be greater than its end")
            return (start, end)
        port = _integer(item, where, 1, 65535)
        return (port, port)

    if value is None:
        return None
    if isinstance(value, (list, tuple)):
        ranges = tuple(one(item, f"{path}[{index}]") for index, item in enumerate(value))
        if not ranges:
            _fail(path, "must list at least one port")
        return ranges
    return (one(value, path),)


def _selectors(value: Any, path: str) -> tuple[str, ...]:
    items = value if isinstance(value, list) else [value]
    selectors = tuple(
        item if isinstance(item, str) and item == "*" else _identifier(item, f"{path}[{index}]")
        for index, item in enumerate(items)
    )
    if not selectors:
        _fail(path, "must list at least one zone, host or '*'")
    return selectors


class _Loader:
    def __init__(self, origin: str) -> None:
        self.origin = origin
        self.errors: list[str] = []
        self.warnings: list[str] = []
        self._ids: dict[str, dict[str, str]] = {}

    # -- helpers ---------------------------------------------------------------------------

    def _register(self, kind: str, identifier: str, path: str) -> None:
        # Zones and hosts share one namespace: firewall rules refer to either by bare id.
        namespace = ("zone", "host") if kind in ("zone", "host") else (kind,)
        for other in namespace:
            seen = self._ids.setdefault(other, {})
            if identifier in seen:
                _fail(path, f"duplicates the {other} '{identifier}' defined at {seen[identifier]}")
        self._ids[kind][identifier] = path

    def _each(self, items: Any, path: str, parse: Callable[[Any, str], Any]) -> list[Any]:
        """Parse every element of a list, recording problems instead of aborting at the first one."""
        try:
            listed = _list(items, path)
        except _Invalid as exc:
            self.errors.append(f"{exc.path} {exc.message}")
            return []
        results = []
        for index, item in enumerate(listed):
            try:
                results.append(parse(item, f"{path}[{index}]"))
            except _Invalid as exc:
                self.errors.append(f"{exc.path} {exc.message}")
        return results

    def _where(self, kind: str, identifier: str) -> str:
        """A readable location such as ``hosts[web01]`` for the cross-reference checks."""

        return {
            "host": lambda: f"hosts[{identifier}]",
            "zone": lambda: f"zones[{identifier}]",
            "vuln": lambda: f"vulns[{identifier}]",
            "asset": lambda: f"assets[{identifier}]",
            "attacker": lambda: f"attackers[{identifier}]",
            "rule": lambda: f"rules[{identifier}]",
            "secret": lambda: f"hosts[{identifier.split('/', 1)[0]}].secrets[{identifier.split('/', 1)[1]}]",
        }[kind]()

    def _problem(self, kind: str, identifier: str, suffix: str, message: str) -> None:
        self.errors.append(f"{self._where(kind, identifier)}{suffix} {message}")

    # -- sections ----------------------------------------------------------------------------

    def load(self, data: Any) -> NetworkModel:
        data = _mapping(data, "model")
        known = {"name", "description", "policy", "zones", "vulns", "hosts", "assets", "rules", "attackers"}
        for key in data:
            if key not in known:
                self.warnings.append(f"unknown top-level key '{key}' is ignored")

        def guarded(parse: Callable[[], Any], fallback: Any) -> Any:
            """Parse a top-level field, recording a problem instead of aborting the whole load."""
            try:
                return parse()
            except _Invalid as exc:
                self.errors.append(f"{exc.path} {exc.message}")
                return fallback

        name = guarded(lambda: _text(data.get("name"), "name", default="unnamed model"), "unnamed model")
        description = guarded(lambda: _text(data.get("description"), "description", default=""), "")
        policy = guarded(lambda: self._policy(data.get("policy")), Policy())
        zones = guarded(lambda: {zone.id: zone for zone in self._each(data.get("zones", []), "zones", self._zone)}, {})
        if not zones:
            self.errors.append("zones must define at least one zone")
        vulns = guarded(lambda: {vuln.id: vuln for vuln in self._vuln_items(data.get("vulns", {}))}, {})
        hosts = {host.id: host for host in self._each(data.get("hosts", []), "hosts", self._host)}
        assets = tuple(self._each(data.get("assets", []), "assets", self._asset))
        rules = tuple(self._each(data.get("rules", []), "rules", self._rule))
        attackers = self._attackers(data.get("attackers"), zones, hosts)
        self._cross_check(zones, vulns, hosts, assets, rules, attackers)
        return NetworkModel(
            name=name,
            zones=zones,
            hosts=hosts,
            assets=assets,
            rules=rules,
            vulns=vulns,
            attackers=attackers,
            policy=policy,
            description=description,
            warnings=list(self.warnings),
        )

    def _policy(self, value: Any) -> Policy:
        data = _mapping(value if value is not None else {}, "policy")
        defaults = Policy()
        values: dict[str, str] = {}
        for key in ("default", "intra_zone"):
            try:
                values[key] = _choice(data.get(key), f"policy.{key}", POLICIES, default=getattr(defaults, key))
            except _Invalid as exc:
                self.errors.append(f"{exc.path} {exc.message}")
                values[key] = getattr(defaults, key)
        return Policy(**values)

    def _zone(self, value: Any, path: str) -> Zone:
        data = _mapping(value, path)
        zone_id = _identifier(data.get("id"), f"{path}.id")
        self._register("zone", zone_id, f"{path}.id")
        return Zone(
            id=zone_id,
            label=_text(data.get("label"), f"{path}.label", default=zone_id),
            trust=_integer(data.get("trust"), f"{path}.trust", 0, 5, default=0),
        )

    def _vuln_items(self, value: Any) -> list[Vuln]:
        if not isinstance(value, dict):
            self.errors.append("vulns must be an object keyed by vulnerability id")
            return []
        results = []
        for key, item in value.items():
            try:
                vuln_id = _identifier(key, f"vulns[{key}]")
                self._register("vuln", vuln_id, f"vulns[{key}]")
                results.append(self._vuln(item, f"vulns[{key}]", vuln_id))
            except _Invalid as exc:
                self.errors.append(f"{exc.path} {exc.message}")
        return results

    def _vuln(self, value: Any, path: str, vuln_id: str) -> Vuln:
        data = _mapping(value, path)
        return Vuln(
            id=vuln_id,
            type=_choice(data.get("type"), f"{path}.type", VULN_TYPES),
            name=_text(data.get("name"), f"{path}.name", default=vuln_id),
            likelihood=_number(data.get("likelihood"), f"{path}.likelihood", 0.01, 1.0),
            mitre=_text(data.get("mitre"), f"{path}.mitre", default=None),
            fix=_text(data.get("fix"), f"{path}.fix", default=""),
            description=_text(data.get("description"), f"{path}.description", default=""),
        )

    def _host(self, value: Any, path: str) -> Host:
        data = _mapping(value, path)
        host_id = _identifier(data.get("id"), f"{path}.id")
        self._register("host", host_id, f"{path}.id")
        services = tuple(self._each(data.get("services", []), f"{path}.services", self._service))
        secrets = tuple(
            self._each(
                data.get("secrets", []), f"{path}.secrets", lambda item, where: self._secret(item, where, host_id)
            )
        )
        local_vulns = tuple(self._each(data.get("local_vulns", []), f"{path}.local_vulns", _identifier))
        entry_vectors = tuple(
            self._each(
                data.get("entry_vectors", []),
                f"{path}.entry_vectors",
                lambda item, where: _choice(item, where, ENTRY_VECTORS),
            )
        )
        tags = tuple(self._each(data.get("tags", []), f"{path}.tags", lambda item, where: _text(item, where)))
        return Host(
            id=host_id,
            zone=_identifier(data.get("zone"), f"{path}.zone"),
            ip=_text(data.get("ip"), f"{path}.ip", default=""),
            os=_text(data.get("os"), f"{path}.os", default=""),
            label=_text(data.get("label"), f"{path}.label", default=""),
            criticality=_integer(data.get("criticality"), f"{path}.criticality", 1, 5, default=3),
            services=services,
            secrets=secrets,
            local_vulns=local_vulns,
            entry_vectors=entry_vectors,
            tags=tags,
        )

    def _service(self, value: Any, path: str) -> Service:
        data = _mapping(value, path)
        port = _integer(data.get("port"), f"{path}.port", 1, 65535)
        proto = _choice(data.get("proto"), f"{path}.proto", PROTOCOLS, default="tcp")
        auth = data.get("auth")
        if isinstance(auth, str):  # shorthand: "auth": "none"
            auth = {"method": auth}
        auth = _mapping(auth if auth is not None else {}, f"{path}.auth")
        vulns = tuple(self._each(data.get("vulns", []), f"{path}.vulns", _identifier))
        return Service(
            name=_text(data.get("name"), f"{path}.name", default=f"port-{port}"),
            port=port,
            proto=proto,
            auth_method=_choice(auth.get("method"), f"{path}.auth.method", AUTH_METHODS, default="unknown"),
            lockout=_boolean(auth.get("lockout"), f"{path}.auth.lockout", default=None),
            mfa=_boolean(auth.get("mfa"), f"{path}.auth.mfa", default=False),
            default_creds=_boolean(data.get("default_creds"), f"{path}.default_creds", default=False),
            remote_exec=_boolean(data.get("remote_exec"), f"{path}.remote_exec", default=False),
            runs_as=_choice(data.get("runs_as"), f"{path}.runs_as", PRIVILEGES, default="user"),
            exec_as=_choice(data.get("exec_as"), f"{path}.exec_as", PRIVILEGES, default="user"),
            vulns=vulns,
        )

    def _secret(self, value: Any, path: str, host_id: str) -> Secret:
        data = _mapping(value, path)
        secret_id = _identifier(data.get("id"), f"{path}.id")
        self._register("secret", f"{host_id}/{secret_id}", f"{path}.id")
        grants = tuple(self._each(data.get("grants", []), f"{path}.grants", self._grant))
        if not grants:
            _fail(f"{path}.grants", "a secret needs at least one grant")
        return Secret(
            id=secret_id,
            host=host_id,
            kind=_choice(data.get("kind"), f"{path}.kind", SECRET_KINDS, default="password"),
            privilege=_choice(data.get("privilege"), f"{path}.privilege", PRIVILEGES, default="user"),
            grants=grants,
            note=_text(data.get("note"), f"{path}.note", default=""),
        )

    def _grant(self, value: Any, path: str) -> Grant:
        data = _mapping(value, path)
        return Grant(
            host=_identifier(data.get("host"), f"{path}.host"),
            port=_integer(data.get("port"), f"{path}.port", 1, 65535, default=None),
            privilege=_choice(data.get("privilege"), f"{path}.privilege", PRIVILEGES, default=None),
        )

    def _asset(self, value: Any, path: str) -> Asset:
        data = _mapping(value, path)
        asset_id = _identifier(data.get("id"), f"{path}.id")
        self._register("asset", asset_id, f"{path}.id")
        return Asset(
            id=asset_id,
            host=_identifier(data.get("host"), f"{path}.host"),
            port=_integer(data.get("port"), f"{path}.port", 1, 65535, default=None),
            privilege=_choice(data.get("privilege"), f"{path}.privilege", PRIVILEGES, default=None),
            impact=_integer(data.get("impact"), f"{path}.impact", 1, 5, default=3),
            label=_text(data.get("label"), f"{path}.label", default=asset_id),
            description=_text(data.get("description"), f"{path}.description", default=""),
        )

    def _rule(self, value: Any, path: str) -> Rule:
        data = _mapping(value, path)
        rule_id = _text(data.get("id"), f"{path}.id", default="")
        if rule_id:
            self._register("rule", rule_id, f"{path}.id")
        return Rule(
            id=rule_id,
            sources=_selectors(data.get("from"), f"{path}.from"),
            destinations=_selectors(data.get("to"), f"{path}.to"),
            action=_choice(data.get("action"), f"{path}.action", ACTIONS, default="allow"),
            ports=_port_spec(data.get("port"), f"{path}.port"),
            proto=_choice(data.get("proto"), f"{path}.proto", PROTOCOLS, default=None),
            note=_text(data.get("note"), f"{path}.note", default=""),
        )

    def _attackers(self, value: Any, zones: dict[str, Zone], hosts: dict[str, Host]) -> tuple[Attacker, ...]:
        if value is None:
            return self._default_attackers(zones)
        return tuple(self._each(value, "attackers", self._attacker))

    def _default_attackers(self, zones: dict[str, Zone]) -> tuple[Attacker, ...]:
        """Without an ``attackers`` section the attacker sits in the internet, or the least trusted zone."""
        if not zones:
            return ()
        zone_id = "internet" if "internet" in zones else min(zones.values(), key=lambda zone: zone.trust).id
        return (Attacker(id="external", label="External attacker", zone=zone_id),)

    def _attacker(self, value: Any, path: str) -> Attacker:
        data = _mapping(value, path)
        attacker_id = _identifier(data.get("id"), f"{path}.id")
        self._register("attacker", attacker_id, f"{path}.id")
        zone = _identifier(data.get("zone"), f"{path}.zone") if data.get("zone") is not None else None
        host = _identifier(data.get("host"), f"{path}.host") if data.get("host") is not None else None
        if (zone is None) == (host is None):
            _fail(path, "needs exactly one of 'zone' (network position) or 'host' (already compromised host)")
        return Attacker(
            id=attacker_id,
            label=_text(data.get("label"), f"{path}.label", default=attacker_id),
            zone=zone,
            host=host,
            privilege=_choice(data.get("privilege"), f"{path}.privilege", PRIVILEGES, default="user"),
        )

    # -- references between sections ---------------------------------------------------------

    def _cross_check(self, zones, vulns, hosts, assets, rules, attackers) -> None:
        for host in hosts.values():
            if host.zone not in zones:
                self._problem("host", host.id, ".zone", f"refers to unknown zone '{host.zone}'")
            seen_ports = set()
            for service in host.services:
                endpoint = f":{service.port}/{service.proto}"
                if endpoint in seen_ports:
                    self._problem(
                        "host",
                        host.id,
                        f".services[{service.name}]",
                        f"port {service.port} is already used by another service of this host",
                    )
                seen_ports.add(endpoint)
                for vuln_id in service.vulns:
                    vuln = vulns.get(vuln_id)
                    if vuln is None:
                        self._problem(
                            "host",
                            host.id,
                            f".services[{service.name}].vulns",
                            f"refers to unknown vulnerability '{vuln_id}'",
                        )
                    elif vuln.type == "privesc":
                        self._problem(
                            "host",
                            host.id,
                            f".services[{service.name}].vulns",
                            f"references '{vuln_id}', which is a privilege-escalation vulnerability; "
                            f"list it in local_vulns instead",
                        )
                if service.remote_exec and service.auth_method in ("none", "anonymous"):
                    self.warnings.append(
                        f"hosts[{host.id}].services[{service.name}] has remote_exec with no authentication; "
                        f"every host that can reach the port can run code"
                    )
            for vuln_id in host.local_vulns:
                vuln = vulns.get(vuln_id)
                if vuln is None:
                    self._problem("host", host.id, ".local_vulns", f"refers to unknown vulnerability '{vuln_id}'")
                elif vuln.type != "privesc":
                    self._problem(
                        "host",
                        host.id,
                        ".local_vulns",
                        f"references '{vuln_id}', which is a {vuln.type} vulnerability; "
                        f"local_vulns only takes 'privesc'",
                    )
            for secret in host.secrets:
                for grant in secret.grants:
                    if grant.host not in hosts:
                        self._problem(
                            "secret", secret.ref, f".grants[{grant.host}]", f"refers to unknown host '{grant.host}'"
                        )
                    elif grant.port is not None and hosts[grant.host].service(grant.port) is None:
                        self._problem(
                            "secret",
                            secret.ref,
                            f".grants[{grant.host}]",
                            f"host '{grant.host}' has no service on port {grant.port}",
                        )

        for asset in assets:
            if asset.host not in hosts:
                self._problem("asset", asset.id, ".host", f"refers to unknown host '{asset.host}'")
            elif asset.port is not None and hosts[asset.host].service(asset.port) is None:
                self._problem("asset", asset.id, ".port", f"host '{asset.host}' has no service on port {asset.port}")

        for rule in rules:
            known = set(zones) | set(hosts)
            for selector in rule.sources + rule.destinations:
                if selector != "*" and selector not in known:
                    self._problem("rule", rule.id or "?", "", f"refers to unknown zone or host '{selector}'")

        for attacker in attackers:
            if attacker.zone is not None and attacker.zone not in zones:
                self._problem("attacker", attacker.id, ".zone", f"refers to unknown zone '{attacker.zone}'")
            if attacker.host is not None and attacker.host not in hosts:
                self._problem("attacker", attacker.id, ".host", f"refers to unknown host '{attacker.host}'")


def load_model(source: str | Path | dict[str, Any]) -> NetworkModel:
    """Load a model from a JSON file path or from an already parsed dict.

    Raises :class:`ModelError`, whose ``errors`` attribute lists every problem found.
    """
    if isinstance(source, dict):
        data, origin = source, ""
    elif isinstance(source, (str, os.PathLike)):
        path = Path(source)
        try:
            text = path.read_text(encoding="utf-8-sig")
        except OSError as exc:
            raise ModelError([f"cannot read file ({exc.strerror or exc})"], path.as_posix()) from None
        origin = path.as_posix()
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ModelError([f"invalid JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}"], origin) from None
        if not isinstance(data, dict):
            raise ModelError(["the file must contain a JSON object"], origin)
    else:
        raise ModelError(["a model must be given as a JSON object or as a path to a JSON file"])
    loader = _Loader(origin)
    try:
        model = loader.load(data)
    except _Invalid as exc:  # a top-level field (name, policy, ...) that is not parsed through _each
        loader.errors.append(f"{exc.path} {exc.message}")
        raise ModelError(loader.errors, origin) from None
    model.source = origin
    if loader.errors:
        raise ModelError(loader.errors, origin)
    return model
