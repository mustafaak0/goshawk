from __future__ import annotations

import json

import pytest

from goshawk.model import ModelError, load_model

load = load_model


# -- loading the base model ----------------------------------------------------------------------


def test_base_model_loads_with_defaults(tiny):
    model = load(tiny)
    assert model.name == "tiny"
    assert list(model.zones) == ["internet", "dmz", "lan"]
    assert list(model.hosts) == ["web", "db", "ws"]
    assert model.policy.default == "deny"
    assert model.policy.intra_zone == "allow"
    assert model.source == ""
    assert model.warnings == []


def test_service_defaults(tiny):
    service = load(tiny).hosts["db"].services[0]
    assert (service.name, service.port, service.proto) == ("postgres", 5432, "tcp")
    assert service.auth_method == "password"
    assert service.lockout is True
    assert service.mfa is False
    assert service.default_creds is False
    assert service.remote_exec is False
    assert service.runs_as == "user"
    assert service.exec_as == "user"
    assert service.vulns == ()


def test_auth_shorthand_string_is_the_method(tiny):
    service = load(tiny).hosts["web"].services[0]
    assert service.auth_method == "none"


def test_missing_auth_is_unknown_not_open(tiny):
    del tiny["hosts"][1]["services"][0]["auth"]
    service = load(tiny).hosts["db"].services[0]
    assert service.auth_method == "unknown"
    assert service.lockout is None


def test_vulns_are_indexed_by_id(tiny):
    model = load(tiny)
    assert set(model.vulns) == {"CVE-RCE", "CVE-BYPASS", "V-SUDO"}
    assert model.vulns["V-SUDO"].type == "privesc"
    assert model.vulns["CVE-RCE"].likelihood == 0.9
    assert model.vulns["CVE-BYPASS"].likelihood == 0.75
    assert model.vulns["CVE-RCE"].name == "Remote code execution"


def test_host_and_asset_records(tiny):
    model = load(tiny)
    assert model.hosts["web"].zone == "dmz"
    assert model.hosts["web"].service(443).name == "https"
    assert model.hosts["web"].service(22) is None
    assert model.hosts["ws"].entry_vectors == ("phishing",)
    assert [asset.id for asset in model.assets] == ["pii", "crown"]
    assert model.assets[0].port == 5432
    assert model.assets[1].port is None
    assert model.assets[1].privilege is None


def test_unknown_top_level_key_only_warns(tiny):
    tiny["colour"] = "blue"
    model = load(tiny)
    assert model.warnings == ["unknown top-level key 'colour' is ignored"]


# -- default attacker -----------------------------------------------------------------------------


def test_default_attacker_sits_in_the_internet(tiny):
    del tiny["attackers"]
    model = load(tiny)
    assert [(attacker.id, attacker.zone, attacker.host) for attacker in model.attackers] == [
        ("external", "internet", None)
    ]


def test_default_attacker_falls_back_to_least_trusted_zone(tiny):
    del tiny["attackers"]
    tiny["zones"] = [{"id": "lan", "trust": 2}, {"id": "partner", "trust": 1}]
    for host in tiny["hosts"]:
        if host["zone"] == "dmz":
            host["zone"] = "partner"
    tiny["rules"] = []
    assert load(tiny).attackers[0].zone == "partner"


# -- validation collects every problem ---------------------------------------------------------------


def errors_of(data) -> list:
    with pytest.raises(ModelError) as info:
        load_model(data)
    return info.value.errors


SECTIONS = {"name", "description", "policy", "zones", "vulns", "hosts", "assets", "rules", "attackers"}


def test_bad_top_level_fields_are_collected_too(tiny):
    tiny["policy"] = {"default": "maybe", "intra_zone": "perhaps"}
    tiny["zones"] = "everywhere"
    tiny["name"] = 5
    errors = errors_of(tiny)
    assert len(errors) >= 2, errors
    assert any(error.startswith("policy.default") for error in errors), errors
    assert any(error.startswith("policy.intra_zone") for error in errors), errors


def test_file_that_is_not_an_object(tmp_path):
    path = tmp_path / "list.json"
    path.write_text("[1, 2]", encoding="utf-8")
    with pytest.raises(ModelError, match="JSON object"):
        load_model(path)


def test_all_problems_are_reported_at_once(tiny):
    tiny["hosts"][0]["zone"] = "nowhere"
    tiny["hosts"][0]["services"][0]["vulns"] = ["NOPE"]
    tiny["assets"][0]["host"] = "ghost"
    errors = errors_of(tiny)
    assert len(errors) == 3
    assert any("hosts[web].zone" in error and "unknown zone 'nowhere'" in error for error in errors)
    assert any("unknown vulnerability 'NOPE'" in error for error in errors)
    assert any("unknown host 'ghost'" in error for error in errors)


@pytest.mark.parametrize(
    ("mutate", "fragment", "count"),
    [
        # A host that fails to load is also reported wherever it is referenced.
        (lambda d: d["hosts"][0].pop("id"), "hosts[0].id is required", 2),
        (lambda d: d["hosts"][0]["services"][0].pop("port"), "hosts[0].services[0].port is required", 1),
        (lambda d: d["hosts"][0]["services"][0].__setitem__("port", 70000), "must be between 1 and 65535", 1),
        (lambda d: d["hosts"][0]["services"][0].__setitem__("proto", "sctp"), "must be one of", 1),
        (lambda d: d["hosts"][0].__setitem__("entry_vectors", ["trojan"]), "must be one of", 1),
        (lambda d: d["hosts"][0].__setitem__("local_vulns", ["CVE-RCE"]), "local_vulns only takes 'privesc'", 1),
        (lambda d: d["hosts"][0]["services"][0].__setitem__("vulns", ["V-SUDO"]), "list it in local_vulns instead", 1),
        (lambda d: d["hosts"][0]["services"][0].__setitem__("runs_as", "admin"), "must be one of", 1),
        (lambda d: d["hosts"][0]["services"][0].__setitem__("remote_exec", "yes"), "must be true or false", 1),
        (lambda d: d["hosts"][0]["secrets"][0].__setitem__("grants", []), "at least one grant", 1),
        (lambda d: d["hosts"][0]["secrets"][0]["grants"][0].__setitem__("host", "ghost"), "unknown host 'ghost'", 1),
        (lambda d: d["hosts"][0]["secrets"][0]["grants"][0].__setitem__("port", 22), "no service on port 22", 1),
        (lambda d: d["hosts"][0]["secrets"][0].__setitem__("kind", "magic"), "must be one of", 1),
        (lambda d: d["hosts"][0]["secrets"][0].__setitem__("privilege", "admin"), "must be one of", 1),
        # A vuln that fails to load is also reported as a dangling reference.
        (lambda d: d["vulns"]["CVE-RCE"].__setitem__("type", "worm"), "must be one of", 2),
        (lambda d: d["vulns"]["CVE-RCE"].__setitem__("likelihood", 2), "must be between 0.01 and 1", 2),
        (lambda d: d["assets"][0].__setitem__("impact", 9), "must be between 1 and 5", 1),
        (lambda d: d["assets"][0].__setitem__("port", 22), "no service on port 22", 1),
        (lambda d: d["rules"][0].__setitem__("to", "ghost"), "unknown zone or host 'ghost'", 1),
        (lambda d: d["rules"][0].__setitem__("action", "maybe"), "must be one of", 1),
        (lambda d: d["rules"][0].__setitem__("port", {"from": 8080, "to": 80}), "start must not be greater", 1),
        (lambda d: d["rules"][0].__setitem__("port", []), "at least one port", 1),
        (lambda d: d["rules"][0].__setitem__("from", "no-such-zone"), "unknown zone or host 'no-such-zone'", 1),
        (lambda d: d["attackers"][0].__setitem__("host", "web"), "exactly one of", 1),
        (lambda d: d["attackers"][0].pop("zone"), "exactly one of", 1),
        (lambda d: d["attackers"][0].__setitem__("zone", "nowhere"), "unknown zone 'nowhere'", 1),
        (lambda d: d["attackers"].append({"id": "x", "host": "ghost"}), "unknown host 'ghost'", 1),
        (lambda d: d.__setitem__("policy", {"default": "maybe"}), "must be one of", 1),
        (lambda d: d["hosts"].append({"id": "solo"}), "hosts[3].zone is required", 1),
    ],
)
def test_invalid_values_are_rejected_with_a_location(tiny, mutate, fragment, count):
    mutate(tiny)
    errors = errors_of(tiny)
    assert len(errors) == count, errors
    assert any(fragment in error for error in errors), errors
    # every message starts with the name of the section it came from
    assert all(error.split(" ")[0].split("[")[0].split(".")[0] in SECTIONS for error in errors), errors


def test_duplicate_ids_are_rejected(tiny):
    tiny["hosts"].append({"id": "web", "zone": "lan"})
    tiny["zones"].append({"id": "lan", "trust": 3})
    errors = errors_of(tiny)
    assert len(errors) == 2
    assert all("duplicates" in error for error in errors)


def test_zone_and_host_ids_share_one_namespace(tiny):
    tiny["hosts"].append({"id": "lan", "zone": "lan"})
    assert any("duplicates the zone" in error for error in errors_of(tiny))


def test_two_services_on_the_same_port_are_rejected(tiny):
    tiny["hosts"][0]["services"].append({"name": "tls", "port": 443})
    errors = errors_of(tiny)
    assert len(errors) == 1
    assert "already used" in errors[0]


def test_same_port_with_different_protocols_is_fine(tiny):
    tiny["hosts"][0]["services"].append({"name": "quic", "port": 443, "proto": "udp"})
    assert len(load(tiny).hosts["web"].services) == 2


def test_rule_ids_must_be_unique(tiny):
    tiny["rules"].append({"id": "web-in", "from": "*", "to": "*"})
    assert any("duplicates the rule" in error for error in errors_of(tiny))


def test_malformed_items_do_not_hide_valid_ones(tiny):
    tiny["hosts"].extend([{"id": "broken"}, {"id": "extra", "zone": "lan"}])
    with pytest.raises(ModelError) as info:
        load_model(tiny)
    assert len(info.value.errors) == 1
    assert "hosts[3].zone" in info.value.errors[0]


def test_model_must_be_an_object():
    with pytest.raises(ModelError):
        load_model([1, 2, 3])


# -- rule ports ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("spec", "expected"),
    [
        (443, ((443, 443),)),
        ([80, 443], ((80, 80), (443, 443))),
        ({"from": 8000, "to": 8080}, ((8000, 8080),)),
        ({"min": 1, "max": 1023}, ((1, 1023),)),
        ([22, {"from": 8000, "to": 8080}], ((22, 22), (8000, 8080))),
    ],
)
def test_port_specs(tiny, spec, expected):
    tiny["rules"][0]["port"] = spec
    assert load(tiny).rules[0].ports == expected


@pytest.mark.parametrize(
    "spec", [{"from": 8000, "to": "x"}, {"from": 8000}, {"to": 80}, "443", [80, {"min": 5}], 0, [True]]
)
def test_invalid_port_specs(tiny, spec):
    tiny["rules"][0]["port"] = spec
    assert any("rules[0].port" in error for error in errors_of(tiny)), spec


def test_wildcard_selectors(tiny):
    tiny["rules"][0].update({"from": ["*", "internet"], "to": "*"})
    rule = load(tiny).rules[0]
    assert rule.sources == ("*", "internet")
    assert rule.destinations == ("*",)
    tiny["rules"][0]["from"] = ["no-such-zone"]
    assert any("unknown zone or host" in error for error in errors_of(tiny))


def test_rules_may_have_no_id(tiny):
    del tiny["rules"][0]["id"]
    assert load(tiny).rules[0].id == ""


# -- files -----------------------------------------------------------------------------------------


def test_missing_file_is_a_model_error(tmp_path):
    with pytest.raises(ModelError) as info:
        load_model(tmp_path / "missing.json")
    assert "cannot read file" in str(info.value)


def test_invalid_json_reports_the_line(tmp_path):
    path = tmp_path / "broken.json"
    path.write_text('{"name": "x", "zones": [}', encoding="utf-8")
    with pytest.raises(ModelError) as info:
        load_model(path)
    assert "invalid JSON at line 1" in str(info.value)
    assert info.value.origin.endswith("broken.json")


def test_file_with_bom_and_non_ascii_labels_loads(tmp_path):
    path = tmp_path / "bom.json"
    path.write_bytes(
        b"\xef\xbb\xbf"
        + json.dumps(
            {"name": "a\u0131r\u0131", "zones": [{"id": "z", "label": "A\u0131r\u0131", "trust": 1}]}, ensure_ascii=True
        ).encode("ascii")
    )
    model = load_model(path)
    assert model.name == "aırı"
    assert model.source.endswith("bom.json")


def test_model_source_is_recorded(tmp_path, tiny):
    path = tmp_path / "nested" / "model.json"
    path.parent.mkdir()
    path.write_text(json.dumps(tiny), encoding="utf-8")
    model = load_model(path)
    assert model.source == path.as_posix()


def test_error_message_lists_every_problem(tiny):
    tiny["hosts"][0]["zone"] = "nowhere"
    tiny["assets"][0]["host"] = "ghost"
    with pytest.raises(ModelError) as info:
        load_model(tiny)
    assert len(info.value.errors) == 2
    assert str(info.value).count("\n") == 1
