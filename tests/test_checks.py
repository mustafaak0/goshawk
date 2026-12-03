from __future__ import annotations

import json

from goshawk.checks import SEVERITY_ORDER, run_checks
from goshawk.graph import build_graph
from goshawk.model import load_model


def checks(data):
    model = load_model(data)
    return run_checks(model, build_graph(model))


def codes(findings, host=None):
    return {finding.code for finding in findings if host is None or finding.host == host}


def finding(findings, code, host):
    matching = [item for item in findings if item.code == code and item.host == host]
    assert len(matching) == 1, (code, host, len(matching))
    return matching[0]


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def test_findings_are_sorted_most_severe_first(corp_path):
    findings = checks(read(corp_path))
    assert [SEVERITY_ORDER[item.severity] for item in findings] == sorted(
        (SEVERITY_ORDER[item.severity] for item in findings), reverse=True
    )


def test_corp_network(corp_path):
    findings = checks(read(corp_path))
    all_codes = codes(findings)
    assert {
        "asset-without-auth",
        "exposed-admin-port",
        "vulnerable-service-exposed",
        "guessable-passwords",
    } <= all_codes
    assert {"unrestricted-rule", "flat-segment", "credential-pivot", "entry-vector-exposure"} <= all_codes
    assert {"service-runs-as-root", "internet-exposed-service", "unauthenticated-service"} <= all_codes

    assert finding(findings, "asset-without-auth", "backup01").severity == "critical"
    assert finding(findings, "exposed-admin-port", "web02").port == 22
    assert "External attacker" in finding(findings, "exposed-admin-port", "web02").message
    pivot = finding(findings, "credential-pivot", "adm-ws01")
    assert pivot.severity == "high"
    assert pivot.detail.startswith("dc01:445 (cached-da-hash)")
    assert pivot.detail.endswith("jump01:22 (jump-key) gives code execution")
    assert finding(findings, "credential-pivot", "web01").severity == "low"
    assert finding(findings, "credential-pivot", "web01").detail == "db01:5432 (db-app-password)"
    assert finding(findings, "unrestricted-rule", None).message.startswith("Rule 'lan-to-data'")
    assert "Left over from a data migration project" in finding(findings, "unrestricted-rule", None).detail
    assert (
        "30 host/port pairs"
        in [item.message for item in findings if item.code == "flat-segment" and "'lan'" in item.message][0]
    )
    lan = [item for item in findings if item.code == "flat-segment" and "'lan'" in item.message][0]
    assert lan.detail == "For example dc01 -> fs01:445 is allowed by the intra-zone policy of 'lan'."
    assert (
        "1 host/port pair)"
        in [item.message for item in findings if item.code == "flat-segment" and "'data'" in item.message][0]
    )
    assert (
        finding(findings, "exposed-admin-port", "web02").detail
        == "internet -> web02:22 (tcp) is allowed by rule 'web02-ssh'."
    )
    assert finding(findings, "entry-vector-exposure", "ws01").detail == "Entry vectors: phishing."
    assert finding(findings, "service-runs-as-root", "dc01").port == 445
    assert all(item.advice for item in findings)

    # Public web servers are supposed to be unauthenticated; that is not reported as a problem.
    assert "web01" not in {item.host for item in findings if item.code == "unauthenticated-service"}
    assert "auth-unspecified" not in all_codes  # every service of the example declares its auth


def test_hardened_network(hardened_path):
    findings = checks(read(hardened_path))
    all_codes = codes(findings)
    assert (
        not {"exposed-admin-port", "asset-without-auth", "unrestricted-rule", "vulnerable-service-exposed"} & all_codes
    )
    assert not {"guessable-passwords", "unauthenticated-service", "unauthenticated-remote-exec"} & all_codes
    # The office LAN is still one flat segment, and the finance hash is the accepted residual risk.
    assert "flat-segment" in all_codes
    assert finding(findings, "credential-pivot", "ws02").severity == "low"
    assert "entry-vector-exposure" in all_codes


def test_flat_lan(flat_path):
    findings = checks(read(flat_path))
    assert finding(findings, "exposed-admin-port", "dc01").severity == "high"
    assert "Insider on the LAN" in finding(findings, "exposed-admin-port", "dc01").message
    assert finding(findings, "asset-without-auth", "nas01").severity == "critical"
    assert finding(findings, "unauthenticated-service", "nas01").severity == "medium"
    assert finding(findings, "vulnerable-service-exposed", "dc01").severity == "high"


def test_clean_model_has_no_findings():
    findings = checks(
        {
            "name": "clean",
            "zones": [{"id": "internet", "trust": 0}, {"id": "dmz", "trust": 1}, {"id": "app", "trust": 3}],
            "hosts": [
                {"id": "web", "zone": "dmz", "services": [{"name": "https", "port": 443, "auth": "none"}]},
                {
                    "id": "api",
                    "zone": "app",
                    "services": [{"name": "https", "port": 8443, "auth": {"method": "token"}}],
                },
            ],
            "rules": [
                {"id": "web", "from": "internet", "to": "web", "port": 443},
                {"id": "app", "from": "dmz", "to": "api", "port": 8443},
            ],
        }
    )
    assert [item.code for item in findings] == ["internet-exposed-service"]


def test_unauthenticated_remote_execution_is_critical(tiny):
    tiny["hosts"][2]["services"][0]["auth"] = "none"
    item = finding(checks(tiny), "unauthenticated-remote-exec", "ws")
    assert item.severity == "critical"
    assert "unauthenticated-service" not in codes(checks(tiny))


def test_unauthenticated_service_only_in_trusted_zones(tiny):
    tiny["hosts"][1]["services"][0]["auth"] = "none"
    assert finding(checks(tiny), "unauthenticated-service", "db").severity == "medium"
    tiny["zones"][2]["trust"] = 1
    assert "unauthenticated-service" not in codes(checks(tiny))


def test_auth_unspecified_is_informational(tiny):
    del tiny["hosts"][1]["services"][0]["auth"]
    item = finding(checks(tiny), "auth-unspecified", "db")
    assert item.severity == "info"
    assert item.port == 5432


def test_guessable_passwords_and_default_credentials(tiny):
    tiny["hosts"][1]["services"][0].update({"auth": {"method": "password", "lockout": False}, "default_creds": True})
    findings = checks(tiny)
    assert finding(findings, "guessable-passwords", "db").severity == "medium"
    assert finding(findings, "default-credentials", "db").severity == "high"
    tiny["hosts"][1]["services"][0]["auth"]["mfa"] = True
    assert "guessable-passwords" not in codes(checks(tiny))


def test_exposed_admin_port_depends_on_the_firewall(tiny):
    # db01 is not reachable from the internet, so its database port is not an exposure.
    assert "exposed-admin-port" not in codes(checks(tiny))
    tiny["rules"].append({"id": "oops", "from": "internet", "to": "db", "port": 5432})
    item = finding(checks(tiny), "exposed-admin-port", "db")
    assert item.message == "postgres on db:5432 is reachable from External attacker"
    assert item.detail == "internet -> db:5432 (tcp) is allowed by rule 'oops'."


def test_vulnerable_service_exposed_needs_reachability(tiny):
    tiny["rules"][0]["port"] = 22  # the vulnerable https port is no longer reachable
    assert "vulnerable-service-exposed" not in codes(checks(tiny))


def test_flat_segment_counts_pairs():
    findings = checks(
        {
            "name": "flat",
            "zones": [{"id": "lan", "trust": 2}],
            "hosts": [
                {
                    "id": "a",
                    "zone": "lan",
                    "services": [{"name": "ssh", "port": 22, "auth": {"method": "key"}, "remote_exec": True}],
                },
                {
                    "id": "b",
                    "zone": "lan",
                    "services": [{"name": "ssh", "port": 22, "auth": {"method": "key"}, "remote_exec": True}],
                },
                {"id": "c", "zone": "lan", "services": [{"name": "https", "port": 443}]},
            ],
            "attackers": [{"id": "ext", "host": "a"}],
        }
    )
    item = finding(findings, "flat-segment", None)
    assert "4 host/port pairs" in item.message  # a -> b, b -> a, c -> a, c -> b
    assert item.detail == "For example a -> b:22 is allowed by the intra-zone policy of 'lan'."


def test_wide_rule_only_for_allow_without_ports(tiny):
    assert "unrestricted-rule" not in codes(checks(tiny))
    tiny["rules"].append({"id": "wide", "from": "dmz", "to": "lan"})
    assert finding(checks(tiny), "unrestricted-rule", None).message == "Rule 'wide' allows every port from dmz to lan"
    tiny["rules"].append({"id": "wide-deny", "from": "lan", "to": "dmz", "action": "deny"})
    assert len([item for item in checks(tiny) if item.code == "unrestricted-rule"]) == 1


def test_entry_vector_exposure_lists_what_a_phished_user_gets(tiny):
    tiny["hosts"][2]["secrets"] = [{"id": "token", "grants": [{"host": "db", "port": 5432}]}]
    tiny["assets"].append({"id": "notes", "host": "ws", "privilege": "user", "label": "Local notes"})
    item = finding(checks(tiny), "entry-vector-exposure", "ws")
    assert item.message == "A phished user on ws directly obtains secret 'token', asset 'notes'"
    assert item.severity == "medium"


def test_no_entry_vector_no_finding(tiny):
    tiny["hosts"][2]["entry_vectors"] = []
    assert "entry-vector-exposure" not in codes(checks(tiny))


def test_runs_as_root(tiny):
    tiny["hosts"][0]["services"][0]["runs_as"] = "root"
    assert finding(checks(tiny), "service-runs-as-root", "web").port == 443


def test_asset_without_auth_requires_the_service_to_be_open(tiny):
    tiny["hosts"][1]["services"][0]["auth"] = "password"
    assert "asset-without-auth" not in codes(checks(tiny))
    tiny["hosts"][1]["services"][0]["auth"] = "anonymous"
    assert finding(checks(tiny), "asset-without-auth", "db").severity == "critical"


def test_host_level_assets_are_never_served(tiny):
    # 'crown' lives on disk, so "served without authentication" cannot apply to it.
    assert all(item.port != 445 or item.host != "db" for item in checks(tiny))


def test_finding_fields_are_filled(corp_path):
    for item in checks(read(corp_path)):
        assert item.severity in SEVERITY_ORDER
        assert item.message
        assert item.detail
        assert item.advice
