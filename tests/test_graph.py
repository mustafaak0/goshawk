from __future__ import annotations

import pytest

from goshawk.graph import asset_key, attacker_key, build_graph, foothold_key
from goshawk.model import load_model
from goshawk.techniques import CATALOGUE, credential_mitre, mitre_lookup


def build(data):
    return build_graph(load_model(data))


def kinds(graph, source, target):
    return [step.kind for step in graph.steps_from(source) if step.target_key == target]


def step(graph, source, target, kind):
    matching = [step for step in graph.steps_from(source) if step.target_key == target and step.kind == kind]
    assert len(matching) == 1, matching
    return matching[0]


def mitre_ids(step):
    return [item.id for item in step.mitre]


# -- the base model -------------------------------------------------------------------------------


def test_nodes_of_the_base_graph(tiny):
    graph = build(tiny)
    assert set(graph.nodes) == {
        "attacker:ext",
        foothold_key("web", "user"),
        foothold_key("web", "root"),
        foothold_key("ws", "user"),
        asset_key("pii"),
        asset_key("crown"),
    }
    assert [node.kind for node in graph.nodes.values()].count("foothold") == 3
    assert graph.nodes[foothold_key("web", "root")].label == "web (root)"
    assert graph.nodes[asset_key("pii")].label == "Customer data"


def test_exploit_step(tiny):
    graph = build(tiny)
    exploit = step(graph, "attacker:ext", foothold_key("web", "user"), "exploit")
    assert exploit.likelihood == 0.9
    assert exploit.via == ("web", 443)
    assert exploit.rule == "web-in"
    assert exploit.vuln == "CVE-RCE"
    assert mitre_ids(exploit) == ["T1190"]  # the service faces the internet
    assert exploit.title == "Exploit Remote code execution on web:443 (https)"
    assert "allowed by rule 'web-in'" in exploit.detail
    assert {fix.key for fix in exploit.fixes} == {"vuln:web:443:CVE-RCE", "segment:internet->web:tcp/443"}
    assert {fix.kind for fix in exploit.fixes} == {"patch", "segment"}


def test_exploit_from_a_trusted_zone_is_lateral_movement(tiny):
    tiny["attackers"] = [{"id": "ext", "zone": "dmz"}]
    exploit = step(build(tiny), "attacker:ext", foothold_key("web", "user"), "exploit")
    assert mitre_ids(exploit) == ["T1210"]
    assert exploit.rule is None  # same zone: the intra-zone policy applies


def test_privilege_escalation_step(tiny):
    graph = build(tiny)
    privesc = step(graph, foothold_key("web", "user"), foothold_key("web", "root"), "privesc")
    assert privesc.likelihood == 0.7
    assert mitre_ids(privesc) == ["T1068"]
    assert privesc.vuln == "V-SUDO"
    assert privesc.fixes[0].key == "vuln:web:local:V-SUDO"
    assert privesc.title == "Escalate to root on web via sudo vim"


def test_stolen_credential_step(tiny):
    graph = build(tiny)
    stolen = step(graph, foothold_key("web", "user"), asset_key("pii"), "stolen-credential")
    assert stolen.likelihood == CATALOGUE["stolen-credential"].likelihood
    assert stolen.secrets == ("web/db-password",)
    assert stolen.via == ("db", 5432)
    assert stolen.rule == "web-db"
    assert set(mitre_ids(stolen)) >= {"T1078", "T1552.001"}
    assert {fix.key for fix in stolen.fixes} == {"secret:web/db-password", "segment:dmz->db:tcp/5432"}
    assert stolen.title == "Read Customer data from db:5432 (postgres) with 'db-app' from web".replace(
        "db-app", "db-password"
    )
    assert "readable with user privilege" in stolen.detail


def test_exploit_targets_the_foothold_not_the_asset(tiny):
    graph = build(tiny)
    assert kinds(graph, "attacker:ext", asset_key("pii")) == []


def test_steps_that_need_the_firewall(tiny):
    # lan -> dmz is denied by the default policy, so a foothold on ws has nowhere to go:
    # web01 is unreachable and db01 only answers to a credential nobody holds there.
    graph = build(tiny)
    assert graph.steps_from(foothold_key("ws", "user")) == []
    assert graph.in_degree().get(asset_key("crown")) is None
    tiny["rules"].append({"id": "lan-web", "from": "lan", "to": "web", "port": 443})
    graph = build(tiny)
    assert kinds(graph, foothold_key("ws", "user"), foothold_key("web", "user")) == ["exploit"]
    assert step(graph, foothold_key("ws", "user"), foothold_key("web", "user"), "exploit").rule == "lan-web"


def test_fix_registry_and_without_fix(tiny):
    graph = build(tiny)
    assert set(graph.fixes) == {
        "vuln:web:443:CVE-RCE",
        "segment:internet->web:tcp/443",
        "vuln:web:local:V-SUDO",
        "secret:web/db-password",
        "segment:dmz->db:tcp/5432",
        "vector:ws:phishing",
    }
    assert graph.fixes["secret:web/db-password"].kind == "secret"
    reduced = graph.without_fix("vuln:web:443:CVE-RCE")
    assert len(graph.steps) - len(reduced.steps) == 1
    assert kinds(reduced, "attacker:ext", foothold_key("web", "user")) == []
    assert len(reduced.steps_from("attacker:ext")) == 1  # the phishing step survives
    assert reduced.nodes is graph.nodes  # nodes are shared, only steps are filtered


def test_graph_helpers(tiny):
    graph = build(tiny)
    assert [node.key for node in graph.attackers()] == ["attacker:ext"]
    assert {node.key for node in graph.assets()} == {asset_key("pii"), asset_key("crown")}
    assert len(graph.footholds()) == 3
    assert graph.model.name == "tiny"


def test_building_is_deterministic(tiny):
    first, second = build(tiny), build(tiny)
    assert [(s.source_key, s.target_key, s.kind) for s in first.steps] == [
        (s.source_key, s.target_key, s.kind) for s in second.steps
    ]


# -- ways of using a service ----------------------------------------------------------------------


def test_brute_force_only_when_modelled_as_possible(tiny):
    tiny["hosts"][1]["services"][0]["auth"] = {"method": "password", "lockout": False}
    graph = build(tiny)
    brute = step(graph, foothold_key("web", "user"), asset_key("pii"), "brute-force")
    assert brute.likelihood == 0.5
    assert mitre_ids(brute) == ["T1110.001"]
    assert brute.fixes[0].key == "auth:db:5432:lockout"
    tiny["hosts"][1]["services"][0]["auth"]["mfa"] = True
    assert "brute-force" not in kinds(build(tiny), foothold_key("web", "user"), asset_key("pii"))


def test_lockout_unknown_means_no_guessing(tiny):
    tiny["hosts"][1]["services"][0]["auth"] = {"method": "password"}
    graph = build(tiny)
    assert "brute-force" not in kinds(graph, foothold_key("web", "user"), asset_key("pii"))


def test_default_credentials(tiny):
    tiny["hosts"][1]["services"][0]["default_creds"] = True
    graph = build(tiny)
    default = step(graph, foothold_key("web", "user"), asset_key("pii"), "default-credentials")
    assert default.likelihood == 0.9
    assert mitre_ids(default) == ["T1078.001"]
    assert default.fixes[0].key == "auth:db:5432:default-credentials"


def test_unauthenticated_service(tiny):
    tiny["hosts"][1]["services"][0]["auth"] = "none"
    graph = build(tiny)
    open_step = step(graph, foothold_key("web", "user"), asset_key("pii"), "no-auth")
    assert open_step.likelihood == 0.95
    assert open_step.mitre == ()
    assert open_step.fixes[0].key == "auth:db:5432:authenticate"
    assert "without authentication" in open_step.title


def test_auth_bypass_vulnerability(tiny):
    tiny["hosts"][1]["services"][0]["vulns"] = ["CVE-BYPASS"]
    graph = build(tiny)
    bypass = step(graph, foothold_key("web", "user"), asset_key("pii"), "auth-bypass")
    assert bypass.likelihood == 0.75
    assert bypass.vuln == "CVE-BYPASS"
    assert bypass.fixes[0].kind == "patch"
    assert mitre_ids(bypass) == ["T1210"]
    assert "through Auth bypass" in bypass.title


def test_remote_execution_through_a_service(tiny):
    tiny["hosts"][1]["services"][0].update({"remote_exec": True, "default_creds": True})
    graph = build(tiny)
    target = foothold_key("db", "user")
    assert sorted(kinds(graph, foothold_key("web", "user"), target)) == ["default-credentials", "stolen-credential"]
    assert step(graph, foothold_key("web", "user"), target, "default-credentials").title == (
        "Run code on db through postgres (db:5432) with default credentials"
    )
    assert "Gains user privilege." in step(graph, foothold_key("web", "user"), target, "default-credentials").detail


def smb_model(tiny):
    """db01 answers SMB on 445; only administrators get a shell there (exec_as root)."""
    tiny["hosts"][1]["services"][0].update({"name": "smb", "port": 445, "remote_exec": True, "exec_as": "root"})
    tiny["hosts"][0]["secrets"][0]["grants"][0].update({"port": 445, "privilege": "user"})
    tiny["assets"][0]["port"] = 445
    tiny["rules"][1]["port"] = 445
    return tiny


def test_plain_user_credential_on_an_admin_service_opens_data_only(tiny):
    graph = build(smb_model(tiny))
    source = foothold_key("web", "user")
    assert kinds(graph, source, asset_key("pii")) == ["stolen-credential"]
    assert kinds(graph, source, foothold_key("db", "user")) == []
    assert kinds(graph, source, foothold_key("db", "root")) == []
    assert foothold_key("db", "user") not in graph.nodes


def test_admin_credential_gives_root(tiny):
    data = smb_model(tiny)
    data["hosts"][0]["secrets"][0]["grants"][0]["privilege"] = "root"
    graph = build(data)
    assert kinds(graph, foothold_key("web", "user"), foothold_key("db", "root")) == ["stolen-credential"]


def test_pass_the_hash_mapping(tiny):
    data = smb_model(tiny)
    data["hosts"][0]["secrets"][0]["kind"] = "hash"
    stolen = step(build(data), foothold_key("web", "user"), asset_key("pii"), "stolen-credential")
    assert mitre_ids(stolen)[:2] == ["T1550.002", "T1021.002"]


def test_secrets_below_your_privilege_are_usable(tiny):
    tiny["hosts"][0]["secrets"][0]["privilege"] = "root"
    graph = build(tiny)
    assert "stolen-credential" not in kinds(graph, foothold_key("web", "user"), asset_key("pii"))
    assert kinds(graph, foothold_key("web", "root"), asset_key("pii")) == ["stolen-credential"]


def test_grant_without_port_covers_every_service(tiny):
    tiny["hosts"][0]["secrets"][0]["grants"] = [{"host": "db"}]
    assert kinds(build(tiny), foothold_key("web", "user"), asset_key("pii")) == ["stolen-credential"]


# -- attackers and local steps ---------------------------------------------------------------------


def test_attacker_starting_on_a_host(tiny):
    tiny["attackers"] = [{"id": "insider", "label": "Insider", "host": "web", "privilege": "user"}]
    graph = build(tiny)
    start = step(graph, "attacker:insider", foothold_key("web", "user"), "start")
    assert start.likelihood == 1.0
    assert start.mitre == ()
    assert len(graph.steps_from("attacker:insider")) == 1
    assert step(graph, foothold_key("web", "user"), asset_key("pii"), "stolen-credential")
    assert kinds(graph, "attacker:insider", foothold_key("ws", "user")) == []  # no entry vectors from a foothold


def test_attacker_starting_as_root(tiny):
    tiny["attackers"] = [{"id": "insider", "host": "web", "privilege": "root"}]
    graph = build(tiny)
    assert step(graph, "attacker:insider", foothold_key("web", "root"), "start")
    assert foothold_key("web", "user") not in graph.nodes


def test_local_access_to_assets(tiny):
    tiny["attackers"] = [{"id": "insider", "host": "db", "privilege": "user"}]
    graph = build(tiny)
    user = foothold_key("db", "user")
    assert [item.kind for item in graph.steps_from(user)] == ["local-access"]
    assert kinds(graph, user, asset_key("crown")) == []
    tiny["attackers"][0]["privilege"] = "root"
    graph = build(tiny)
    assert kinds(graph, foothold_key("db", "root"), asset_key("crown")) == ["local-access"]
    assert "as root" in step(graph, foothold_key("db", "root"), asset_key("crown"), "local-access").title


def test_asset_privilege_overrides_the_service_account(tiny):
    tiny["attackers"] = [{"id": "insider", "host": "db", "privilege": "user"}]
    tiny["assets"][0]["privilege"] = "root"
    graph = build(tiny)
    assert graph.steps_from(foothold_key("db", "user")) == []


def test_all_entry_vectors(tiny):
    tiny["hosts"][2]["entry_vectors"] = ["phishing", "spearphishing-link", "drive-by"]
    graph = build(tiny)
    steps = {
        item.kind: item for item in graph.steps_from("attacker:ext") if item.target_key == foothold_key("ws", "user")
    }
    assert [steps[vector].likelihood for vector in ("phishing", "spearphishing-link", "drive-by")] == [0.3, 0.25, 0.2]
    assert mitre_ids(steps["drive-by"]) == ["T1189"]
    assert mitre_ids(steps["spearphishing-link"]) == ["T1566.002"]
    assert "malicious link" in steps["spearphishing-link"].title
    assert steps["phishing"].fixes[0].key == "vector:ws:phishing"


def test_mutual_credentials_do_not_loop():
    data = {
        "name": "loop",
        "zones": [{"id": "z", "trust": 1}],
        "hosts": [
            {
                "id": "a",
                "zone": "z",
                "services": [{"name": "ssh", "port": 22, "auth": {"method": "key"}, "remote_exec": True}],
                "secrets": [{"id": "to-b", "grants": [{"host": "b", "port": 22}]}],
            },
            {
                "id": "b",
                "zone": "z",
                "services": [{"name": "ssh", "port": 22, "auth": {"method": "key"}, "remote_exec": True}],
                "secrets": [{"id": "to-a", "grants": [{"host": "a", "port": 22}]}],
            },
        ],
        "attackers": [{"id": "ext", "host": "a"}],
        "assets": [{"id": "x", "host": "b", "port": 22, "label": "X"}],
    }
    graph = build(data)
    assert foothold_key("b", "user") in graph.nodes
    assert kinds(graph, foothold_key("b", "user"), foothold_key("a", "user")) == ["stolen-credential"]
    assert len(graph.steps) == 5  # start, a -> b, b -> a, and the asset on b read from a and from b


def test_vuln_overrides(tiny):
    tiny["vulns"]["CVE-RCE"].update({"mitre": "T1203", "likelihood": 0.4})
    exploit = step(build(tiny), "attacker:ext", foothold_key("web", "user"), "exploit")
    assert mitre_ids(exploit) == ["T1203"]
    assert exploit.likelihood == 0.4


def test_secret_grant_to_a_nonexistent_host_is_rejected(tiny):
    tiny["hosts"][0]["secrets"][0]["grants"][0]["host"] = "ghost"
    with pytest.raises(ValueError, match="unknown host 'ghost'"):
        load_model(tiny)


# -- technique catalogue --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("port", "kind", "expected"),
    [
        (445, "hash", ["T1550.002", "T1021.002", "T1078"]),
        (22, "key", ["T1021.004", "T1078"]),
        (3389, "password", ["T1021.001", "T1078"]),
        (5986, "password", ["T1021.006", "T1078"]),
        (5432, "hash", ["T1078"]),
    ],
)
def test_credential_mitre(port, kind, expected):
    assert [item.id for item in credential_mitre(port, kind)] == expected


def test_mitre_lookup():
    assert mitre_lookup(None) == ()
    assert mitre_lookup("T1210")[0].name == "Exploitation of Remote Services"
    assert mitre_lookup("T9999") == (mitre_lookup("T9999")[0],)
    assert mitre_lookup("T9999")[0].name == "Custom technique"


def test_key_helpers():
    assert foothold_key("web", "root") == "host:web:root"
    assert asset_key("pii") == "asset:pii"
    assert attacker_key("ext") == "attacker:ext"
