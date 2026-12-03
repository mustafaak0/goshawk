from __future__ import annotations

import json

from goshawk.analysis import Options, analyze
from goshawk.model import load_model


def remediations(data, **options):
    return analyze(load_model(data), Options(**options)).remediations


def by_key(items):
    return {item.fix.key: item for item in items}


# -- the base model -------------------------------------------------------------------------------


def test_every_fix_on_the_path_is_ranked(tiny):
    ranked = by_key(remediations(tiny))
    assert set(ranked) == {
        "vuln:web:443:CVE-RCE",
        "segment:internet->web:tcp/443",
        "secret:web/db-password",
        "segment:dmz->db:tcp/5432",
    }
    assert "vector:ws:phishing" not in ranked  # on no path, so it cannot change anything


def test_single_path_is_fully_cut_by_each_fix(tiny):
    for item in remediations(tiny):
        assert item.risk_before == {"pii": 77, "crown": 0}
        assert item.risk_after == {"pii": 0, "crown": 0}
        assert item.risk_cut == 77
        assert item.protected == ("pii",)
        assert item.improved == ("pii",)
        assert item.changes == ("pii 77->0",)


def test_steps_removed_depends_on_the_fix(tiny):
    ranked = by_key(remediations(tiny))
    assert ranked["vuln:web:443:CVE-RCE"].steps_removed == 1
    assert ranked["segment:internet->web:tcp/443"].steps_removed == 1
    assert ranked["secret:web/db-password"].steps_removed == 2  # used from web (user) and web (root)
    assert ranked["segment:dmz->db:tcp/5432"].steps_removed == 2


def test_equal_cuts_are_sorted_by_description(tiny):
    descriptions = [item.fix.description for item in remediations(tiny)]
    assert descriptions == sorted(descriptions)


def test_fix_kinds_are_preserved(tiny):
    ranked = by_key(remediations(tiny))
    assert ranked["vuln:web:443:CVE-RCE"].fix.kind == "patch"
    assert ranked["segment:internet->web:tcp/443"].fix.kind == "segment"
    assert ranked["secret:web/db-password"].fix.kind == "secret"


def test_fix_only_helps_when_no_alternative_route_exists(tiny):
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
    ranked = by_key(remediations(tiny))
    # Removing the web server's password leaves the vpn route (risk 81) untouched.
    assert ranked["secret:web/db-password"].risk_after["pii"] == 81
    assert ranked["secret:web/db-password"].risk_cut == 0
    assert ranked["secret:web/db-password"].protected == ()
    # Blocking the database port cuts both routes at once.
    assert ranked["segment:dmz->db:tcp/5432"].risk_after["pii"] == 0
    assert ranked["segment:dmz->db:tcp/5432"].protected == ("pii",)
    assert remediations(tiny)[0].fix.key == "segment:dmz->db:tcp/5432"


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


# -- shipped examples -----------------------------------------------------------------------------


def test_corp_network(corp_path):
    data = read(corp_path)
    ranked = by_key(remediations(data))
    top = remediations(data)[0]
    assert top.risk_cut == 55
    assert top.risk_after["customer-pii"] == 22
    for key in ("vuln:web01:443:CVE-2021-44228", "secret:web01/db-app-password", "segment:dmz->db01:tcp/5432"):
        assert ranked[key].risk_cut == 55

    # Blocking the public website alone does not help much: the attacker brute-forces web02
    # and reaches web01 from inside the DMZ instead.
    assert ranked["segment:internet->web01:tcp/443"].risk_after["customer-pii"] == 38

    # Patching PrintNightmare removes steps but no risk: pass-the-hash from the admin
    # workstation reaches the domain controller just as well.
    patch = ranked["vuln:dc01:445:CVE-2021-34527"]
    assert patch.steps_removed > 0
    assert patch.risk_cut == 0
    assert patch.protected == ()
    assert "ad-database" not in patch.improved

    # Cutting the SMB path to the domain controller closes both routes to it.
    assert ranked["segment:lan->dc01:tcp/445"].protected == ("ad-database",)

    assert ranked["auth:backup01:873:authenticate"].protected == ("backups",)
    assert ranked["segment:lan->backup01:tcp/873"].risk_after["backups"] == 16  # still open from db01

    for item in ranked.values():
        assert all(item.risk_after[asset] <= before for asset, before in item.risk_before.items())


def test_hardened_network(hardened_path):
    data = read(hardened_path)
    ranked = remediations(data)
    assert all(
        item.risk_before == {"customer-pii": 0, "ad-database": 0, "finance-shares": 20, "backups": 0} for item in ranked
    )
    # Three fixes each remove the single remaining path; which one comes first is a tie-break on wording.
    winning = {item.fix.key for item in ranked if item.risk_cut == 20}
    assert winning == {"secret:ws02/user-hash", "segment:lan->fs01:tcp/445", "vector:ws02:phishing"}
    assert all(item.protected == ("finance-shares",) for item in ranked if item.risk_cut == 20)
    assert {item.fix.kind for item in ranked} == {"secret", "segment", "hardening"}


def test_ranking_with_an_attacker_filter(flat_path):
    data = read(flat_path)
    patch = "vuln:dc01:445:CVE-2021-34527"
    # Seen from the internet only, the domain controller is reachable through phishing (risk 26).
    external = by_key(remediations(data, attacker="external"))[patch]
    assert (external.risk_cut, external.protected) == (26, ("ad-database",))
    # The insider exploits the same flaw directly, so for them the patch is worth much more.
    insider = by_key(remediations(data, attacker="insider"))[patch]
    assert (insider.risk_cut, insider.protected) == (85, ("ad-database",))
    assert by_key(remediations(data))[patch].risk_cut == 85


def test_no_paths_means_no_remediations(hardened_path):
    data = read(hardened_path)
    del data["hosts"][7]["secrets"]  # remove the finance user's hash: nothing is reachable any more
    analysis = analyze(load_model(data))
    assert analysis.total_paths == 0
    assert analysis.remediations == []


def test_rank_remediations_is_deterministic(corp_path):
    data = read(corp_path)
    first = [item.fix.key for item in remediations(data)]
    second = [item.fix.key for item in remediations(data)]
    assert first == second
