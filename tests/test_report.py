from __future__ import annotations

import json

import pytest

from goshawk import __version__
from goshawk.analysis import Options, analyze
from goshawk.graph import build_graph
from goshawk.model import Service, load_model
from goshawk.report import (
    ALL_SECTIONS,
    SECTION_FINDINGS,
    SECTION_PATHS,
    SECTION_REMEDIATION,
    model_dict,
    render,
    surface_to_markdown,
    surface_to_text,
    to_dict,
    to_dot,
    to_json,
    to_markdown,
    to_mermaid,
    to_text,
)
from goshawk.surface import describe_service, host_surfaces


@pytest.fixture
def analysis(tiny):
    return analyze(load_model(tiny), Options(top_paths=2, max_remediations=3))


# -- text -----------------------------------------------------------------------------------------


def test_text_report_has_every_section(analysis):
    text = to_text(analysis)
    assert text.startswith(f"goshawk {__version__} - attack path analysis\n")
    assert "Model   : tiny\n" in text
    assert "3 zones, 3 hosts, 3 services, 2 assets, 1 attacker entries, 2 firewall rules" in text
    assert "Policy  : default deny, intra-zone allow" in text
    assert "paths to 1 of 2 assets | worst risk critical" in text
    for heading in ("ASSETS", "ATTACK PATHS", "REMEDIATION RANKING", "FINDINGS"):
        assert heading in text
    assert "CRITICAL" in text and "NOT REACHABLE" in text
    assert "from External attacker" in text
    assert "Path 1 of 1" in text
    assert "no attacker entry can reach this asset" in text
    assert text.endswith("\n")


def test_text_sections_can_be_selected(analysis):
    assert "REMEDIATION RANKING" not in to_text(analysis, [SECTION_PATHS])
    assert "FINDINGS" not in to_text(analysis, [SECTION_PATHS])
    paths_only = to_text(analysis, [SECTION_REMEDIATION, SECTION_FINDINGS])
    assert "ATTACK PATHS" not in paths_only and "ASSETS" not in paths_only
    assert "ASSETS" in to_text(analysis, [SECTION_PATHS])  # the asset table travels with the paths
    assert "ATTACK PATHS" not in to_text(analysis, [ALL_SECTIONS[0]])


def test_header_mentions_the_attacker_filter_and_warnings(tiny):
    tiny["surprise"] = 1
    analysis = analyze(load_model(tiny), Options(attacker="ext"))
    header = to_text(analysis).splitlines()
    assert "Attacker: ext" in header
    assert "Warning : unknown top-level key 'surprise' is ignored" in header


def test_truncated_searches_are_marked(corp_path):
    analysis = analyze(load_model(corp_path), Options(max_paths=1))
    assert "4+ paths to 4 of 4 assets" in to_text(analysis)
    assert "(at least)" in to_markdown(analysis)
    assert to_dict(analysis)["summary"]["paths_may_be_truncated"] is True


# -- markdown -------------------------------------------------------------------------------------


def test_markdown_report(analysis):
    markdown = to_markdown(analysis)
    assert markdown.startswith("# Attack path analysis: tiny\n")
    for heading in (
        "## Summary",
        "## Assets",
        "## Attack paths",
        "## Remediation ranking",
        "## Findings",
        "## Attack graph",
    ):
        assert heading in markdown
    assert "```mermaid\nflowchart LR" in markdown
    assert "| # | Step | ATT&CK | p | Why it works |" in markdown
    assert "**CRITICAL** 77/100" in markdown
    assert "from *External attacker*" in markdown
    assert markdown.count("**Path 1 of 1**") == 1
    assert "Worst risk | **critical** (critical 1, high 0, medium 0, low 0, unreachable 1)" in markdown
    assert markdown.rstrip().endswith("```")


def test_markdown_escapes_pipes_and_newlines(tiny):
    tiny["assets"][0]["label"] = "a|b"
    tiny["vulns"]["CVE-RCE"]["description"] = "two\nlines"
    markdown = to_markdown(analyze(load_model(tiny)))
    assert "a\\|b" in markdown
    assert "two lines" in markdown
    assert "two\nlines" not in markdown


def test_markdown_sections(analysis):
    markdown = to_markdown(analysis, [SECTION_FINDINGS])
    assert "## Findings" in markdown
    assert "## Attack paths" not in markdown and "## Attack graph" not in markdown


# -- json -----------------------------------------------------------------------------------------


def test_json_report_round_trips(analysis):
    data = json.loads(to_json(analysis))
    assert data["tool"] == {"name": "goshawk", "version": __version__}
    assert data["options"]["max_paths"] == 10
    assert data["summary"]["paths"] == 1
    assert data["summary"]["assets_reachable"] == 1
    assert data["summary"]["worst_risk"] == "critical"
    assert data["summary"]["assets_by_level"] == {"none": 1, "low": 0, "medium": 0, "high": 0, "critical": 1}
    assert [asset["id"] for asset in data["assets"]] == ["pii", "crown"]
    assert data["assets"][0]["paths"][0]["attacker"] == "External attacker"
    assert data["assets"][0]["paths"][0]["steps"][0]["mitre"] == [
        {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access"}
    ]
    assert data["assets"][0]["paths"][0]["steps"][0]["fixes"][0]["kind"] == "patch"
    assert data["assets"][1]["paths"] == [] and data["assets"][1]["reachable"] is False
    assert set(data["remediations"][0]) >= {
        "key",
        "kind",
        "description",
        "steps_removed",
        "risk_before",
        "risk_after",
        "risk_cut",
        "protected",
    }
    assert len(data["remediations"]) == 4  # the JSON lists everything, whatever the report limit
    assert data["model"]["name"] == "tiny" and data["model"]["source"] == ""
    assert data["graph"] == {"nodes": 6, "steps": 5, "fixes": 6}


def test_json_ascii_option(tiny):
    tiny["name"] = "aırı"
    analysis = analyze(load_model(tiny))
    assert "\\u0131" in to_json(analysis, ascii_only=True)
    assert "aırı" in to_json(analysis)


def test_model_dict_ports_and_rules(tiny):
    tiny["rules"].append({"id": "range", "from": "lan", "to": "dmz", "port": [{"from": 8000, "to": 8080}, 22]})
    tiny["rules"].append({"id": "wide", "from": "lan", "to": "dmz", "action": "deny", "note": "why"})
    rules = model_dict(load_model(tiny))["rules"]
    assert rules[0]["port"] == ["443"] and rules[0]["action"] == "allow"
    assert rules[2]["port"] == ["8000-8080", "22"]
    assert rules[3]["port"] is None and rules[3]["note"] == "why"


# -- diagrams -------------------------------------------------------------------------------------


def test_mermaid_diagram(analysis):
    diagram = to_mermaid(analysis)
    assert diagram.startswith("flowchart LR\n")
    assert 'n_attacker_ext["External attacker"]' in diagram
    assert 'n_host_web_user["web (user)"]' in diagram
    assert 'n_attacker_ext -->|"exploit 0.90"| n_host_web_user' in diagram
    assert 'n_host_web_user -->|"stolen cred 0.85"| n_asset_pii' in diagram
    assert "class n_attacker_ext attacker" in diagram
    assert "class n_host_web_user foothold" in diagram
    assert "class n_asset_pii asset" in diagram
    assert "crown" not in diagram  # unreachable assets are not drawn


def test_mermaid_escapes_quotes(tiny):
    tiny["attackers"][0]["label"] = 'Bad "quote"'
    assert "Bad #quot;quote#quot;" in to_mermaid(analyze(load_model(tiny)))


def test_mermaid_dedupes_edges(corp_path):
    analysis = analyze(load_model(corp_path))
    diagram = to_mermaid(analysis, paths_per_asset=10)
    # exploit + phishing into ws01, ws02 and adm-ws01, however many paths share them
    assert diagram.count("n_attacker_external -->|") == 4


def test_mermaid_without_paths(tiny):
    tiny["rules"] = []
    assert to_mermaid(analyze(load_model(tiny))) == 'flowchart LR\n  none["No attack path to any asset"]\n'


def test_dot_diagram(analysis):
    dot = to_dot(analysis)
    assert dot.startswith("digraph goshawk {\n") and dot.rstrip().endswith("}")
    assert '"attacker:ext" [label="External attacker" fillcolor="#fdd0a2"];' in dot
    assert '"attacker:ext" -> "host:web:user" [label="exploit 0.90"];' in dot
    assert '"host:web:user" -> "asset:pii" [label="stolen cred 0.85"];' in dot
    assert '"asset:pii" [label="Customer data" fillcolor="#de2d26",fontcolor=white];' in dot


def test_dot_escapes_quotes(tiny):
    tiny["attackers"][0]["label"] = 'Bad "quote"'
    assert 'label="Bad \\"quote\\"" fillcolor' in to_dot(analyze(load_model(tiny)))


def test_dot_and_mermaid_limits(corp_path):
    analysis = analyze(load_model(corp_path), Options(top_paths=1))
    # best paths only: 7 distinct edges (the phishing step into ws01 is shared by three paths)
    assert to_dot(analysis).count(" -> ") == 7
    assert to_dot(analysis).count(" -> ") < to_dot(analysis, paths_per_asset=10).count(" -> ")


def test_render_dispatches(analysis):
    assert render(analysis, "text") == to_text(analysis)
    assert render(analysis, "markdown") == to_markdown(analysis)
    assert render(analysis, "json") == to_json(analysis)
    assert render(analysis, "dot") == to_dot(analysis)
    assert render(analysis, "mermaid") == to_mermaid(analysis)
    with pytest.raises(ValueError, match="html"):
        render(analysis, "html")


# -- edge cases -----------------------------------------------------------------------------------


def test_model_without_assets():
    data = {
        "name": "bare",
        "zones": [{"id": "z"}],
        "hosts": [{"id": "h", "zone": "z"}],
        "attackers": [{"id": "a", "zone": "z"}],
    }
    analysis = analyze(load_model(data))
    text = to_text(analysis)
    assert "(the model defines no assets)" in text
    assert "(no fix on any path)" in text
    assert "(nothing to report)" in text
    assert "0 paths to 0 of 0 assets | worst risk none" in text
    markdown = to_markdown(analysis)
    assert "| - | - | - | No fix sits on a path |" in markdown
    assert "| - | - | - | Nothing to report | - |" in markdown
    json.loads(to_json(analysis))


def test_top_paths_limits_the_report_not_the_analysis(corp_path):
    analysis = analyze(load_model(corp_path), Options(top_paths=1))
    text = to_text(analysis)
    assert "Path 1 of 4" in text and "Path 2 of" not in text
    assert "... 3 more path(s); raise --top to list them" in text
    assert "... and 3 more path(s) in the JSON output." in to_markdown(analysis)
    assert analysis.total_paths == 12


def test_remediation_limit_in_reports(analysis):
    assert len(analysis.remediations) == 4  # the analysis keeps everything...
    assert "1 more; raise --top to list them" in to_text(analysis)  # ...and the report shows 3


# -- surfaces -------------------------------------------------------------------------------------


def test_host_surfaces(tiny):
    model = load_model(tiny)
    surfaces = {surface.host.id: surface for surface in host_surfaces(model, build_graph(model))}
    assert list(surfaces) == ["db", "web", "ws"]  # hosts with assets first, then by inbound steps
    assert surfaces["db"].reachable_from == ["dmz", "lan"]
    assert surfaces["db"].assets == ["pii (impact 5)", "crown (impact 4)"]
    assert surfaces["db"].steps_in == 2  # the asset is read from web (user) and from web (root)
    assert surfaces["db"].steps_out == 0
    assert surfaces["web"].reachable_from == ["internet"]  # it is alone in the DMZ
    assert surfaces["web"].services == ["443/tcp https (auth none; vuln Remote code execution)"]
    assert surfaces["web"].secrets == ["db-password (user) -> db:5432"]
    assert surfaces["web"].footholds == ["web (user)", "web (root)"]
    assert surfaces["ws"].entry_vectors == ["phishing"]
    assert surfaces["ws"].reachable_from == ["lan"]
    assert surfaces["ws"].steps_in == 1 and surfaces["ws"].steps_out == 0


def test_describe_service():
    service = Service("smb", 445, auth_method="ntlm", remote_exec=True, exec_as="root", vulns=("V1",))
    assert (
        describe_service(service, {"V1": "EternalBlue"})
        == "445/tcp smb (auth ntlm; remote-exec as root; vuln EternalBlue)"
    )
    plain = Service("https", 443, proto="udp", auth_method="unknown")
    assert describe_service(plain, {}) == "443/udp https"
    assert (
        describe_service(Service("x", 1, auth_method="password", lockout=False, mfa=True, default_creds=True), {})
        == "1/tcp x (auth password; no lockout; mfa; default creds)"
    )


def test_surface_reports(tiny):
    model = load_model(tiny)
    surfaces = host_surfaces(model, build_graph(model))
    text = surface_to_text(surfaces)
    assert text.startswith("HOST EXPOSURE")
    assert "db  [lan]" in text
    assert "services      : 5432/tcp postgres (auth password)" in text
    assert "reachable from: dmz, lan" in text
    assert "2 steps in, 0 steps out" in text
    markdown = surface_to_markdown(surfaces)
    assert markdown.startswith("# Host exposure\n\n| Host | Zone |")
    assert "local privilege escalation: V-SUDO" in text
    assert "`web` | `dmz` | 443/tcp https (auth none; vuln Remote code execution) | internet |" in markdown


def test_surface_labels(corp_path):
    model = load_model(corp_path)
    surfaces = host_surfaces(model, build_graph(model))
    text = surface_to_text(surfaces)
    assert "dc01 - Domain controller  [lan]  192.0.2.30 windows" in text
    assert "assets        : ad-database (impact 5)" in text
    assert "reachable from: internet, dmz, lan, mgmt" in text  # web01
    assert (
        "secrets       : cached-da-hash (user) -> dc01:445, fs01:445, ws01:445, ws02:445, ws03:445; "
        "jump-key (user) -> jump01:22" in text
    )


def test_to_dict_with_surfaces(tiny):
    model = load_model(tiny)
    analysis = analyze(model)
    data = to_dict(analysis, host_surfaces(model, analysis.graph))
    assert [host["id"] for host in data["hosts"]] == ["db", "web", "ws"]
    assert data["hosts"][0]["services"] == ["5432/tcp postgres (auth password)"]
    assert data["hosts"][2]["entry_vectors"] == ["phishing"]
    assert "hosts" not in to_dict(analysis)
