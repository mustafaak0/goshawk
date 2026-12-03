from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from goshawk import __version__
from goshawk.cli import main

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def json_out(capsys, path, command, *extra):
    assert main([command, str(path), *extra, "--format", "json"]) == 0
    captured = capsys.readouterr()
    assert captured.out.isascii()  # JSON on stdout is safe whatever the console encoding is
    return json.loads(captured.out)


# -- entry points ---------------------------------------------------------------------------------


def test_version_flag(capsys):
    with pytest.raises(SystemExit) as info:
        main(["--version"])
    assert info.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_a_subcommand_is_required(capsys):
    with pytest.raises(SystemExit) as info:
        main([])
    assert info.value.code == 2
    assert "usage" in capsys.readouterr().err.lower()


def test_unknown_format_is_rejected(capsys, corp_path):
    with pytest.raises(SystemExit) as info:
        main(["paths", str(corp_path), "--format", "html"])
    assert info.value.code == 2


def test_techniques(capsys):
    assert main(["techniques"]) == 0
    out = capsys.readouterr().out
    for fragment in ("exploit", "T1210", "stolen-credential", "phishing", "privesc", "local-access", "Defense:"):
        assert fragment in out


def test_python_dash_m_entry_point():
    version = subprocess.run(
        [sys.executable, "-m", "goshawk", "--version"], capture_output=True, text=True, cwd=PROJECT_ROOT
    )
    assert version.returncode == 0
    assert __version__ in version.stdout
    help_output = subprocess.run(
        [sys.executable, "-m", "goshawk", "--help"], capture_output=True, text=True, cwd=PROJECT_ROOT
    )
    assert help_output.returncode == 0
    for command in ("paths", "fix", "check", "surface", "report", "techniques"):
        assert command in help_output.stdout


# -- paths ----------------------------------------------------------------------------------------


def test_paths_as_json(capsys, corp_path):
    data = json_out(capsys, corp_path, "paths")
    assert data["summary"]["paths"] == 12
    assert data["summary"]["assets_reachable"] == 4
    assert data["summary"]["worst_risk"] == "critical"
    assert data["summary"]["paths_may_be_truncated"] is False
    assert data["model"]["source"].endswith("examples/corp-network.json")
    assert [asset["id"] for asset in data["assets"]] == ["customer-pii", "ad-database", "finance-shares", "backups"]
    assert {asset["id"]: asset["risk"] for asset in data["assets"]} == {
        "customer-pii": 77,
        "ad-database": 26,
        "finance-shares": 20,
        "backups": 23,
    }


@pytest.mark.parametrize("fmt", ["text", "markdown", "json", "dot", "mermaid"])
def test_paths_formats(capsys, corp_path, fmt):
    assert main(["paths", str(corp_path), "--format", fmt]) == 0
    out = capsys.readouterr().out
    assert out.strip()
    if fmt in ("dot", "mermaid"):
        assert "web01" in out
    else:
        assert "Log4Shell" in out


@pytest.mark.parametrize("command", ["fix", "check", "surface", "report"])
@pytest.mark.parametrize("fmt", ["text", "markdown", "json"])
@pytest.mark.parametrize("example", ["corp", "hardened", "flat"])
def test_every_command_and_format(capsys, request, command, fmt, example):
    path = request.getfixturevalue(f"{example}_path")
    assert main([command, str(path), "--format", fmt]) == 0
    captured = capsys.readouterr()
    assert captured.out.strip()
    assert captured.err == ""
    if fmt == "json":
        data = json.loads(captured.out)
        assert data["model"]["name"]
        assert data["summary"]["assets"] == (3 if example == "flat" else 4)
    if command in ("fix", "check", "surface") and fmt == "text":
        assert "ATTACK PATHS" not in captured.out


def test_text_to_stdout_keeps_non_ascii(capsys, tmp_path):
    path = tmp_path / "tr.json"
    data = {
        "name": "ağ",
        "zones": [{"id": "z", "label": "Ağ", "trust": 1}],
        "hosts": [{"id": "h", "zone": "z"}],
        "attackers": [{"id": "a", "zone": "z"}],
    }
    path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    assert main(["paths", str(path)]) == 0
    assert "Model   : ağ" in capsys.readouterr().out


def test_top_option(capsys, corp_path):
    assert main(["paths", str(corp_path), "--top", "1"]) == 0
    out = capsys.readouterr().out
    assert "Path 1 of 4" in out and "Path 2 of" not in out and "... 3 more path(s)" in out
    total = len(json_out(capsys, corp_path, "report")["remediations"])
    assert main(["fix", str(corp_path), "--top", "2"]) == 0
    assert f"{total - 2} more; raise --top to list them" in capsys.readouterr().out


def test_search_limits(capsys, corp_path):
    data = json_out(capsys, corp_path, "paths", "--max-paths", "1")
    assert data["summary"]["paths"] == 4
    assert data["summary"]["paths_may_be_truncated"] is True
    assert data["options"]["max_paths"] == 1
    data = json_out(capsys, corp_path, "paths", "--max-depth", "1")
    assert data["summary"]["assets_reachable"] == 0
    with pytest.raises(SystemExit):  # argparse rejects non-positive limits
        main(["paths", str(corp_path), "--max-paths", "0"])


def test_sections_of_the_paths_command(capsys, corp_path):
    assert main(["paths", str(corp_path)]) == 0
    out = capsys.readouterr().out
    assert "ATTACK PATHS" in out and "REMEDIATION RANKING" not in out and "FINDINGS" not in out
    assert main(["paths", str(corp_path), "--remediation", "--findings"]) == 0
    out = capsys.readouterr().out
    assert all(heading in out for heading in ("ATTACK PATHS", "REMEDIATION RANKING", "FINDINGS"))


def test_asset_filter(capsys, corp_path):
    data = json_out(capsys, corp_path, "paths", "--asset", "backups", "--asset", "ad-database")
    assert [asset["id"] for asset in data["assets"]] == ["ad-database", "backups"]
    assert data["summary"]["paths"] == 7
    assert data["summary"]["assets_reachable"] == 2
    assert data["summary"]["total_risk"] == 49
    for item in data["remediations"]:
        assert set(item["risk_before"]) == {"ad-database", "backups"}
        assert set(item["risk_after"]) == {"ad-database", "backups"}


def test_attacker_filter(capsys, flat_path):
    data = json_out(capsys, flat_path, "paths", "--attacker", "insider")
    assert data["options"]["attacker"] == "insider"
    risks = {asset["id"]: asset["risk"] for asset in data["assets"]}
    # The insider reaches everything an external attacker could phish for, plus the DC directly.
    assert risks == {"ad-database": 85, "finance-shares": 20, "exec-backups": 95}
    assert {asset["id"]: asset["paths_found"] for asset in data["assets"]} == {
        "ad-database": 1,
        "finance-shares": 1,
        "exec-backups": 1,
    }
    external = json_out(capsys, flat_path, "paths", "--attacker", "external")
    assert {asset["id"]: asset["paths_found"] for asset in external["assets"]} == {
        "ad-database": 3,
        "finance-shares": 1,
        "exec-backups": 3,
    }


def test_unknown_attacker_and_asset(capsys, corp_path):
    assert main(["paths", str(corp_path), "--attacker", "nobody"]) == 2
    assert "unknown attacker entry 'nobody'" in capsys.readouterr().err
    assert main(["paths", str(corp_path), "--asset", "nonsense"]) == 2
    assert "unknown asset(s): nonsense" in capsys.readouterr().err


# -- the CI gate ----------------------------------------------------------------------------------


def test_fail_on(capsys, corp_path, hardened_path):
    sink = os.devnull
    assert main(["paths", str(corp_path), "--fail-on", "critical", "-o", sink]) == 1
    assert "worst asset risk is critical" in capsys.readouterr().err
    assert main(["report", str(hardened_path), "--fail-on", "high", "-o", sink]) == 0
    capsys.readouterr()
    assert main(["report", str(hardened_path), "--fail-on", "medium", "-o", sink]) == 1
    assert "--fail-on level 'medium'" in capsys.readouterr().err


def test_fail_on_is_only_for_paths_and_report(capsys, corp_path):
    with pytest.raises(SystemExit):
        main(["check", str(corp_path), "--fail-on", "low"])


# -- other commands -------------------------------------------------------------------------------


def test_check_and_fix_print_only_their_section(capsys, corp_path):
    assert main(["check", str(corp_path)]) == 0
    out = capsys.readouterr().out
    assert "FINDINGS (segmentation and hygiene)" in out
    assert "ATTACK PATHS" not in out and "REMEDIATION RANKING" not in out
    assert main(["fix", str(corp_path)]) == 0
    out = capsys.readouterr().out
    assert "REMEDIATION RANKING" in out and "FINDINGS" not in out
    assert "Risk after the fix" in out


def test_surface_command(capsys, corp_path):
    assert main(["surface", str(corp_path)]) == 0
    out = capsys.readouterr().out
    assert out.startswith("HOST EXPOSURE")
    assert "dc01 - Domain controller  [lan]  192.0.2.30 windows" in out
    assert "web02 - Marketing site  [dmz]" in out
    data = json_out(capsys, corp_path, "surface")
    assert [host["id"] for host in data["hosts"]][:3] == ["dc01", "db01", "backup01"]
    assert data["hosts"][1]["services"][0] == "5432/tcp postgres (auth password)"


def test_report_markdown_to_file(tmp_path, corp_path):
    target = tmp_path / "nested" / "report.md"
    assert main(["report", str(corp_path), "--format", "markdown", "-o", str(target)]) == 0
    text = target.read_text(encoding="utf-8")
    assert text.startswith("# Attack path analysis: corp-lab")
    assert "## Attack graph" in text and "```mermaid" in text
    assert text.count("**Path 1 of") == 4


def test_json_to_file_is_utf8(tmp_path):
    path = tmp_path / "model.json"
    data = {
        "name": "ağ",
        "zones": [{"id": "z", "label": "Ağ", "trust": 1}],
        "hosts": [{"id": "h", "zone": "z"}],
        "attackers": [{"id": "a", "zone": "z"}],
    }
    path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    target = tmp_path / "out.json"
    assert main(["report", str(path), "--format", "json", "-o", str(target)]) == 0
    assert "Ağ" in target.read_text(encoding="utf-8")


# -- error handling -------------------------------------------------------------------------------


def test_missing_model(capsys):
    assert main(["paths", "does-not-exist.json"]) == 2
    err = capsys.readouterr().err
    assert "1 problem(s) in does-not-exist.json" in err and "cannot read file" in err


def test_invalid_model_lists_every_problem(capsys, tmp_path):
    path = tmp_path / "bad.json"
    path.write_text(
        json.dumps(
            {
                "name": "bad",
                "zones": [{"id": "z"}],
                "hosts": [{"id": "h", "zone": "nope"}, {"id": "h2", "zone": "z", "services": [{"port": 99999}]}],
            }
        ),
        encoding="utf-8",
    )
    assert main(["report", str(path)]) == 2
    err = capsys.readouterr().err
    assert "2 problem(s)" in err
    assert "unknown zone 'nope'" in err and "must be between 1 and 65535" in err
    assert capsys.readouterr().out == ""


def test_invalid_json_file(capsys, tmp_path):
    path = tmp_path / "broken.json"
    path.write_text("{", encoding="utf-8")
    assert main(["paths", str(path)]) == 2
    assert "invalid JSON" in capsys.readouterr().err
