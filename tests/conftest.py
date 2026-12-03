"""Shared fixtures: small hand-built models and the shipped example files."""

from __future__ import annotations

import copy
from pathlib import Path

import pytest

from goshawk.model import load_model

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def model_dict() -> dict:
    """A compact network with one of everything: zones, secrets, vulns, rules, assets."""
    return {
        "name": "tiny",
        "zones": [
            {"id": "internet", "trust": 0},
            {"id": "dmz", "trust": 1},
            {"id": "lan", "trust": 2},
        ],
        "vulns": {
            "CVE-RCE": {"name": "Remote code execution", "type": "rce", "likelihood": 0.9},
            "CVE-BYPASS": {"name": "Auth bypass", "type": "auth-bypass", "likelihood": 0.75},
            "V-SUDO": {"name": "sudo vim", "type": "privesc", "likelihood": 0.7},
        },
        "hosts": [
            {
                "id": "web",
                "zone": "dmz",
                "services": [{"name": "https", "port": 443, "auth": "none", "vulns": ["CVE-RCE"], "runs_as": "user"}],
                "secrets": [
                    {
                        "id": "db-password",
                        "kind": "password",
                        "privilege": "user",
                        "grants": [{"host": "db", "port": 5432}],
                    }
                ],
                "local_vulns": ["V-SUDO"],
            },
            {
                "id": "db",
                "zone": "lan",
                "services": [{"name": "postgres", "port": 5432, "auth": {"method": "password", "lockout": True}}],
            },
            {
                "id": "ws",
                "zone": "lan",
                "entry_vectors": ["phishing"],
                "services": [
                    {"name": "smb", "port": 445, "auth": {"method": "ntlm"}, "remote_exec": True, "exec_as": "root"}
                ],
            },
        ],
        "rules": [
            {"id": "web-in", "from": "internet", "to": "web", "port": 443},
            {"id": "web-db", "from": "dmz", "to": "db", "port": 5432},
        ],
        "assets": [
            {"id": "pii", "host": "db", "port": 5432, "impact": 5, "label": "Customer data"},
            {"id": "crown", "host": "db", "impact": 4, "label": "Root-only archive"},
        ],
        "attackers": [{"id": "ext", "label": "External attacker", "zone": "internet"}],
    }


@pytest.fixture
def tiny() -> dict:
    """A fresh copy of the base model, so tests can mutate it freely."""
    return copy.deepcopy(model_dict())


def load(data: dict):
    return load_model(data)


@pytest.fixture(scope="session")
def corp_path() -> Path:
    return EXAMPLES / "corp-network.json"


@pytest.fixture(scope="session")
def hardened_path() -> Path:
    return EXAMPLES / "corp-network-hardened.json"


@pytest.fixture(scope="session")
def flat_path() -> Path:
    return EXAMPLES / "flat-lan.json"
