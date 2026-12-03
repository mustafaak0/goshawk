"""Goshawk - network attack-path analysis.

Goshawk takes a model of a network (zones, hosts, services, firewall rules, stored
credentials and the assets worth protecting) and enumerates every path an attacker can take
from an entry point to an asset, with MITRE ATT&CK mappings, a risk score per path and a
what-if ranking of the fixes that remove the most risk.
"""

__version__ = "0.1.0"

from .analysis import Analysis, Options, analyze
from .checks import Finding, run_checks
from .graph import AttackGraph, Fix, Node, Step, build_graph
from .model import ModelError, NetworkModel, load_model
from .paths import AssetResult, Path, analyze_assets, risk_level
from .remediate import Remediation, rank_remediations

__all__ = [
    "Analysis",
    "AssetResult",
    "AttackGraph",
    "Finding",
    "Fix",
    "ModelError",
    "NetworkModel",
    "Node",
    "Options",
    "Path",
    "Remediation",
    "Step",
    "analyze",
    "analyze_assets",
    "build_graph",
    "load_model",
    "rank_remediations",
    "risk_level",
    "run_checks",
]
