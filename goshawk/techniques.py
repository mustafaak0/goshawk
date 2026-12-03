"""Built-in catalogue of attack step kinds, with their MITRE ATT&CK mappings.

A *step kind* is one way an attacker moves between two nodes of the attack graph, for
example "use a stolen credential" or "exploit a vulnerable service". The likelihood values
are modelling defaults - order-of-magnitude judgements that keep paths comparable with each
other - and can be overridden per vulnerability in the model.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class MitreTechnique:
    """A MITRE ATT&CK technique (or sub-technique) with the tactics it belongs to."""

    id: str
    name: str
    tactic: str


@dataclass(frozen=True)
class Technique:
    """One step kind: what it is, how likely it is to work and how to defend against it."""

    id: str
    title: str
    verb: str  # one or two words, used as the edge label in diagrams
    likelihood: float
    mitre: tuple[MitreTechnique, ...]
    summary: str
    defense: str


T1005 = MitreTechnique("T1005", "Data from Local System", "Collection")
T1021_001 = MitreTechnique("T1021.001", "Remote Services: Remote Desktop Protocol", "Lateral Movement")
T1021_002 = MitreTechnique("T1021.002", "Remote Services: SMB/Windows Admin Shares", "Lateral Movement")
T1021_004 = MitreTechnique("T1021.004", "Remote Services: SSH", "Lateral Movement")
T1021_006 = MitreTechnique("T1021.006", "Remote Services: Windows Remote Management", "Lateral Movement")
T1068 = MitreTechnique("T1068", "Exploitation for Privilege Escalation", "Privilege Escalation")
T1078 = MitreTechnique(
    "T1078",
    "Valid Accounts",
    "Defense Evasion, Persistence, Privilege Escalation, Initial Access",
)
T1078_001 = MitreTechnique(
    "T1078.001",
    "Default Accounts",
    "Defense Evasion, Persistence, Privilege Escalation, Initial Access",
)
T1110_001 = MitreTechnique("T1110.001", "Brute Force: Password Guessing", "Credential Access")
T1189 = MitreTechnique("T1189", "Drive-by Compromise", "Initial Access")
T1190 = MitreTechnique("T1190", "Exploit Public-Facing Application", "Initial Access")
T1210 = MitreTechnique("T1210", "Exploitation of Remote Services", "Lateral Movement")
T1548_003 = MitreTechnique(
    "T1548.003",
    "Abuse Elevation Control Mechanism: Sudo and Sudo Caching",
    "Privilege Escalation, Defense Evasion",
)
T1550_002 = MitreTechnique(
    "T1550.002",
    "Use Alternate Authentication Material: Pass the Hash",
    "Defense Evasion, Lateral Movement",
)
T1552_001 = MitreTechnique("T1552.001", "Unsecured Credentials: Credentials In Files", "Credential Access")
T1566_001 = MitreTechnique("T1566.001", "Phishing: Spearphishing Attachment", "Initial Access")
T1566_002 = MitreTechnique("T1566.002", "Phishing: Spearphishing Link", "Initial Access")

# Techniques a model may reference by id (vulns carry an optional ``mitre`` field).
MITRE_INDEX: dict[str, MitreTechnique] = {
    technique.id: technique
    for technique in (
        T1005,
        T1021_001,
        T1021_002,
        T1021_004,
        T1021_006,
        T1068,
        T1078,
        T1078_001,
        T1110_001,
        T1189,
        T1190,
        T1210,
        T1548_003,
        T1550_002,
        T1552_001,
        T1566_001,
        T1566_002,
        MitreTechnique("T1021", "Remote Services", "Lateral Movement"),
        MitreTechnique("T1059", "Command and Scripting Interpreter", "Execution"),
        MitreTechnique("T1110", "Brute Force", "Credential Access"),
        MitreTechnique("T1110.003", "Brute Force: Password Spraying", "Credential Access"),
        MitreTechnique("T1110.004", "Brute Force: Credential Stuffing", "Credential Access"),
        MitreTechnique("T1133", "External Remote Services", "Initial Access, Persistence, Defense Evasion"),
        MitreTechnique("T1195", "Supply Chain Compromise", "Initial Access"),
        MitreTechnique("T1195.002", "Supply Chain Compromise: Compromise Software Supply Chain", "Initial Access"),
        MitreTechnique("T1203", "Exploitation for Client Execution", "Execution"),
        MitreTechnique("T1548", "Abuse Elevation Control Mechanism", "Privilege Escalation, Defense Evasion"),
        MitreTechnique(
            "T1548.002",
            "Abuse Elevation Control Mechanism: Bypass User Account Control",
            "Privilege Escalation, Defense Evasion",
        ),
        MitreTechnique("T1550", "Use Alternate Authentication Material", "Defense Evasion, Lateral Movement"),
        MitreTechnique("T1552", "Unsecured Credentials", "Credential Access"),
        MitreTechnique("T1552.002", "Unsecured Credentials: Credentials in Registry", "Credential Access"),
        MitreTechnique("T1558", "Steal or Forge Kerberos Tickets", "Credential Access"),
        MitreTechnique("T1566", "Phishing", "Initial Access"),
        MitreTechnique("T1570", "Lateral Tool Transfer", "Lateral Movement"),
        MitreTechnique("T1657", "Financial Theft", "Impact"),
    )
}

CATALOGUE: dict[str, Technique] = {
    technique.id: technique
    for technique in (
        Technique(
            "exploit",
            "Exploit a vulnerable service",
            "exploit",
            0.8,
            (T1210,),
            "A vulnerability in a listening service is exploited to run code as the service account.",
            "Patch the service and put it behind a WAF or network ACL; "
            "watch for crash-restart loops and unexpected child processes.",
        ),
        Technique(
            "exploit-public",
            "Exploit a public-facing application",
            "exploit",
            0.8,
            (T1190,),
            "A vulnerability in an application reachable from the internet is exploited remotely.",
            "Patch quickly, reduce the exposed surface, add a WAF and alert on exploit attempts in application logs.",
        ),
        Technique(
            "auth-bypass",
            "Bypass service authentication",
            "auth bypass",
            0.8,
            (T1210,),
            "A flaw lets the attacker use the service without presenting any credential.",
            "Patch the flaw; monitor for use of the service by accounts that never authenticated.",
        ),
        Technique(
            "no-auth",
            "Use an unauthenticated service",
            "no auth",
            0.95,
            (),
            "The service requires no authentication at all (CWE-306, missing authentication).",
            "Enable authentication on the service and restrict who can reach it.",
        ),
        Technique(
            "default-credentials",
            "Log in with default credentials",
            "default creds",
            0.9,
            (T1078_001,),
            "The service still accepts the vendor's default account and password.",
            "Change or disable default accounts during provisioning; scan for them regularly.",
        ),
        Technique(
            "stolen-credential",
            "Use a stolen credential",
            "stolen cred",
            0.85,
            (T1078,),
            "A password, key, hash or token found on an already compromised host is replayed against another service.",
            "Keep credentials out of files where possible, scope them to a single target, "
            "rotate them and prefer short-lived tokens.",
        ),
        Technique(
            "brute-force",
            "Guess passwords (no lockout)",
            "brute force",
            0.5,
            (T1110_001,),
            "Passwords are guessed online because the service has neither account lockout nor MFA.",
            "Enforce account lockout and MFA, rate-limit logins and alert on bursts of failures.",
        ),
        Technique(
            "phishing",
            "Phish a user on the host",
            "phishing",
            0.3,
            (T1566_001,),
            "A user is tricked into opening a malicious attachment.",
            "Email filtering, Office macro blocking, EDR and user awareness; keep workstations patched.",
        ),
        Technique(
            "spearphishing-link",
            "Phish a user with a malicious link",
            "phishing",
            0.25,
            (T1566_002,),
            "A user is tricked into following a link that exploits the browser or steals credentials.",
            "URL rewriting and sandboxing, browser patching, EDR and user awareness.",
        ),
        Technique(
            "drive-by",
            "Compromise the host through a drive-by download",
            "drive-by",
            0.2,
            (T1189,),
            "Merely visiting a compromised website exploits the browser or a plugin.",
            "Patch browsers quickly, use ad-blocking and sandboxing, monitor for suspicious browser child processes.",
        ),
        Technique(
            "privesc",
            "Escalate privileges on the host",
            "privesc",
            0.7,
            (T1068,),
            "A local weakness turns a normal user session into an administrator one.",
            "Remove unnecessary sudo rules and setuid binaries, patch local vulnerabilities, "
            "use least-privilege accounts.",
        ),
        Technique(
            "local-access",
            "Read the asset from the compromised host",
            "local read",
            1.0,
            (T1005,),
            "Once code runs on the host with the right privilege, the asset is simply read from disk.",
            "Encrypt data at rest with keys the host cannot reach, and alert on bulk file access.",
        ),
    )
}

# Client-side ways in which an attacker reaches a user's workstation, listed per host as ``entry_vectors``.
ENTRY_VECTORS = ("phishing", "spearphishing-link", "drive-by")

VULN_TYPES = ("rce", "auth-bypass", "privesc")


def mitre_lookup(technique_id: str | None) -> tuple[MitreTechnique, ...]:
    """Resolve a MITRE id written in a model; unknown ids are kept with a placeholder name."""
    if not technique_id:
        return ()
    known = MITRE_INDEX.get(technique_id)
    return (known or MitreTechnique(technique_id, "Custom technique", ""),)


def credential_mitre(port: int, kind: str) -> tuple[MitreTechnique, ...]:
    """ATT&CK mapping for replaying a credential, depending on the protocol and the kind of secret."""
    if kind == "hash" and port in (445, 139):
        return (T1550_002, T1021_002, T1078)
    by_port = {22: T1021_004, 445: T1021_002, 3389: T1021_001, 5985: T1021_006, 5986: T1021_006}
    remote_service = by_port.get(port)
    return (remote_service, T1078) if remote_service else (T1078,)
