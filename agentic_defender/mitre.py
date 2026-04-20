"""MITRE ATT&CK helpers — tactic/technique lookups and event enrichment.

Kept intentionally offline and minimal. For the full STIX dataset use
`mitreattack-python`; here we ship a curated subset sufficient for the
common techniques seen in open-source Sigma rules.
"""

from __future__ import annotations

from typing import Any


# 14 enterprise tactics (kill-chain ordering)
TACTICS: dict[str, str] = {
    "reconnaissance": "TA0043",
    "resource_development": "TA0042",
    "initial_access": "TA0001",
    "execution": "TA0002",
    "persistence": "TA0003",
    "privilege_escalation": "TA0004",
    "defense_evasion": "TA0005",
    "credential_access": "TA0006",
    "discovery": "TA0007",
    "lateral_movement": "TA0008",
    "collection": "TA0009",
    "command_and_control": "TA0011",
    "exfiltration": "TA0010",
    "impact": "TA0040",
}

# Common technique → human-readable name (curated subset)
TECHNIQUES: dict[str, str] = {
    "T1059": "Command and Scripting Interpreter",
    "T1059.001": "PowerShell",
    "T1059.003": "Windows Command Shell",
    "T1059.004": "Unix Shell",
    "T1078": "Valid Accounts",
    "T1110": "Brute Force",
    "T1110.001": "Password Guessing",
    "T1110.003": "Password Spraying",
    "T1003": "OS Credential Dumping",
    "T1003.001": "LSASS Memory",
    "T1021": "Remote Services",
    "T1021.001": "Remote Desktop Protocol",
    "T1021.004": "SSH",
    "T1071": "Application Layer Protocol",
    "T1071.001": "Web Protocols",
    "T1486": "Data Encrypted for Impact",
    "T1490": "Inhibit System Recovery",
    "T1543": "Create or Modify System Process",
    "T1547": "Boot or Logon Autostart Execution",
    "T1566": "Phishing",
    "T1569": "System Services",
    "T1048": "Exfiltration Over Alternative Protocol",
    "T1567": "Exfiltration Over Web Service",
    "T1105": "Ingress Tool Transfer",
}


def technique_name(technique_id: str) -> str:
    """Return a friendly name for an ATT&CK technique ID (or the ID if unknown)."""
    return TECHNIQUES.get(technique_id.upper(), technique_id.upper())


def tactic_id(tactic_name: str) -> str | None:
    """Resolve a tactic name (e.g. 'execution') to its TA-number."""
    return TACTICS.get(tactic_name.lower().replace(" ", "_"))


def enrich_event_data(
    data: dict[str, Any],
    tactics: list[str],
    techniques: list[str],
) -> dict[str, Any]:
    """Return `data` copy with MITRE fields added for downstream consumers."""
    enriched = dict(data)
    if tactics:
        enriched["mitre_tactics"] = tactics
    if techniques:
        enriched["mitre_techniques"] = techniques
        enriched["mitre_technique_names"] = [technique_name(t) for t in techniques]
    return enriched


def coverage_report(technique_ids: list[str]) -> dict[str, Any]:
    """Summarise which ATT&CK techniques a rule set covers."""
    unique = sorted(set(t.upper() for t in technique_ids))
    known = [t for t in unique if t in TECHNIQUES]
    unknown = [t for t in unique if t not in TECHNIQUES]
    return {
        "total_unique": len(unique),
        "known_techniques": [{"id": t, "name": TECHNIQUES[t]} for t in known],
        "unknown_or_uncurated": unknown,
    }
