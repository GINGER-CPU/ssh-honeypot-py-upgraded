"""The MITRE ATT&CK techniques this tool is allowed to assign.

The LLM is asked to pick technique IDs, but models can invent plausible-looking
IDs. Every ID it returns is checked against this allowlist and dropped if it is
not here, so a hallucinated (or injected) technique never reaches a report.

Reference: https://attack.mitre.org/
"""

from __future__ import annotations

ALLOWED_TECHNIQUES = {
    "T1110": "Brute Force",
    "T1110.001": "Brute Force: Password Guessing",
    "T1110.003": "Brute Force: Password Spraying",
    "T1110.004": "Brute Force: Credential Stuffing",
    "T1595": "Active Scanning",
    "T1595.001": "Active Scanning: Scanning IP Blocks",
    "T1021.004": "Remote Services: SSH",
    "T1078": "Valid Accounts",
}


def technique_label(technique_id: str) -> str:
    name = ALLOWED_TECHNIQUES.get(technique_id)
    return f"{technique_id} {name}" if name else technique_id
