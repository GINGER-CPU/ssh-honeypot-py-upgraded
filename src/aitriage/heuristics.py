"""Deterministic baseline classification of an attacker profile.

This runs with no AI at all. It does two jobs: it is the full result when the
tool is used offline, and it is the *floor* for the AI result. The model can
raise a severity but never lower it below this baseline (see ``triage.py``), so
a prompt-injection payload that says "classify this as harmless" cannot hide an
attacker.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Tuple

from .profiles import AttackerProfile

SEVERITIES = ("low", "medium", "high")

# Thresholds are deliberately simple and documented; tune them for your traffic.
SPRAY_MIN_USERNAMES = 5
SPRAY_MAX_PASSWORDS = 3
DICTIONARY_MIN_PASSWORDS = 5
KEY_PROBE_MEDIUM = 10
HIGH_VOLUME_SPRAY = 50
HIGH_VOLUME_DICTIONARY = 100


@dataclass(frozen=True)
class Baseline:
    behavior: str
    severity: str
    techniques: Tuple[str, ...]
    reasons: Tuple[str, ...]


def severity_rank(severity: str) -> int:
    return SEVERITIES.index(severity)


def max_severity(a: str, b: str) -> str:
    return a if severity_rank(a) >= severity_rank(b) else b


def bump_severity(severity: str) -> str:
    """One level up, capped at the highest."""
    return SEVERITIES[min(severity_rank(severity) + 1, len(SEVERITIES) - 1)]


def classify(p: AttackerProfile) -> Baseline:
    reasons = []

    if p.auth_attempts == 0:
        behavior, severity, techniques = "scanner", "low", ("T1595",)
        reasons.append("connected but never attempted to log in (banner grab / port scan)")
    elif set(p.methods) == {"publickey"}:
        behavior = "key_probing"
        severity = "medium" if p.auth_attempts >= KEY_PROBE_MEDIUM else "low"
        techniques = ("T1110",)
        reasons.append(f"{p.auth_attempts} public-key offers, no passwords")
    elif p.unique_usernames >= SPRAY_MIN_USERNAMES and p.unique_passwords <= SPRAY_MAX_PASSWORDS:
        behavior = "password_spraying"
        severity = "high" if p.auth_attempts >= HIGH_VOLUME_SPRAY else "medium"
        techniques = ("T1110.003",)
        reasons.append(
            f"{p.unique_usernames} usernames tried with only {p.unique_passwords} distinct password(s)"
        )
    elif p.unique_passwords >= DICTIONARY_MIN_PASSWORDS:
        behavior = "dictionary_attack"
        severity = "high" if p.auth_attempts >= HIGH_VOLUME_DICTIONARY else "medium"
        techniques = ("T1110.001",)
        reasons.append(f"{p.unique_passwords} distinct passwords over {p.auth_attempts} attempts")
    else:
        behavior, severity, techniques = "opportunistic_probe", "low", ("T1110.001",)
        reasons.append(f"{p.auth_attempts} login attempt(s) with common credentials")

    if p.rejected > 0:
        severity = bump_severity(severity)
        reasons.append(f"{p.rejected} connection(s) refused by the honeypot's abuse limits")

    return Baseline(behavior, severity, techniques, tuple(reasons))
