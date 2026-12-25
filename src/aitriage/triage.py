"""Combine the deterministic baseline with the (untrusted) model verdict."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import List, Optional, Sequence

from .heuristics import Baseline, bump_severity, classify, max_severity, severity_rank
from .llm import LLMClient, LLMError, build_payload, validate_verdict
from .profiles import AttackerProfile
from .sanitize import find_injection_markers

MAX_CONSECUTIVE_FAILURES = 3


@dataclass
class TriageResult:
    profile: AttackerProfile
    alias: str
    baseline: Baseline
    severity: str
    techniques: List[str]
    verdict: Optional[dict] = None
    notes: List[str] = field(default_factory=list)
    injection_markers: List[str] = field(default_factory=list)

    @property
    def behavior(self) -> str:
        return self.baseline.behavior


def _attacker_strings(profile: AttackerProfile):
    yield from profile.usernames
    yield from profile.passwords
    yield from profile.client_versions


def merge(baseline: Baseline, verdict: Optional[dict]) -> tuple:
    """Return the higher severity and union of allowlisted techniques."""
    severity = baseline.severity
    techniques = list(baseline.techniques)
    if verdict:
        severity = max_severity(severity, verdict["severity"])
        for technique in verdict["techniques"]:
            if technique not in techniques:
                techniques.append(technique)
    return severity, techniques


def run_triage(
    profiles: Sequence[AttackerProfile],
    llm: Optional[LLMClient] = None,
    max_llm_profiles: int = 20,
) -> List[TriageResult]:
    """Triage profiles, asking the model about the most severe ones only."""
    results: List[TriageResult] = []
    for index, profile in enumerate(profiles, start=1):
        baseline = classify(profile)
        markers = find_injection_markers(_attacker_strings(profile))
        notes: List[str] = []
        if markers:
            baseline = replace(
                baseline,
                severity=bump_severity(baseline.severity),
                reasons=baseline.reasons + ("attacker text tried to instruct automated analysis",),
            )
            notes.append(
                "attacker-supplied text looks like a prompt-injection attempt against automated analysis"
            )
        results.append(
            TriageResult(
                profile=profile,
                alias=f"source-{index}",
                baseline=baseline,
                severity=baseline.severity,
                techniques=list(baseline.techniques),
                notes=notes,
                injection_markers=markers,
            )
        )

    results.sort(key=lambda r: (-severity_rank(r.severity), -r.profile.auth_attempts, r.profile.ip))

    if llm is not None:
        failures = 0
        for result in results[:max_llm_profiles]:
            if failures >= MAX_CONSECUTIVE_FAILURES:
                result.notes.append("model skipped after repeated failures, baseline used")
                continue
            try:
                raw = llm.triage(build_payload(result.profile, result.alias))
            except LLMError as exc:
                failures += 1
                result.notes.append(f"model unavailable, baseline used ({exc})")
                continue
            failures = 0
            verdict, problems = validate_verdict(raw)
            result.notes.extend(f"model output issue: {p}" for p in problems)
            if verdict is None:
                result.notes.append("model output rejected, baseline used")
                continue
            result.verdict = verdict
            result.severity, result.techniques = merge(result.baseline, verdict)
            if verdict["suspicious_content"] and not result.injection_markers:
                result.notes.append("model flagged attacker text as attempting to instruct it")
            if severity_rank(verdict["severity"]) < severity_rank(result.baseline.severity):
                result.notes.append(
                    f"model suggested '{verdict['severity']}' but baseline '{result.baseline.severity}' was kept"
                )

        results.sort(key=lambda r: (-severity_rank(r.severity), -r.profile.auth_attempts, r.profile.ip))
    return results
