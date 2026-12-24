"""Render triage results as Markdown or JSON."""

from __future__ import annotations

from collections import Counter
from typing import Any, Dict, List, Sequence

from .mitre import technique_label
from .sanitize import md_code, md_prose
from .triage import TriageResult

_ICON = {"high": "🔴", "medium": "🟠", "low": "🟢"}


def to_dict(results: Sequence[TriageResult], mode: str) -> Dict[str, Any]:
    return {
        "mode": mode,
        "sources": len(results),
        "by_severity": dict(Counter(r.severity for r in results)),
        "results": [
            {
                "ip": r.profile.ip,
                "alias_sent_to_model": r.alias,
                "severity": r.severity,
                "behavior": r.behavior,
                "techniques": r.techniques,
                "login_attempts": r.profile.auth_attempts,
                "connections": r.profile.connections,
                "baseline_reasons": list(r.baseline.reasons),
                "model_verdict": r.verdict,
                "notes": r.notes,
                "injection_markers": r.injection_markers,
            }
            for r in results
        ],
    }


def render_markdown(results: Sequence[TriageResult], mode: str) -> str:
    counts = Counter(r.severity for r in results)
    lines: List[str] = ["# Honeypot triage report", ""]
    lines.append(f"**Analysis mode:** {md_prose(mode)}  ")
    lines.append(f"**Sources analysed:** {len(results)}  ")
    lines.append(
        "**By severity:** "
        + ", ".join(f"{_ICON[s]} {s}: {counts.get(s, 0)}" for s in ("high", "medium", "low"))
    )
    lines.append("")

    if not results:
        lines.append("_No sources found in the logs._")
        return "\n".join(lines) + "\n"

    lines += ["## Overview", "", "| Source | Severity | Behaviour | Login attempts | ATT&CK |", "|---|---|---|---|---|"]
    for r in results:
        techniques = ", ".join(r.techniques)
        lines.append(
            f"| {md_code(r.profile.ip)} | {_ICON[r.severity]} {r.severity} | {r.behavior} "
            f"| {r.profile.auth_attempts} | {techniques} |"
        )
    lines.append("")

    lines.append("## Details")
    for r in results:
        p = r.profile
        lines += ["", f"### {md_code(p.ip)}: {_ICON[r.severity]} {r.severity} ({r.behavior})", ""]
        lines.append(f"- **Activity:** {p.connections} connection(s), {p.auth_attempts} login attempt(s), "
                     f"{p.unique_usernames} distinct username(s), {p.unique_passwords} distinct password(s)")
        lines.append("- **ATT&CK:** " + ", ".join(technique_label(t) for t in r.techniques))
        lines.append("- **Why (rules):** " + "; ".join(md_prose(x) for x in r.baseline.reasons))
        if p.passwords:
            top = ", ".join(md_code(v) for v, _ in p.passwords.most_common(5))
            lines.append(f"- **Most-tried passwords:** {top}")
        if p.usernames:
            top = ", ".join(md_code(v) for v, _ in p.usernames.most_common(5))
            lines.append(f"- **Most-tried usernames:** {top}")
        if r.verdict:
            lines.append(f"- **AI assessment:** {md_prose(r.verdict['summary'])}")
            if r.verdict["recommended_action"]:
                lines.append(f"- **Suggested action:** {md_prose(r.verdict['recommended_action'])}")
        for note in r.notes:
            lines.append(f"- ⚠️ {md_prose(note)}")
        for marker in r.injection_markers:
            lines.append(f"- ⚠️ Injection-like text seen: {md_code(marker)}")
    return "\n".join(lines) + "\n"
