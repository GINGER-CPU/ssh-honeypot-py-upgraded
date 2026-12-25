"""Builders for fake honeypot events and a controllable fake LLM."""

from typing import Any, Dict, List

from aitriage.llm import LLMError


def attempts(ip: str, pairs, method: str = "password", start: int = 0) -> List[dict]:
    events = [{"event": "connection_open", "ts": "2026-01-01T10:00:00.000+00:00", "src_ip": ip}]
    for i, (user, password) in enumerate(pairs, start=start):
        ev = {
            "event": "auth_attempt",
            "ts": f"2026-01-01T10:00:{i % 60:02d}.000+00:00",
            "src_ip": ip,
            "method": method,
            "username": user,
        }
        if method == "password":
            ev["password"] = password
        else:
            ev["key_fingerprint"] = f"SHA256:key{i}"
        events.append(ev)
    events.append({"event": "connection_close", "src_ip": ip, "auth_attempts": len(pairs)})
    return events


def scanner(ip: str) -> List[dict]:
    return [
        {"event": "connection_open", "ts": "2026-01-01T10:00:00.000+00:00", "src_ip": ip},
        {"event": "connection_close", "src_ip": ip, "auth_attempts": 0},
    ]


class FakeLLM:
    """Returns a canned response (or raises) and records every payload it receives."""

    def __init__(self, response: Any = None, error: Exception = None):
        self.response = response
        self.error = error
        self.payloads: List[Dict[str, Any]] = []

    def triage(self, payload):
        self.payloads.append(payload)
        if self.error:
            raise self.error
        return self.response


def good_verdict(**overrides):
    verdict = {
        "behavior": "dictionary_attack",
        "severity": "medium",
        "techniques": ["T1110.001"],
        "summary": "Sustained password guessing against common accounts.",
        "recommended_action": "Block the source at the firewall.",
        "suspicious_content": False,
    }
    verdict.update(overrides)
    return verdict


__all__ = ["attempts", "scanner", "FakeLLM", "good_verdict", "LLMError"]
