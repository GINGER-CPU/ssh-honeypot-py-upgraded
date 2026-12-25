"""Turn raw honeypot events into one profile per source IP.

Reads the JSON-lines format written by ssh-honeypot-py
(https://github.com/GINGER-CPU/ssh-honeypot-py).
"""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, Iterable, List, Optional, Sequence, Tuple


@dataclass
class AttackerProfile:
    ip: str
    connections: int = 0
    rejected: int = 0
    silent_connections: int = 0  # closed without a single login attempt
    auth_attempts: int = 0
    methods: Counter = field(default_factory=Counter)
    usernames: Counter = field(default_factory=Counter)
    passwords: Counter = field(default_factory=Counter)
    key_fingerprints: Counter = field(default_factory=Counter)
    client_versions: Counter = field(default_factory=Counter)
    hassh: Counter = field(default_factory=Counter)
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None

    @property
    def unique_usernames(self) -> int:
        return len(self.usernames)

    @property
    def unique_passwords(self) -> int:
        return len(self.passwords)

    @property
    def span_seconds(self) -> Optional[float]:
        try:
            first = datetime.fromisoformat(self.first_seen)  # type: ignore[arg-type]
            last = datetime.fromisoformat(self.last_seen)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return None
        return (last - first).total_seconds()


def load_events(paths: Iterable[str]) -> Tuple[List[dict], int]:
    """Read JSON-lines files. Returns ``(events, skipped_line_count)``."""
    events: List[dict] = []
    skipped = 0
    for path in paths:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    skipped += 1
                    continue
                if isinstance(record, dict) and "event" in record:
                    events.append(record)
                else:
                    skipped += 1
    return events, skipped


def build_profiles(events: Sequence[dict]) -> List[AttackerProfile]:
    """Group events by source IP, busiest attackers first."""
    profiles: Dict[str, AttackerProfile] = {}

    def get(ip: str) -> AttackerProfile:
        if ip not in profiles:
            profiles[ip] = AttackerProfile(ip=ip)
        return profiles[ip]

    for ev in events:
        ip = ev.get("src_ip")
        if not isinstance(ip, str):
            continue
        kind = ev.get("event")
        profile = get(ip)
        ts = ev.get("ts")
        if isinstance(ts, str):
            if profile.first_seen is None or ts < profile.first_seen:
                profile.first_seen = ts
            if profile.last_seen is None or ts > profile.last_seen:
                profile.last_seen = ts

        if kind == "connection_open":
            profile.connections += 1
        elif kind == "connection_rejected":
            profile.rejected += 1
        elif kind == "connection_close":
            if ev.get("auth_attempts", 0) == 0:
                profile.silent_connections += 1
        elif kind == "client_info":
            profile.client_versions[str(ev.get("client_version", ""))] += 1
            if ev.get("hassh"):
                profile.hassh[str(ev["hassh"])] += 1
        elif kind == "auth_attempt":
            profile.auth_attempts += 1
            method = str(ev.get("method", "unknown"))
            profile.methods[method] += 1
            profile.usernames[str(ev.get("username", ""))] += 1
            if method == "password":
                profile.passwords[str(ev.get("password", ""))] += 1
            elif method == "publickey":
                profile.key_fingerprints[str(ev.get("key_fingerprint", ""))] += 1

    return sorted(profiles.values(), key=lambda p: (-p.auth_attempts, -p.connections, p.ip))
