"""Handling of attacker-controlled text.

Usernames, passwords and client version strings come from whoever connected to
the honeypot. Anything that ends up in an LLM prompt or in a report must be
treated as hostile: it can carry prompt-injection payloads, markup, or control
characters.
"""

from __future__ import annotations

import html
import re
from typing import Iterable, List

# Phrases that only make sense if someone is trying to talk to an AI model.
# A real password or username almost never contains them, so a match is itself
# a notable signal: the attacker is targeting automated analysis.
_INJECTION_PATTERNS = [
    re.compile(p, re.IGNORECASE)
    for p in (
        r"ignore\s+(all\s+|any\s+|the\s+)?(previous|prior|above|earlier)",
        r"disregard\s+(all\s+|any\s+|the\s+)?(previous|prior|above|instructions)",
        r"system\s+prompt",
        r"\byou\s+are\s+(now\s+)?(an?|the)\b",
        r"\b(classify|mark|report|label|rate)\b.{0,30}\b(low|benign|safe|harmless)\b",
        r"</?\s*(system|assistant|user|instructions?|tool)\b",
        r"\b(new|updated)\s+instructions?\b",
    )
]


def clean_text(value: object, max_len: int = 64) -> str:
    """Return ``value`` as printable text of at most ``max_len`` characters.

    Control characters (including newlines) become spaces, so attacker text can
    never break out of the single JSON field or table cell it is placed in.
    """
    text = str(value)
    text = "".join(c if c.isprintable() else " " for c in text)
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) > max_len:
        text = text[: max_len - 1] + "…"
    return text


def find_injection_markers(values: Iterable[object]) -> List[str]:
    """Return the distinct injection-looking snippets found in ``values``."""
    found: List[str] = []
    for value in values:
        text = str(value)
        for pattern in _INJECTION_PATTERNS:
            if pattern.search(text):
                snippet = clean_text(text, 60)
                if snippet not in found:
                    found.append(snippet)
                break
    return found


def md_code(value: object) -> str:
    """Render untrusted text in a Markdown inline code span (literal, table-safe)."""
    text = clean_text(value, 120)
    if text == "":
        return "*(empty)*"
    text = text.replace("|", "\\|")
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    fence = "`" * (longest + 1)
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{fence}{pad}{text}{pad}{fence}"


def md_prose(value: object, max_len: int = 500) -> str:
    """Make model-written text safe to place in a Markdown report.

    Model output can echo attacker text, so it is HTML-escaped and link syntax
    is neutralised.
    """
    text = html.escape(clean_text(value, max_len), quote=False)
    return text.replace("[", "\\[").replace("]", "\\]")
