"""Command line interface: ``honeypot-ai-triage events.jsonl``."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Optional, Sequence

from .llm import DEFAULT_MODEL, AnthropicTriageClient
from .profiles import build_profiles, load_events
from .report import render_markdown, to_dict
from .triage import run_triage


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="honeypot-ai-triage",
        description="Triage SSH honeypot logs: per-attacker profiles, ATT&CK mapping, optional LLM analysis.",
    )
    parser.add_argument("logs", nargs="+", help="JSON-lines log file(s) written by ssh-honeypot-py")
    parser.add_argument(
        "--provider",
        choices=("heuristic", "anthropic"),
        default="heuristic",
        help="'heuristic' runs fully offline (default). 'anthropic' also sends a sanitised, "
        "IP-free summary of each source to the Anthropic API (needs ANTHROPIC_API_KEY).",
    )
    parser.add_argument("--model", default=DEFAULT_MODEL, help="model for --provider anthropic (default: %(default)s)")
    parser.add_argument("--max-profiles", type=int, default=20,
                        help="max sources sent to the model, most severe first (default: %(default)s)")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    parser.add_argument("--output", "-o", help="write the report to this file instead of stdout")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)

    try:
        events, skipped = load_events(args.logs)
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if skipped:
        print(f"note: skipped {skipped} malformed line(s)", file=sys.stderr)

    llm = None
    mode = "heuristic rules only (offline)"
    if args.provider == "anthropic":
        try:
            llm = AnthropicTriageClient(model=args.model)
        except Exception as exc:  # missing key, SDK problems
            print(f"error: cannot start the Anthropic client: {exc}\n"
                  "Set ANTHROPIC_API_KEY, or use --provider heuristic to run offline.", file=sys.stderr)
            return 1
        mode = f"rules + LLM ({args.model}), up to {args.max_profiles} sources"

    results = run_triage(build_profiles(events), llm=llm, max_llm_profiles=args.max_profiles)

    if args.format == "json":
        output = json.dumps(to_dict(results, mode), indent=2)
    else:
        output = render_markdown(results, mode)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(output)
        print(f"report written to {args.output}", file=sys.stderr)
    else:
        print(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
