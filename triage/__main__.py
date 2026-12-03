"""Command line.

python -m triage run alerts.jsonl [--provider offline|anthropic|openai] [--out results.jsonl]
python -m triage eval [--provider ...] [--min-accuracy 0.8]
"""

from __future__ import annotations

import argparse
import json
import sys
from functools import partial
from pathlib import Path

from . import knowledge, llm, offline
from .evaluate import evaluate, load_set
from .normalize import normalize

DEFAULT_SET = Path(__file__).resolve().parent.parent / "data" / "eval_set.jsonl"


def make_triage(provider: str):
    kb = knowledge.load()
    if provider == "offline":
        return partial(offline.triage, kb=kb)
    complete = llm.anthropic_completion() if provider == "anthropic" else llm.openai_compatible_completion()
    return partial(llm.triage, kb=kb, complete=complete, provider=provider)


def cmd_run(args) -> int:
    triage = make_triage(args.provider)
    out = open(args.out, "w", encoding="utf-8") if args.out else sys.stdout
    try:
        for n, line in enumerate(Path(args.alerts).read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            try:
                result = triage(normalize(json.loads(line)))
            except (json.JSONDecodeError, ValueError) as exc:
                print(f"line {n}: skipped ({exc})", file=sys.stderr)
                continue
            out.write(result.model_dump_json() + "\n")
    finally:
        if out is not sys.stdout:
            out.close()
    return 0


def cmd_eval(args) -> int:
    report = evaluate(load_set(Path(args.set)), make_triage(args.provider))
    print(f"provider: {args.provider}\n")
    print(report.to_markdown())
    if report.missed_threats:
        print("\nFAIL: a true positive was closed as benign", file=sys.stderr)
        return 1
    if report.accuracy < args.min_accuracy:
        print(f"\nFAIL: accuracy {report.accuracy:.0%} below {args.min_accuracy:.0%}", file=sys.stderr)
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="triage", description="Triage security alerts with or without an LLM.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("run", "eval"):
        p = sub.add_parser(name)
        p.add_argument("--provider", choices=["offline", "anthropic", "openai"], default="offline")
    run = sub.choices["run"]
    run.add_argument("alerts", help="JSON Lines file, one Wazuh, Sigma or ECS alert per line")
    run.add_argument("--out")
    ev = sub.choices["eval"]
    ev.add_argument("--set", default=str(DEFAULT_SET))
    ev.add_argument("--min-accuracy", type=float, default=0.8)
    args = parser.parse_args(argv)
    return cmd_run(args) if args.cmd == "run" else cmd_eval(args)


if __name__ == "__main__":
    raise SystemExit(main())
