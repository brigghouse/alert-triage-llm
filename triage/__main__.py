"""Command line.

python -m triage run alerts.jsonl [--provider offline|anthropic|openai] [--out results.jsonl]
python -m triage eval [--set data/eval_public.jsonl] [--split train|test] [--provider ...]
                      [--min-accuracy 0.8] [--json report.json] [--markdown report.md]
                      [--limit N] [--max-seconds S]
python -m triage serve [--host 127.0.0.1] [--port 8080]      # needs TRIAGE_API_KEY, see service.py
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from functools import partial
from pathlib import Path

from . import knowledge, llm, log, offline
from .evaluate import Outcome, evaluate, load_set
from .normalize import normalize

DATA = Path(__file__).resolve().parent.parent / "data"
DEFAULT_SET = DATA / "eval_synthetic.jsonl"


def make_triage(provider: str):
    kb = knowledge.load()
    if provider == "offline":
        return partial(offline.triage, kb=kb)
    complete = llm.anthropic_completion() if provider == "anthropic" else llm.openai_compatible_completion()
    return partial(llm.triage_with_metrics, kb=kb, complete=complete, provider=provider)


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
            if isinstance(result, Outcome):
                result = result.result
            out.write(result.model_dump_json() + "\n")
    finally:
        if out is not sys.stdout:
            out.close()
    return 0


def cmd_eval(args) -> int:
    if args.provider != "offline":
        log.configure("WARNING")  # one JSON line per rejected model answer, on stderr
    cases = load_set(Path(args.set), args.split)
    if args.limit:
        cases = cases[: args.limit]
    planned = len(cases)
    if args.max_seconds:
        cases = _time_boxed(cases, args.max_seconds)
    report = evaluate(cases, make_triage(args.provider))
    title = f"{Path(args.set).name}" + (f" ({args.split} split)" if args.split else "")
    scope = "" if report.total == planned else f"\n\nScored {report.total} of {planned} cases (time budget {args.max_seconds}s)."
    md = f"## {title}, provider: {args.provider}\n\n{report.to_markdown()}{scope}\n"
    print(md)
    for target in (args.json, args.markdown):
        if target:
            Path(target).parent.mkdir(parents=True, exist_ok=True)
    if args.json:
        payload = {
            "set": Path(args.set).name,
            "split": args.split,
            "provider": args.provider,
            "planned": planned,
            **report.to_dict(),
        }
        Path(args.json).write_text(json.dumps(payload, indent=1) + "\n", encoding="utf-8")
    if args.markdown:
        Path(args.markdown).write_text(md, encoding="utf-8")
    if report.missed_threats:
        print("\nFAIL: a true positive was closed as benign", file=sys.stderr)
        return 1
    if report.accuracy < args.min_accuracy:
        print(f"\nFAIL: accuracy {report.accuracy:.1%} below {args.min_accuracy:.1%}", file=sys.stderr)
        return 1
    return 0


def _time_boxed(cases: list[dict], seconds: float):
    """Yield cases until the budget is spent, so a slow model still produces a (partial) report."""
    deadline = time.monotonic() + seconds
    for case in cases:
        if time.monotonic() > deadline:
            print("time budget spent, stopping early", file=sys.stderr)
            return
        yield case


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="triage", description="Triage security alerts with or without an LLM.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("run", "eval"):
        p = sub.add_parser(name)
        p.add_argument("--provider", choices=["offline", "anthropic", "openai"], default="offline")
    srv = sub.add_parser("serve", help="HTTP service (POST /triage, POST /triage/batch)")
    srv.add_argument("--host", default="127.0.0.1")
    srv.add_argument("--port", type=int, default=8080)
    run = sub.choices["run"]
    run.add_argument("alerts", help="JSON Lines file, one Wazuh, Sigma or ECS alert per line")
    run.add_argument("--out")
    ev = sub.choices["eval"]
    ev.add_argument("--set", default=str(DEFAULT_SET))
    ev.add_argument("--split", choices=["train", "test"], help="only cases from this split (public set)")
    ev.add_argument("--min-accuracy", type=float, default=0.0)
    ev.add_argument("--limit", type=int, help="score only the first N cases")
    ev.add_argument("--json", help="write the report as JSON")
    ev.add_argument("--markdown", help="write the report as Markdown")
    ev.add_argument("--max-seconds", type=float, help="stop scoring new cases after this many seconds")
    args = parser.parse_args(argv)
    if args.cmd == "serve":  # pragma: no cover - starts a server
        from .service import serve

        serve(args.host, args.port)
        return 0
    return cmd_run(args) if args.cmd == "run" else cmd_eval(args)


if __name__ == "__main__":
    raise SystemExit(main())
