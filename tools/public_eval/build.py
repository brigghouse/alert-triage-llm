"""Build data/eval_public.jsonl from public attack datasets.

    python tools/public_eval/fetch.py                 # download the pinned files, check SHA-256
    python tools/public_eval/build.py --candidates    # list every alert the rules raise, for labelling
    python tools/public_eval/build.py                 # write data/eval_public.jsonl

Pipeline: raw events -> detection rules (rules.py) -> deduplicated alerts -> labels (labels.json)
-> train/held-out split by source file. A candidate with no label and no exclusion stops the build,
so every case in the set has been looked at and has a written reason.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE))

from readers import iter_events  # noqa: E402
from rules import RULES, Rule  # noqa: E402

CACHE = ROOT / ".cache" / "public-datasets"
OUT = ROOT / "data" / "eval_public.jsonl"
MAX_PER_GROUP = 8  # cases per (source, rule, label): stops one noisy file from dominating the set
MAX_FIELD = 4000  # long PowerShell payloads are cut; 4000 keeps a scheduled task's full XML (its action is at the end)
DROP_FIELDS = {"Message", "_record", "Hashes", "Keywords", "Level", "Opcode", "Task", "Version", "ProviderGuid", "@version"}


def cached_path(source: dict) -> Path:
    return CACHE / source["id"].replace("/", "__")


def _norm(value: object) -> str:
    text = str(value or "").lower().replace('"', "").replace("\\\\", "\\")
    return re.sub(r"\s+", " ", text).strip()


def dedup_key(rule: Rule, e: dict) -> tuple:
    """Two hits with the same key are the same alert to an analyst (e.g. Sysmon 1 and Security 4688)."""
    proc = _norm(e.get("Image") or e.get("NewProcessName") or e.get("SourceImage")).rsplit("\\", 1)[-1]
    detail = (
        e.get("CommandLine")
        or e.get("TaskName")
        or e.get("ServiceName")
        or e.get("TargetObject")
        or e.get("Properties")
        or e.get("TargetUserName")
        or e.get("EventID")
    )
    who = _norm(e.get("TargetUserName") or e.get("SubjectUserName") or e.get("User") or e.get("SourceUser"))
    # Events with no process (log cleared, replication, tickets) are only duplicates on the same host.
    host = "" if proc else _norm(e.get("Hostname"))
    return (rule.id, proc, _norm(detail)[:200], _norm(e.get("GrantedAccess")), who if rule.id == "kerberos-rc4" else "", host)


def make_alert(case_id: str, rule: Rule, e: dict) -> dict:
    event = {}
    for key, value in e.items():
        if key in DROP_FIELDS or value in (None, "", "-"):
            continue
        if isinstance(value, str) and len(value) > MAX_FIELD:
            value = value[:MAX_FIELD] + " [truncated]"
        event[key] = value
    return {
        "id": case_id,
        "rule": {
            "title": rule.title,
            "id": rule.id,
            "level": rule.level,
            "tags": [f"attack.{rule.tactic}", f"attack.{rule.technique.lower()}"],
        },
        "event": event,
    }


def _record_tag(e: dict) -> str:
    """Line of the event in the source file: unique even where a file repeats a record number."""
    return "L" + e["_record"].rsplit("line ", 1)[-1].split(",")[0]


def candidates(sources: list[dict]) -> list[dict]:
    seen: set[tuple] = set()
    out = []
    for source in sources:
        path = cached_path(source)
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if digest != source["sha256"]:
            raise SystemExit(f"{source['id']}: SHA-256 mismatch, refusing to parse (run fetch.py again)")
        hits = []
        for e in iter_events(path, source["format"]):
            for rule in RULES:
                if rule.match(e):
                    hits.append((rule, e))
        # Prefer Sysmon process events over Security 4688 copies of the same process: they carry the parent.
        hits.sort(key=lambda h: 0 if h[1].get("Channel", "").lower().startswith("microsoft-windows-sysmon") else 1)
        for rule, e in hits:
            key = dedup_key(rule, e)
            if key in seen:
                continue
            seen.add(key)
            case_id = f"{source['id']}#{rule.id}#{_record_tag(e)}"
            out.append({"case_id": case_id, "source": source, "rule": rule, "event": e})
    return out


def assign_splits(sources: list[dict]) -> dict[str, str]:
    """Hold out one whole source file per technique (the one with the lowest SHA-256 of its id).

    Splitting by file, not by case, keeps near-identical events from one recording out of both sides.
    The rule was fixed before any triage run on this data and does not look at labels or results.
    """
    by_tech: dict[str, list[str]] = defaultdict(list)
    for s in sources:
        by_tech[s["technique"]].append(s["id"])
    split = {}
    for ids in by_tech.values():
        ordered = sorted(ids, key=lambda i: hashlib.sha256(i.encode()).hexdigest())
        for n, sid in enumerate(ordered):
            split[sid] = "test" if (n == 0 and len(ordered) > 1) else "train"
    return split


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--candidates", action="store_true", help="print unlabelled candidates as JSON lines")
    args = parser.parse_args(argv)

    sources = json.loads((HERE / "sources.json").read_text(encoding="utf-8"))
    labels = json.loads((HERE / "labels.json").read_text(encoding="utf-8")) if (HERE / "labels.json").exists() else {}
    cases, excluded = labels.get("cases", {}), labels.get("excluded", {})
    rationales = labels.get("rationales", {})

    found = candidates(sources)
    if args.candidates:
        for c in found:
            if c["case_id"] in cases or c["case_id"] in excluded:
                continue
            e = c["event"]
            brief = {
                k: e.get(k)
                for k in (
                    "EventID",
                    "Hostname",
                    "UtcTime",
                    "User",
                    "SubjectUserName",
                    "TargetUserName",
                    "Image",
                    "NewProcessName",
                    "SourceImage",
                    "GrantedAccess",
                    "ParentImage",
                    "CommandLine",
                    "TaskName",
                    "ServiceName",
                    "ImagePath",
                    "TargetObject",
                    "Details",
                    "Properties",
                    "ServiceName",
                    "IpAddress",
                )
                if e.get(k)
            }
            print(json.dumps({"case_id": c["case_id"], **{k: str(v)[:4000] for k, v in brief.items()}}))
        return 0

    missing = [c["case_id"] for c in found if c["case_id"] not in cases and c["case_id"] not in excluded]
    if missing:
        print(f"{len(missing)} candidates have no label; run with --candidates and label them:", file=sys.stderr)
        print("\n".join(missing[:20]), file=sys.stderr)
        return 1
    stale = set(cases) - {c["case_id"] for c in found}
    if stale:
        print(f"labels.json has {len(stale)} labels for cases the rules no longer raise: {sorted(stale)[:5]}", file=sys.stderr)
        return 1

    split = assign_splits(sources)
    groups: dict[tuple, int] = defaultdict(int)
    rows = []
    for c in found:
        if c["case_id"] in excluded:
            continue
        lab = cases[c["case_id"]]
        group = (c["source"]["id"], c["rule"].id, lab["label"])
        groups[group] += 1
        if groups[group] > MAX_PER_GROUP:
            continue
        src = c["source"]
        rows.append(
            {
                "label": lab["label"],
                "note": rationales[lab["why"]],
                "split": split[src["id"]],
                "technique_truth": lab.get("technique", c["rule"].technique) if lab["label"] == "true_positive" else None,
                "provenance": {
                    "dataset": src["dataset"],
                    "licence": src["licence"],
                    "file": src["path"],
                    "commit": src["commit"],
                    "record": c["event"]["_record"],
                    "event_id": c["event"].get("EventID"),
                    "metadata": src["metadata"],
                },
                "alert": make_alert(c["case_id"], c["rule"], c["event"]),
            }
        )
    OUT.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf-8")
    counts = defaultdict(int)
    for r in rows:
        counts[(r["split"], r["label"])] += 1
    print(f"wrote {len(rows)} cases to {OUT.relative_to(ROOT)} ({len(excluded)} candidates excluded): {dict(counts)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
