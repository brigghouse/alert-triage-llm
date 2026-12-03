"""Integrity of the public evaluation set: every case is traceable, labelled with a reason and parseable."""

import json
import re
from collections import Counter
from pathlib import Path

import pytest

from triage.evaluate import load_set
from triage.normalize import normalize

ROOT = Path(__file__).resolve().parent.parent
PUBLIC = load_set(ROOT / "data" / "eval_public.jsonl")
SOURCES = {s["id"]: s for s in json.loads((ROOT / "tools" / "public_eval" / "sources.json").read_text())}


def test_set_is_big_enough_and_has_both_classes_in_both_splits():
    assert len(PUBLIC) >= 100
    counts = Counter((c["split"], c["label"]) for c in PUBLIC)
    for split in ("train", "test"):
        assert counts[(split, "true_positive")] > 0 and counts[(split, "benign")] > 0


def test_case_ids_are_unique():
    ids = [c["alert"]["id"] for c in PUBLIC]
    assert len(ids) == len(set(ids))


@pytest.mark.parametrize("case", PUBLIC, ids=lambda c: c["alert"]["id"])
def test_every_case_is_traceable_and_explained(case):
    assert case["label"] in {"true_positive", "benign"}
    assert case["split"] in {"train", "test"}
    assert len(case["note"]) > 40  # a written rationale, not a tag
    prov = case["provenance"]
    source = SOURCES[case["alert"]["id"].split("#")[0]]
    assert prov["file"] == source["path"] and prov["commit"] == source["commit"]
    assert re.fullmatch(r"[0-9a-f]{40}", prov["commit"])
    assert prov["licence"] in {"MIT", "Apache-2.0"} and "line" in prov["record"]
    assert normalize(case["alert"]).source == "sigma"


def test_split_is_by_source_file():
    split_of = {}
    for case in PUBLIC:
        source = case["alert"]["id"].split("#")[0]
        assert split_of.setdefault(source, case["split"]) == case["split"]


def test_sources_are_pinned_to_the_two_licensed_repositories():
    for s in SOURCES.values():
        assert s["url"].startswith(
            (
                "https://raw.githubusercontent.com/OTRF/Security-Datasets/",
                "https://media.githubusercontent.com/media/splunk/attack_data/",
            )
        )
        assert s["commit"] in s["url"] and re.fullmatch(r"[0-9a-f]{64}", s["sha256"])
