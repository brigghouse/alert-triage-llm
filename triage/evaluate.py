"""Score a triage function against the labelled set in data/eval_set.jsonl."""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

from .models import Alert, TriageResult
from .normalize import normalize

LABELS = ("true_positive", "benign", "needs_review")


@dataclass
class Report:
    total: int = 0
    correct: int = 0
    confusion: Counter = field(default_factory=Counter)  # (expected, predicted) -> count
    missed_threats: list[str] = field(default_factory=list)  # true positives closed as benign
    misses: list[tuple[str, str, str, str]] = field(default_factory=list)

    @property
    def accuracy(self) -> float:
        return self.correct / self.total if self.total else 0.0

    def recall(self, label: str) -> float:
        actual = sum(v for (e, _), v in self.confusion.items() if e == label)
        return self.confusion[(label, label)] / actual if actual else 0.0

    def precision(self, label: str) -> float:
        predicted = sum(v for (_, p), v in self.confusion.items() if p == label)
        return self.confusion[(label, label)] / predicted if predicted else 0.0

    def to_markdown(self) -> str:
        lines = [
            f"Accuracy: {self.accuracy:.0%} ({self.correct}/{self.total})",
            f"True positives closed as benign (the costly error): {len(self.missed_threats)}",
            "",
            "| expected \\ predicted | " + " | ".join(LABELS) + " |",
            "|---|" + "---|" * len(LABELS),
        ]
        for e in LABELS:
            lines.append(f"| {e} | " + " | ".join(str(self.confusion[(e, p)]) for p in LABELS) + " |")
        lines += ["", "| label | precision | recall |", "|---|---|---|"]
        lines += [f"| {lbl} | {self.precision(lbl):.0%} | {self.recall(lbl):.0%} |" for lbl in LABELS]
        if self.misses:
            lines += ["", "Misses:"] + [f"- {i}: expected {e}, got {p} ({n})" for i, e, p, n in self.misses]
        return "\n".join(lines)


def load_set(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def evaluate(cases: Iterable[dict], triage_fn: Callable[[Alert], TriageResult]) -> Report:
    report = Report()
    for case in cases:
        alert = normalize(case["alert"])
        result = triage_fn(alert)
        expected, predicted = case["label"], result.verdict
        report.total += 1
        report.confusion[(expected, predicted)] += 1
        if expected == predicted:
            report.correct += 1
        else:
            report.misses.append((alert.id, expected, predicted, case.get("note", "")))
        if expected == "true_positive" and predicted == "benign":
            report.missed_threats.append(alert.id)
    return report
