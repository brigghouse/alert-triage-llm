"""Score a triage function against a labelled set (data/eval_public.jsonl or data/eval_synthetic.jsonl)."""

from __future__ import annotations

import json
import statistics
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

from .models import Alert, TriageResult
from .normalize import normalize

LABELS = ("true_positive", "benign", "needs_review")


@dataclass
class Outcome:
    """A triage result plus what it cost. Returned by `llm.triage_with_metrics`."""

    result: TriageResult
    latency_ms: float = 0.0
    input_tokens: int | None = None
    output_tokens: int | None = None
    cost_usd: float | None = None


@dataclass
class Report:
    total: int = 0
    correct: int = 0
    confusion: Counter = field(default_factory=Counter)  # (expected, predicted) -> count
    missed_threats: list[str] = field(default_factory=list)  # true positives closed as benign
    misses: list[tuple[str, str, str, str]] = field(default_factory=list)
    injection_flagged: list[str] = field(default_factory=list)
    fallbacks: int = 0
    latencies_ms: list[float] = field(default_factory=list)
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0
    usage_reported: int = 0

    @property
    def accuracy(self) -> float:
        return self.correct / self.total if self.total else 0.0

    def _count(self, expected: str | None = None, predicted: str | None = None) -> int:
        return sum(
            v
            for (e, p), v in self.confusion.items()
            if (expected is None or e == expected) and (predicted is None or p == predicted)
        )

    def recall(self, label: str) -> float:
        actual = self._count(expected=label)
        return self.confusion[(label, label)] / actual if actual else 0.0

    def precision(self, label: str) -> float:
        predicted = self._count(predicted=label)
        return self.confusion[(label, label)] / predicted if predicted else 0.0

    @property
    def benign_auto_closed(self) -> float:
        """Share of benign alerts closed without a human: the work the triage saves."""
        actual = self._count(expected="benign")
        return self.confusion[("benign", "benign")] / actual if actual else 0.0

    @property
    def review_rate(self) -> float:
        return self._count(predicted="needs_review") / self.total if self.total else 0.0

    def to_dict(self) -> dict:
        lat = sorted(self.latencies_ms)
        return {
            "total": self.total,
            "correct": self.correct,
            "accuracy": round(self.accuracy, 4),
            "true_positives_closed_as_benign": len(self.missed_threats),
            "missed_threat_ids": self.missed_threats,
            "true_positive_recall": round(self.recall("true_positive"), 4),
            "benign_auto_closed": round(self.benign_auto_closed, 4),
            "sent_to_review": round(self.review_rate, 4),
            "confusion": {f"{e}->{p}": v for (e, p), v in sorted(self.confusion.items())},
            "injection_flagged": len(self.injection_flagged),
            "model_output_rejected": self.fallbacks,
            "latency_ms": (
                {
                    "p50": round(statistics.median(lat), 1),
                    "p95": round(lat[min(len(lat) - 1, int(0.95 * len(lat)))], 1),
                    "max": round(lat[-1], 1),
                }
                if lat
                else None
            ),
            "tokens": (
                {"input": self.input_tokens, "output": self.output_tokens, "alerts_with_usage": self.usage_reported}
                if self.usage_reported
                else None
            ),
            "cost_usd": round(self.cost_usd, 6) if self.usage_reported else None,
            "misses": [{"id": i, "expected": e, "predicted": p, "note": n} for i, e, p, n in self.misses],
        }

    def to_markdown(self) -> str:
        lines = [
            f"Accuracy: {self.accuracy:.1%} ({self.correct}/{self.total})",
            f"True positives closed as benign (the costly error): {len(self.missed_threats)}",
            f"True positives escalated: {self.recall('true_positive'):.1%}",
            f"Benign alerts closed automatically: {self.benign_auto_closed:.1%}",
            f"Sent to an analyst (needs_review): {self.review_rate:.1%}",
            "",
            "| expected \\ predicted | " + " | ".join(LABELS) + " |",
            "|---|" + "---|" * len(LABELS),
        ]
        for e in LABELS:
            if self._count(expected=e):
                lines.append(f"| {e} | " + " | ".join(str(self.confusion[(e, p)]) for p in LABELS) + " |")
        if self.latencies_ms:
            d = self.to_dict()
            lines += ["", f"Latency per alert: p50 {d['latency_ms']['p50']} ms, p95 {d['latency_ms']['p95']} ms"]
            lines.append(f"Model output rejected (fell back to rules): {self.fallbacks}")
        if self.usage_reported:
            lines.append(f"Tokens: {self.input_tokens} in, {self.output_tokens} out")
        if self.misses:
            lines += ["", "Misses:"] + [f"- {i}: expected {e}, got {p} ({n[:90]})" for i, e, p, n in self.misses]
        return "\n".join(lines)


def load_set(path: Path, split: str | None = None) -> list[dict]:
    cases = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    if split:
        cases = [c for c in cases if c.get("split") == split]
    return cases


def evaluate(cases: Iterable[dict], triage_fn: Callable[[Alert], TriageResult | Outcome]) -> Report:
    report = Report()
    for case in cases:
        alert = normalize(case["alert"])
        out = triage_fn(alert)
        result = out.result if isinstance(out, Outcome) else out
        if isinstance(out, Outcome):
            report.latencies_ms.append(out.latency_ms)
            if out.input_tokens is not None:
                report.usage_reported += 1
                report.input_tokens += out.input_tokens or 0
                report.output_tokens += out.output_tokens or 0
                report.cost_usd += out.cost_usd or 0.0
        if "->offline" in result.provider:
            report.fallbacks += 1
        if any("prompt injection" in n for n in result.guardrail_notes):
            report.injection_flagged.append(alert.id)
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
