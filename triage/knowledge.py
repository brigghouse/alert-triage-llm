"""A small local ATT&CK knowledge base and the retrieval step that feeds context to the model.

Retrieval is keyword overlap, not embeddings: with ~25 techniques it is exact, explainable
and needs no network (docs/adr/0002). The interface (`retrieve`) would stay the same with a vector store.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from pathlib import Path

from .models import Alert

_WORD = re.compile(r"[a-z0-9$.:/\\-]+")


@dataclass(frozen=True)
class Technique:
    id: str
    name: str
    tactic: str
    base_severity: str
    keywords: tuple[str, ...]
    benign_causes: tuple[str, ...]
    response: tuple[str, ...]


def load(path: Path | None = None) -> dict[str, Technique]:
    if path is None:
        text = resources.files("triage").joinpath("data/attack_kb.json").read_text(encoding="utf-8")
    else:
        text = path.read_text(encoding="utf-8")
    return {
        t["id"]: Technique(
            id=t["id"],
            name=t["name"],
            tactic=t["tactic"],
            base_severity=t["base_severity"],
            keywords=tuple(k.lower() for k in t["keywords"]),
            benign_causes=tuple(t["benign_causes"]),
            response=tuple(t["response"]),
        )
        for t in json.loads(text)
    }


def alert_text(alert: Alert) -> str:
    parts = [alert.rule, alert.process, alert.command_line, alert.parent_process, json.dumps(alert.raw, default=str)]
    return " ".join(p for p in parts if p).lower()


@lru_cache(maxsize=512)
def _keyword_pattern(keyword: str) -> re.Pattern[str]:
    # A keyword must not sit inside a longer word or number: "104" (log cleared) must not match the
    # "1104" at the end of a SID, and "iex" must not match "ExecutionPolicy".
    return re.compile(r"(?<![a-z0-9])" + re.escape(keyword) + r"(?![a-z0-9])")


def retrieve(alert: Alert, kb: dict[str, Technique], k: int = 3) -> list[Technique]:
    """Techniques most relevant to the alert: an explicit technique ID first, then keyword hits."""
    text = alert_text(alert)
    scored: list[tuple[float, Technique]] = []
    for tech in kb.values():
        score = sum(1 for kw in tech.keywords if _keyword_pattern(kw).search(text))
        if alert.technique and (tech.id == alert.technique or tech.id.split(".")[0] == alert.technique):
            score += 10
        if score:
            scored.append((score, tech))
    scored.sort(key=lambda s: (-s[0], s[1].id))
    return [t for _, t in scored[:k]]
