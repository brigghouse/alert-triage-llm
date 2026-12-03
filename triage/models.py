"""Data shapes shared by every part of the pipeline."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

Verdict = Literal["true_positive", "benign", "needs_review"]
Severity = Literal["low", "medium", "high", "critical"]
SEVERITY_ORDER: dict[str, int] = {"low": 0, "medium": 1, "high": 2, "critical": 3}


class Alert(BaseModel):
    """One alert, normalised from Wazuh, Sigma or ECS so the rest of the code sees one format."""

    id: str
    source: str
    rule: str
    technique: str | None = None
    host: str | None = None
    user: str | None = None
    process: str | None = None
    command_line: str | None = None
    parent_process: str | None = None
    source_ip: str | None = None
    timestamp: str | None = None
    raw: dict = Field(default_factory=dict, repr=False)


class TriageResult(BaseModel):
    """What an analyst needs to decide the next step. Unknown fields from a model are rejected."""

    model_config = ConfigDict(extra="forbid")

    alert_id: str
    verdict: Verdict
    severity: Severity
    technique: str | None = Field(default=None, pattern=r"^T\d{4}(\.\d{3})?$")
    summary: str = Field(min_length=1, max_length=600)
    reasoning: str = Field(min_length=1, max_length=1500)
    next_steps: list[str] = Field(min_length=1, max_length=8)
    confidence: float = Field(ge=0, le=1)
    provider: str = "offline"
    guardrail_notes: list[str] = Field(default_factory=list)
