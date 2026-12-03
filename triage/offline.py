"""Deterministic triage with no model and no network.

It is the baseline the LLM is measured against, the fallback when the model fails, and
the source of the severity floor that the LLM output is not allowed to go below.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .knowledge import Technique, alert_text, retrieve
from .models import SEVERITY_ORDER, Alert, TriageResult

SEVERITIES = list(SEVERITY_ORDER)


@dataclass
class Context:
    """Facts about the environment that change the verdict. In production these come from a CMDB."""

    admin_users: set[str] = field(default_factory=lambda: {"it-admin", "svc_backup", "svc_deploy"})
    approved_scanners: set[str] = field(default_factory=lambda: {"10.0.50.10"})
    domain_controllers: set[str] = field(default_factory=lambda: {"DC01", "DC02"})
    trusted_parents: tuple[str, ...] = ("ccmexec.exe", "msiexec.exe", "ansible", "sccm")


def _bump(severity: str, steps: int) -> str:
    return SEVERITIES[max(0, min(3, SEVERITY_ORDER[severity] + steps))]


def benign_reasons(alert: Alert, tech: Technique | None, ctx: Context) -> list[str]:
    reasons = []
    user = (alert.user or "").lower()
    host = (alert.host or "").upper()
    parent = (alert.parent_process or "").lower()
    if tech and tech.id == "T1003.006" and host in ctx.domain_controllers and user.endswith("$"):
        reasons.append("replication request came from a domain controller machine account")
    if tech and tech.id == "T1046" and alert.source_ip in ctx.approved_scanners:
        reasons.append(f"source {alert.source_ip} is an approved vulnerability scanner")
    if user in ctx.admin_users and tech and tech.tactic in {"discovery", "execution"}:
        reasons.append(f"{alert.user} is a known admin account and the activity is {tech.tactic}")
    if any(p in parent for p in ctx.trusted_parents):
        reasons.append(f"parent process {alert.parent_process} is a software deployment tool")
    return reasons


def escalators(alert: Alert) -> list[str]:
    text = alert_text(alert)
    hits = []
    for marker, why in (
        ("-enc", "encoded PowerShell"),
        ("frombase64string", "base64 decoding in a command"),
        ("downloadstring", "in-memory download"),
        ("mimikatz", "known credential theft tool"),
        ("\\temp\\", "binary running from a temp folder"),
        ("\\appdata\\", "binary running from a user profile folder"),
    ):
        if marker in text:
            hits.append(why)
    return hits


def triage(alert: Alert, kb: dict[str, Technique], ctx: Context | None = None) -> TriageResult:
    ctx = ctx or Context()
    techniques = retrieve(alert, kb)
    tech = techniques[0] if techniques else None
    benign = benign_reasons(alert, tech, ctx)
    bad = escalators(alert)

    severity = tech.base_severity if tech else "medium"
    if bad:
        severity = _bump(severity, 1)

    if benign and not bad:
        verdict, confidence = "benign", 0.8
        severity = _bump(severity, -2)
    elif tech and (bad or SEVERITY_ORDER[tech.base_severity] >= 2):
        verdict, confidence = "true_positive", 0.75 if bad else 0.65
    else:
        verdict, confidence = "needs_review", 0.5

    name = f"{tech.name} ({tech.id})" if tech else "an unmapped technique"
    who = " on ".join(x for x in (alert.user, alert.host) if x) or "unknown user/host"
    summary = f"{alert.rule}: looks like {name} by {who}."
    reasoning = "; ".join(
        [f"matched {tech.id} {tech.name}" if tech else "no technique matched"]
        + [f"benign: {r}" for r in benign]
        + [f"suspicious: {b}" for b in bad]
    )
    steps = list(tech.response) if tech else ["Review the raw event and assign to an analyst"]
    if verdict == "benign":
        steps = ["Close as benign and record the reason", "Consider tuning the rule for this case"]

    return TriageResult(
        alert_id=alert.id,
        verdict=verdict,
        severity=severity,
        technique=tech.id if tech else alert.technique,
        summary=summary[:600],
        reasoning=reasoning[:1500],
        next_steps=steps[:8],
        confidence=confidence,
        provider="offline",
    )
