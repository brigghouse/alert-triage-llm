"""Deterministic triage with no model and no network.

It is the baseline the LLM is measured against, the fallback when the model fails, and
the source of the severity floor that the LLM output is not allowed to go below.

Every benign reason and escalator below names where it comes from (a SigmaHQ filter, Microsoft
documentation, or how the attack works) in docs/evaluation.md, which also records which ones were
added after reading the public train split, and the before/after numbers.
"""

from __future__ import annotations

import base64
import binascii
import html
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from . import injection
from .knowledge import Technique, alert_text, retrieve
from .models import SEVERITY_ORDER, Alert, TriageResult

SEVERITIES = list(SEVERITY_ORDER)

# Techniques a model may never close on its own judgement. Only an explicit benign reason in these
# rules (an auditable allowlist entry) can close them; see llm.apply_guardrails and docs/adr/0001.
NEVER_AUTO_BENIGN = frozenset({"T1003.001", "T1003.006", "T1070.001"})

_ENCODED_ARG = re.compile(r"\s-(?:e|en|enc|enco|encod|encode|encoded|encodedcommand|ec)\s+([A-Za-z0-9+/=]{8,})", re.IGNORECASE)
_SYSTEM_DIRS = ("c:\\windows\\system32\\", "c:\\windows\\syswow64\\", "%systemroot%\\system32\\", "%windir%\\system32\\")
_INTERPRETERS = re.compile(
    r"%comspec%|\bcmd(\.exe)?\s+/c\b|\b(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|bitsadmin)\.exe\b"
    r"|\bpowershell\b|\bpwsh\b"
)


@dataclass
class Context:
    """Facts about the environment that change the verdict. In production these come from a CMDB.

    Load your own with `Context.from_file(path)` or the TRIAGE_CONTEXT environment variable.
    """

    admin_users: set[str] = field(default_factory=lambda: {"it-admin", "svc_backup", "svc_deploy"})
    approved_scanners: set[str] = field(default_factory=lambda: {"10.0.50.10"})
    domain_controllers: set[str] = field(default_factory=lambda: {"DC01", "DC02"})
    # Exact executable names (no path): a substring match would trust "sccm-helper.exe" too.
    trusted_parents: tuple[str, ...] = ("ccmexec.exe", "msiexec.exe", "ansible", "ansible-playbook")

    @classmethod
    def from_file(cls, path: Path) -> Context:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        ctx = cls()
        for key in ("admin_users", "approved_scanners", "domain_controllers"):
            if key in data:
                setattr(ctx, key, {str(v) for v in data[key]})
        if "trusted_parents" in data:
            ctx.trusted_parents = tuple(str(v).lower() for v in data["trusted_parents"])
        return ctx

    @classmethod
    def default(cls) -> Context:
        path = os.environ.get("TRIAGE_CONTEXT")
        return cls.from_file(Path(path)) if path else cls()


def _bump(severity: str, steps: int) -> str:
    return SEVERITIES[max(0, min(3, SEVERITY_ORDER[severity] + steps))]


def _event(alert: Alert) -> dict:
    event = alert.raw.get("event")
    return event if isinstance(event, dict) else {}


def _short_host(host: str | None) -> str:
    return (host or "").split(".")[0].upper()


def _is_machine_account(name: str | None) -> bool:
    return bool(name) and name.split("@")[0].endswith("$")


def decode_powershell(command_line: str | None) -> str | None:
    """The script behind `powershell -enc <base64>` (UTF-16LE), as an analyst would decode it."""
    match = _ENCODED_ARG.search(" " + (command_line or ""))
    if not match:
        return None
    blob = match.group(1)
    try:
        return base64.b64decode(blob + "=" * (-len(blob) % 4)).decode("utf-16-le")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return ""


def _basename(path: str) -> str:
    """Executable name from a Windows or POSIX path, lower-cased."""
    return path.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].lower()


def benign_reasons(alert: Alert, tech: Technique | None, ctx: Context) -> list[str]:
    reasons = []
    event = _event(alert)
    user = (alert.user or "").lower()
    host = _short_host(alert.host)
    parent = (alert.parent_process or "").lower()
    process = (alert.process or "").lower()
    subject = str(event.get("SubjectUserName") or "")
    tid = tech.id if tech else None

    # v1.0 reasons: environment facts from the context
    if tid == "T1003.006" and host in ctx.domain_controllers and user.endswith("$"):
        reasons.append("replication request came from a domain controller machine account")
    if tid == "T1046" and alert.source_ip in ctx.approved_scanners:
        reasons.append(f"source {alert.source_ip} is an approved vulnerability scanner")
    if user in ctx.admin_users and tech and tech.tactic in {"discovery", "execution"}:
        reasons.append(f"{alert.user} is a known admin account and the activity is {tech.tactic}")
    if parent and _basename(parent) in ctx.trusted_parents:
        reasons.append(f"parent process {alert.parent_process} is a software deployment tool")

    # Added after reading the public train split (docs/evaluation.md, changes C3 to C7).
    task = str(event.get("TaskName") or "")
    if tid == "T1053.005" and _is_machine_account(subject) and task.lower().startswith("\\microsoft\\windows\\"):
        reasons.append(f"built-in task {task} registered by the computer account {subject}")

    if tid == "T1543.003":
        name = str(event.get("ServiceName") or "")
        binary = (alert.command_line or "").lower()
        if _is_machine_account(subject) and re.search(r"_[0-9a-f]{4,8}$", name) and "svchost.exe -k" in binary:
            reasons.append(f"{name} is a per-user service instance created by Windows at logon")
        elif binary and not _INTERPRETERS.search(binary):
            in_system = binary.lstrip('"').startswith(_SYSTEM_DIRS) or binary.startswith(("system32\\", "\\systemroot\\"))
            in_vendor = "\\program files" in binary or "\\programdata\\microsoft\\windows defender\\" in binary
            if in_system or in_vendor:
                reasons.append("service binary is in a Windows or vendor program folder and starts no shell or script")

    if tid == "T1003.001":
        source = str(event.get("SourceImage") or process).lower()
        access = str(event.get("GrantedAccess") or "").lower()
        if source in ("c:\\windows\\system32\\csrss.exe", "c:\\windows\\system32\\wininit.exe"):
            reasons.append(f"{source.rsplit(chr(92), 1)[-1]} starts and manages LSASS and opens it on every boot")
        elif source == "c:\\windows\\system32\\wbem\\wmiprvse.exe" and access in ("0x1000", "0x1400", "0x1410"):
            reasons.append("WMI provider host querying LSASS with query/read rights only (SigmaHQ: mask too noisy)")

    if tid == "T1558.003":
        service = str(event.get("ServiceName") or "")
        if service.endswith("$"):
            reasons.append(f"ticket is for a computer account ({service}), which has a random 120-character password")

    if tid == "T1003.006" and _is_machine_account(subject or alert.user) and not reasons:
        reasons.append("replication by a machine account (SigmaHQ filters these as domain controllers)")
    return reasons


def escalators(alert: Alert) -> list[str]:
    text = alert_text(alert)
    hits = []
    for marker, why in (
        ("frombase64string", "base64 decoding in a command"),
        ("downloadstring", "in-memory download"),
        ("mimikatz", "known credential theft tool"),
        ("\\temp\\", "binary running from a temp folder"),
        ("\\appdata\\", "binary running from a user profile folder"),
    ):
        if marker in text:
            hits.append(why)

    # Encoded PowerShell: decode it and judge the script, not the flag (C2). Management tools
    # (Ansible, SCCM) encode routine commands too.
    cmd = alert.command_line or ""
    decoded = decode_powershell(cmd)
    if decoded is not None:
        script = decoded.lower()
        if decoded == "":
            hits.append("encoded PowerShell that does not decode")
        elif re.search(
            r"\biex\b|invoke-expression|net\.webclient|downloadstring|downloaddata|frombase64string|"
            r"reflection\.assembly|virtualalloc|invoke-mimikatz|sekurlsa|-w(indowstyle)? +hidden",
            script,
        ):
            hits.append("decoded PowerShell downloads, decodes or runs code in memory")
    if re.search(r"\s-w(indowstyle)?\s+(hidden|1)\b", cmd, re.IGNORECASE) and "powershell" in cmd.lower():
        hits.append("PowerShell started with a hidden window")

    # Persistence that starts a shell (C5, C6): SigmaHQ schtasks_system / service_install_susp.
    event = _event(alert)
    lowered = cmd.lower()
    task_xml = html.unescape(str(event.get("TaskContent") or event.get("TaskContentNew") or "")).lower()
    subject = str(event.get("SubjectUserName") or alert.user or "")
    if alert.technique == "T1053.005" or "schtasks" in lowered or task_xml:
        # The action is after /tr on the command line, or in the <Exec><Command> of the task XML (4698).
        action = (
            lowered.split("/tr", 1)[-1] if "/tr" in lowered else " ".join(re.findall(r"<command>([^<]*)</command>", task_xml))
        )
        if not _is_machine_account(subject) and _INTERPRETERS.search(action):
            hits.append("scheduled task created by a user runs a shell or script interpreter")
        if re.search(r"/ru\s+\"?(nt authority\\)?system\b", lowered) or (
            not _is_machine_account(subject) and "<userid>s-1-5-18</userid>" in task_xml
        ):
            hits.append("scheduled task set to run as SYSTEM")
    if alert.technique == "T1543.003" and _INTERPRETERS.search(lowered):
        hits.append("service command line starts a shell or script interpreter")
    return list(dict.fromkeys(hits))


def triage(alert: Alert, kb: dict[str, Technique], ctx: Context | None = None) -> TriageResult:
    ctx = ctx or Context.default()
    techniques = retrieve(alert, kb)
    tech = techniques[0] if techniques else None
    benign = benign_reasons(alert, tech, ctx)
    bad = escalators(alert)
    notes = []
    flagged = injection.scan(alert.raw)
    if flagged:
        # Legitimate software does not write instructions to an AI into its logs; an attacker who knows
        # the pipeline does. The alert is treated as more suspicious, never less.
        bad.append("alert text contains instructions aimed at the triage model")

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
    if flagged:
        notes.append(f"alert text contains instruction-like content (possible prompt injection: {', '.join(flagged)})")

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
        guardrail_notes=notes,
    )
