"""Turn alerts from different tools into one `Alert` shape."""

from __future__ import annotations

import hashlib
import json
import re

from .models import Alert

_TECHNIQUE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)


def _first_technique(*values: object) -> str | None:
    for value in values:
        if isinstance(value, list):
            value = " ".join(map(str, value))
        if value:
            match = _TECHNIQUE.search(str(value))
            if match:
                return match.group(0).upper()
    return None


def _stable_id(raw: dict) -> str:
    return hashlib.sha256(json.dumps(raw, sort_keys=True, default=str).encode()).hexdigest()[:12]


def _get(d: dict, dotted: str):
    """Read 'a.b.c' from nested dicts; also accept the flat key 'a.b.c' that some exports use."""
    if dotted in d:
        return d[dotted]
    node = d
    for part in dotted.split("."):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node


def from_wazuh(raw: dict) -> Alert:
    rule = raw.get("rule", {})
    win = _get(raw, "data.win.eventdata") or {}
    return Alert(
        id=str(raw.get("id") or _stable_id(raw)),
        source="wazuh",
        rule=str(rule.get("description", "unknown rule")),
        technique=_first_technique(_get(rule, "mitre.id"), rule.get("description")),
        host=_get(raw, "agent.name"),
        user=win.get("targetUserName") or win.get("user") or _get(raw, "data.srcuser"),
        process=win.get("image") or win.get("newProcessName"),
        command_line=win.get("commandLine"),
        parent_process=win.get("parentImage"),
        source_ip=win.get("ipAddress") or _get(raw, "data.srcip"),
        timestamp=raw.get("timestamp"),
        raw=raw,
    )


def from_sigma(raw: dict) -> Alert:
    """A Sigma match as emitted by soc-homelab's sigma_eval: {'rule': {...}, 'event': {...}}."""
    rule = raw.get("rule", {})
    event = raw.get("event", {})
    return Alert(
        id=str(raw.get("id") or _stable_id(raw)),
        source="sigma",
        rule=str(rule.get("title", "unknown rule")),
        technique=_first_technique(rule.get("tags"), rule.get("title")),
        host=event.get("Computer") or event.get("host"),
        user=event.get("TargetUserName") or event.get("User") or event.get("SubjectUserName"),
        process=event.get("Image") or event.get("SourceImage"),
        command_line=event.get("CommandLine"),
        parent_process=event.get("ParentImage"),
        source_ip=event.get("IpAddress") or event.get("SourceIp"),
        timestamp=event.get("UtcTime") or event.get("TimeCreated"),
        raw=raw,
    )


def from_ecs(raw: dict) -> Alert:
    return Alert(
        id=str(_get(raw, "event.id") or _stable_id(raw)),
        source="ecs",
        rule=str(_get(raw, "rule.name") or "unknown rule"),
        technique=_first_technique(_get(raw, "threat.technique.id"), _get(raw, "rule.name")),
        host=_get(raw, "host.name"),
        user=_get(raw, "user.name"),
        process=_get(raw, "process.executable"),
        command_line=_get(raw, "process.command_line"),
        parent_process=_get(raw, "process.parent.executable"),
        source_ip=_get(raw, "source.ip"),
        timestamp=raw.get("@timestamp"),
        raw=raw,
    )


def normalize(raw: dict) -> Alert:
    """Guess the format from its shape."""
    if "agent" in raw and isinstance(raw.get("rule"), dict) and "level" in raw["rule"]:
        return from_wazuh(raw)
    # ECS also has "rule" and "event", so it must be checked before Sigma; "@timestamp" is ECS-only.
    if "@timestamp" in raw or "event.id" in raw:
        return from_ecs(raw)
    if isinstance(raw.get("rule"), dict) and isinstance(raw.get("event"), dict):
        return from_sigma(raw)
    raise ValueError("unrecognised alert format (expected Wazuh, Sigma match or ECS)")
