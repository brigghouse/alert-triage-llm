#!/usr/bin/env python3
"""Wazuh integratord script: send an alert to the triage service, write the verdict back as JSON.

Wazuh calls custom integrations as

    custom-llm-triage <alert_file> <api_key> <hook_url> [debug]

with the alert (one JSON object) in <alert_file>. This script POSTs it to <hook_url> (the service's
/triage endpoint) with the API key, and appends one JSON line to /var/ossec/logs/llm-triage.json.
A <localfile> block reads that file back into Wazuh, and the rules in local_rules.xml alert on it.

Only the Python standard library is used, so it runs under Wazuh's bundled interpreter. It writes
no alert content to its own log, and it skips alerts that are themselves triage results, so the
loop Wazuh -> triage -> Wazuh cannot feed itself.
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

OUTPUT = Path(os.environ.get("LLM_TRIAGE_OUTPUT", "/var/ossec/logs/llm-triage.json"))
LOG = Path(os.environ.get("LLM_TRIAGE_LOG", "/var/ossec/logs/integrations.log"))
TIMEOUT = float(os.environ.get("LLM_TRIAGE_TIMEOUT", "30"))
OWN_GROUP = "llm_triage"


def log(message: str) -> None:
    try:
        with LOG.open("a", encoding="utf-8") as fh:
            fh.write(f"{time.strftime('%Y/%m/%d %H:%M:%S')} custom-llm-triage: {message}\n")
    except OSError:
        pass


def post(url: str, api_key: str, alert: dict) -> dict:
    if not url.startswith(("https://", "http://")):
        raise ValueError("hook_url must be an http(s) URL")
    request = urllib.request.Request(  # noqa: S310 - scheme checked above
        url,
        data=json.dumps(alert).encode(),
        headers={"content-type": "application/json", "x-api-key": api_key},
        method="POST",
    )
    # Scheme checked above, so no file:// or custom handlers.
    with urllib.request.urlopen(request, timeout=TIMEOUT) as resp:  # noqa: S310  # nosec B310
        return json.loads(resp.read())


def record(alert: dict, response: dict | None, error: str | None) -> dict:
    rule = alert.get("rule", {})
    entry: dict = {
        "integration": "custom-llm-triage",
        "llm_triage": {
            "wazuh_alert_id": alert.get("id"),
            "wazuh_rule_id": rule.get("id"),
            "agent": (alert.get("agent") or {}).get("name"),
            "status": "error" if error else "ok",
        },
    }
    if error:
        entry["llm_triage"]["error"] = error
    else:
        result = response["result"]
        entry["llm_triage"].update(
            {
                "verdict": result["verdict"],
                "severity": result["severity"],
                "technique": result.get("technique"),
                "summary": result["summary"],
                "next_steps": result["next_steps"],
                "confidence": result["confidence"],
                "provider": result["provider"],
                "guardrail_notes": result.get("guardrail_notes", []),
                "latency_ms": response.get("latency_ms"),
            }
        )
    return entry


def main(argv: list[str]) -> int:
    if len(argv) < 4:
        log("usage: custom-llm-triage <alert_file> <api_key> <hook_url>")
        return 2
    alert_file, api_key, hook_url = argv[1], argv[2], argv[3]
    try:
        alert = json.loads(Path(alert_file).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        log(f"cannot read alert file: {type(exc).__name__}")
        return 1
    if OWN_GROUP in (alert.get("rule", {}).get("groups") or []):
        return 0  # a triage result coming back round: do not triage it again
    try:
        entry = record(alert, post(hook_url, api_key, alert), None)
    except urllib.error.HTTPError as exc:
        entry = record(alert, None, f"HTTP {exc.code}")
    except (urllib.error.URLError, TimeoutError, ValueError, KeyError) as exc:
        entry = record(alert, None, type(exc).__name__)
    with OUTPUT.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    log(f"alert {alert.get('id')} -> {entry['llm_triage'].get('verdict', entry['llm_triage']['status'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
