"""Structured (JSON) logging that never writes alert content.

Alert fields are attacker-controlled and often personal data (user names, host names, command lines
with secrets in them). Log lines carry only identifiers, decisions and costs. If two log lines need
correlating with the raw alert, use the alert ID, or the SHA-256 that `alert_fingerprint` gives,
which is logged at DEBUG.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import sys
import time

from .evaluate import Outcome
from .models import Alert

LOGGER = logging.getLogger("triage")
LOGGER.addHandler(logging.NullHandler())  # silent as a library until configure() is called
_RESERVED = set(vars(logging.makeLogRecord({})))


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        entry = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(record.created)) + f".{int(record.msecs):03d}Z",
            "level": record.levelname.lower(),
            "logger": record.name,
            "event": record.getMessage(),
        }
        entry.update({k: v for k, v in vars(record).items() if k not in _RESERVED and not k.startswith("_")})
        if record.exc_info and record.exc_info[0]:
            entry["error"] = record.exc_info[0].__name__  # the type only: messages can echo request bodies
        return json.dumps(entry, default=str)


def configure(level: str | None = None) -> None:
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(JsonFormatter())
    LOGGER.handlers[:] = [handler]
    LOGGER.setLevel((level or os.environ.get("TRIAGE_LOG_LEVEL", "INFO")).upper())
    LOGGER.propagate = False


def alert_fingerprint(alert: Alert) -> str:
    return hashlib.sha256(json.dumps(alert.raw, sort_keys=True, default=str).encode()).hexdigest()


def log_outcome(alert: Alert, outcome: Outcome) -> None:
    result = outcome.result
    LOGGER.info(
        "alert triaged",
        extra={
            "alert_id": alert.id,
            "alert_source": alert.source,
            "technique": result.technique,
            "verdict": result.verdict,
            "severity": result.severity,
            "provider": result.provider,
            "confidence": result.confidence,
            "latency_ms": round(outcome.latency_ms, 1),
            "input_tokens": outcome.input_tokens,
            "output_tokens": outcome.output_tokens,
            "cost_usd": outcome.cost_usd,
            "guardrail_notes": len(result.guardrail_notes),
            "injection_flagged": any("prompt injection" in n for n in result.guardrail_notes),
            "fallback": "->offline" in result.provider,
        },
    )
    if LOGGER.isEnabledFor(logging.DEBUG):
        LOGGER.debug("alert fingerprint", extra={"alert_id": alert.id, "sha256": alert_fingerprint(alert)})
