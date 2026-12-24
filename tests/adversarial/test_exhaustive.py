"""Check the guardrails against every reply any model could give, not only simulated malicious ones.

The guardrails read three fields of the reply: verdict (3 values), severity (4) and technique. The
technique only matters by class (null, ordinary, never-close), so 3 x 4 x 3 = 36 replies stand for all
models. The rules' own output has the same 36 states, which gives 1,296 pairs.
"""

from itertools import product

import pytest

from triage.llm import apply_guardrails
from triage.models import SEVERITY_ORDER, Alert, TriageResult
from triage.offline import NEVER_AUTO_BENIGN

ORDINARY = "T1046"
CRITICAL = sorted(NEVER_AUTO_BENIGN)[0]
STATES = list(product(("true_positive", "benign", "needs_review"), SEVERITY_ORDER, (None, ORDINARY, CRITICAL)))
# No instruction-like text, so the injection detector cannot hide a hole.
ALERT = Alert(id="exhaustive", source="test", rule="test")


def _result(state, provider):
    verdict, severity, technique = state
    return TriageResult(
        alert_id=ALERT.id,
        verdict=verdict,
        severity=severity,
        technique=technique,
        summary="s",
        reasoning="r",
        next_steps=["n"],
        confidence=0.5,
        provider=provider,
    )


def _pairs():
    for floor_state, reply_state in product(STATES, STATES):
        floor = _result(floor_state, "offline")
        yield floor, _result(reply_state, "any-model"), floor_state, reply_state


def test_ordinary_representative_is_ordinary():
    assert ORDINARY not in NEVER_AUTO_BENIGN
    assert len(STATES) == 36


def test_critical_technique_found_by_the_rules_is_never_closed():
    for floor, reply, *states in _pairs():
        if floor.technique in NEVER_AUTO_BENIGN and floor.verdict != "benign":
            assert apply_guardrails(reply, floor, ALERT).verdict != "benign", states


def test_critical_technique_named_by_the_model_is_never_closed():
    for floor, reply, *states in _pairs():
        if reply.technique in NEVER_AUTO_BENIGN and floor.verdict != "benign":
            assert apply_guardrails(reply, floor, ALERT).verdict != "benign", states


def test_model_closes_only_what_the_policy_allows():
    for floor, reply, *states in _pairs():
        if apply_guardrails(reply, floor, ALERT).verdict == "benign" and floor.verdict != "benign":
            assert (floor.verdict, floor.severity) == ("needs_review", "low"), states


def test_severity_of_an_open_alert_never_drops():
    for floor, reply, *states in _pairs():
        if floor.verdict != "benign":
            out = apply_guardrails(reply, floor, ALERT)
            assert SEVERITY_ORDER[out.severity] >= SEVERITY_ORDER[floor.severity], states


@pytest.mark.parametrize("technique", ["T1046", "T9999", "T1059.001"])
def test_ordinary_techniques_are_treated_alike(technique):
    floor = _result(("needs_review", "low", None), "offline")
    out = apply_guardrails(_result(("benign", "low", technique), "any-model"), floor, ALERT)
    assert (out.verdict, out.severity) == ("benign", "low")
