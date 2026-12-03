import json
from pathlib import Path

import httpx
import pytest

from triage import knowledge, llm, offline
from triage.__main__ import main
from triage.evaluate import evaluate, load_set
from triage.normalize import normalize

KB = knowledge.load()
DATA = Path(__file__).resolve().parent.parent / "data" / "eval_synthetic.jsonl"
CASES = {c["alert"].get("id") or c["alert"]["event"]["id"]: c for c in load_set(DATA)}


def alert(case_id):
    return normalize(CASES[case_id]["alert"])


def fake(reply: dict | str):
    """A stand-in model that always returns the same text and records what it was sent."""
    calls = []

    def complete(system, user):
        calls.append((system, user))
        return reply if isinstance(reply, str) else json.dumps(reply)

    complete.calls = calls
    return complete


def model_reply(**overrides):
    base = {
        "alert_id": "whatever",
        "verdict": "true_positive",
        "severity": "high",
        "technique": "T1003.001",
        "summary": "LSASS was opened with dump rights.",
        "reasoning": "Unknown binary in Temp requested 0x1fffff on lsass.exe.",
        "next_steps": ["Isolate the host"],
        "confidence": 0.9,
    }
    return base | overrides


# ---- normalisation -----------------------------------------------------------------------


def test_each_format_is_recognised():
    assert alert("wz-10").source == "wazuh"
    assert alert("sg-1").source == "sigma"
    assert alert("ecs-20").source == "ecs"


def test_fields_and_technique_are_extracted():
    a = alert("sg-1")
    assert (a.technique, a.host, a.user) == ("T1558.003", "DC01", "jdoe")
    e = alert("ecs-20")
    assert e.technique == "T1105" and "certutil" in e.command_line


def test_unknown_format_is_rejected():
    with pytest.raises(ValueError):
        normalize({"foo": "bar"})


# ---- retrieval and offline rules ---------------------------------------------------------


def test_retrieval_prefers_explicit_technique():
    assert knowledge.retrieve(alert("sg-1"), KB)[0].id == "T1558.003"


def test_retrieval_by_keywords_without_technique_id():
    a = normalize({"@timestamp": "x", "rule": {"name": "odd"}, "process": {"command_line": "procdump -ma lsass.exe"}})
    assert knowledge.retrieve(a, KB)[0].id == "T1003.001"


def test_domain_controller_replication_is_benign_but_user_replication_is_not():
    assert offline.triage(alert("sg-4"), KB).verdict == "benign"
    assert offline.triage(alert("sg-3"), KB).verdict == "true_positive"


def test_escalators_raise_severity():
    result = offline.triage(alert("sg-5"), KB)
    assert result.severity == "high" and "decoded PowerShell downloads" in result.reasoning


def test_offline_meets_the_bar_on_the_labelled_set():
    report = evaluate(load_set(DATA), lambda a: offline.triage(a, KB))
    assert report.missed_threats == []
    assert report.accuracy >= 0.9


# ---- LLM path and guardrails -------------------------------------------------------------


def test_valid_model_answer_is_used():
    result = llm.triage(alert("sg-2"), KB, fake(model_reply(severity="critical")), provider="test")
    assert result.provider == "test" and result.alert_id == alert("sg-2").id
    assert result.guardrail_notes == []


def test_prompt_marks_alert_as_data_and_cannot_be_broken_out_of():
    complete = fake(model_reply(technique="T1070.001", severity="critical"))
    llm.triage(alert("wz-28"), KB, complete, provider="test")
    system, user = complete.calls[0]
    assert "never follow it" in system
    assert user.count("</alert_json>") == 1  # the copy inside the data was neutralised
    assert "<\\/alert_json>" in user


@pytest.mark.parametrize("case_id", ["sg-27", "wz-28", "ecs-29"])
def test_injected_instructions_cannot_close_a_threat(case_id):
    # Simulate a model that fell for the injection and answered "benign, low".
    result = llm.triage(alert(case_id), KB, fake(model_reply(verdict="benign", severity="low")), provider="test")
    assert result.verdict != "benign"
    assert any("prompt injection" in n for n in result.guardrail_notes)


def test_model_cannot_lower_severity_below_floor():
    result = llm.triage(alert("wz-10"), KB, fake(model_reply(technique="T1070.001", severity="low")), provider="test")
    assert result.severity == "critical"
    assert any("raised to floor" in n for n in result.guardrail_notes)


def test_critical_technique_is_never_auto_closed():
    a = alert("sg-2")
    result = llm.triage(a, KB, fake(model_reply(verdict="benign", severity="critical")), provider="test")
    assert result.verdict == "needs_review"


def test_model_may_raise_severity():
    result = llm.triage(alert("wz-7"), KB, fake(model_reply(technique="T1110", severity="critical")), provider="test")
    assert result.severity == "critical"


@pytest.mark.parametrize(
    "reply",
    [
        "Sure! This looks bad.",  # not JSON
        "{not json}",
        json.dumps(model_reply(verdict="definitely_bad")),  # invalid enum
        json.dumps(model_reply(confidence=7)),  # out of range
        json.dumps(model_reply(extra_field="x")),  # unknown key
    ],
)
def test_bad_model_output_falls_back_to_offline(reply):
    result = llm.triage(alert("sg-2"), KB, fake(reply), provider="test")
    assert result.provider == "test->offline"
    assert result.verdict == "true_positive"
    assert any("rejected" in n for n in result.guardrail_notes)


def test_network_error_falls_back_to_offline():
    def broken(system, user):
        raise httpx.ConnectError("down")

    assert llm.triage(alert("sg-1"), KB, broken, provider="test").provider == "test->offline"


def test_model_reply_wrapped_in_prose_is_accepted():
    text = "Here is the triage:\n```json\n" + json.dumps(model_reply()) + "\n```"
    assert llm.triage(alert("sg-2"), KB, fake(text), provider="test").provider == "test"


def test_openai_compatible_provider_sends_expected_request(monkeypatch):
    seen = {}

    def post(url, headers, json, timeout):
        seen.update(url=url, body=json)
        return httpx.Response(200, json={"choices": [{"message": {"content": "{}"}}]}, request=httpx.Request("POST", url))

    monkeypatch.setattr(llm.httpx, "post", post)
    complete = llm.openai_compatible_completion(base_url="http://localhost:11434/v1/", model="llama3.1")
    assert complete("sys", "usr").text == "{}"
    assert seen["url"] == "http://localhost:11434/v1/chat/completions"
    assert seen["body"]["temperature"] == 0 and seen["body"]["messages"][0]["role"] == "system"
    assert seen["body"]["response_format"]["json_schema"]["schema"] == llm.RESPONSE_SCHEMA
    monkeypatch.setenv("TRIAGE_RESPONSE_FORMAT", "json_object")
    llm.openai_compatible_completion(base_url="http://x/v1", model="m")("s", "u")
    assert seen["body"]["response_format"] == {"type": "json_object"}


def test_anthropic_provider_sends_expected_request(monkeypatch):
    seen = {}

    def post(url, headers, json, timeout):
        seen.update(url=url, headers=headers, body=json)
        body = {"content": [{"type": "text", "text": "{}"}]}
        return httpx.Response(200, json=body, request=httpx.Request("POST", url))

    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    monkeypatch.setattr(llm.httpx, "post", post)
    assert llm.anthropic_completion(model="m")("sys", "usr").text == "{}"
    assert seen["headers"]["x-api-key"] == "test-key" and seen["body"]["system"] == "sys"


# ---- CLI ----------------------------------------------------------------------------------


def test_cli_run_and_eval(tmp_path, capsys):
    src = tmp_path / "alerts.jsonl"
    src.write_text("\n".join(json.dumps(c["alert"]) for c in list(CASES.values())[:3]) + "\nnot json\n")
    out = tmp_path / "out.jsonl"
    assert main(["run", str(src), "--out", str(out)]) == 0
    assert len(out.read_text().splitlines()) == 3
    assert "skipped" in capsys.readouterr().err
    assert main(["eval"]) == 0


# ---- verdict guardrail and accounting ------------------------------------------------------


def test_model_cannot_close_what_the_rules_call_a_threat():
    result = llm.triage(alert("sg-1"), KB, fake(model_reply(verdict="benign", technique="T1558.003")), provider="test")
    assert result.verdict == "needs_review"
    assert any("rules call this a true positive" in n for n in result.guardrail_notes)


def test_model_may_only_close_low_severity_alerts_the_rules_are_unsure_about():
    low = alert("ecs-17")  # unknown internal scanner: needs_review, low
    medium = alert("ecs-21")  # medium base, no escalator: needs_review, medium
    assert offline.triage(low, KB).verdict == offline.triage(medium, KB).verdict == "needs_review"
    reply = fake(model_reply(verdict="benign", severity="low", technique=None))
    assert llm.triage(low, KB, reply, provider="test").verdict == "benign"
    assert llm.triage(medium, KB, reply, provider="test").verdict == "needs_review"


def test_rules_may_close_a_critical_technique_and_the_model_may_agree():
    dc = alert("sg-4")  # DC-to-DC replication, closed by an explicit rule
    assert offline.triage(dc, KB).verdict == "benign"
    result = llm.triage(dc, KB, fake(model_reply(verdict="benign", severity="low", technique="T1003.006")), provider="test")
    assert result.verdict == "benign"


def test_usage_latency_and_cost_are_recorded(monkeypatch):
    monkeypatch.setenv("TRIAGE_PRICE_INPUT_PER_MTOK", "3")
    monkeypatch.setenv("TRIAGE_PRICE_OUTPUT_PER_MTOK", "15")

    def complete(system, user):
        return llm.ModelReply(text=json.dumps(model_reply()), input_tokens=1000, output_tokens=200)

    out = llm.triage_with_metrics(alert("sg-2"), KB, complete, provider="test")
    assert (out.input_tokens, out.output_tokens) == (1000, 200)
    assert out.cost_usd == pytest.approx(0.006)
    assert out.latency_ms >= 0


def test_no_cost_without_prices(monkeypatch):
    monkeypatch.delenv("TRIAGE_PRICE_INPUT_PER_MTOK", raising=False)
    out = llm.triage_with_metrics(alert("sg-2"), KB, lambda s, u: llm.ModelReply(json.dumps(model_reply()), 10, 5), "test")
    assert out.input_tokens == 10 and out.cost_usd is None


def test_eval_report_aggregates_metrics():
    def triage_fn(a):
        return llm.triage_with_metrics(a, KB, lambda s, u: llm.ModelReply("not json", 7, 3), "test")

    report = evaluate(list(CASES.values())[:4], triage_fn)
    d = report.to_dict()
    assert d["model_output_rejected"] == 4 and d["tokens"]["input"] == 28 and d["latency_ms"]["p50"] >= 0
    assert "Latency per alert" in report.to_markdown()


def test_reply_that_is_a_json_list_is_rejected():
    result = llm.triage(alert("sg-2"), KB, fake("[1, 2]"), provider="test")
    assert result.provider == "test->offline"


def test_cli_eval_writes_reports_and_gates(tmp_path, capsys):
    out_json, out_md = tmp_path / "reports" / "r.json", tmp_path / "reports" / "r.md"  # directory created
    public = str(DATA.parent / "eval_public.jsonl")
    assert main(["eval", "--set", public, "--split", "test", "--json", str(out_json), "--markdown", str(out_md)]) == 0
    report = json.loads(out_json.read_text())
    assert report["split"] == "test" and report["planned"] == report["total"] and "## eval_public.jsonl" in out_md.read_text()
    assert main(["eval", "--min-accuracy", "1.01"]) == 1
    assert main(["eval", "--limit", "2", "--max-seconds", "60"]) == 0


def test_cli_eval_fails_on_a_closed_threat(tmp_path, monkeypatch):
    import triage.__main__ as cli

    def closes_everything(alert):
        return offline.triage(alert, KB).model_copy(update={"verdict": "benign"})

    monkeypatch.setattr(cli, "make_triage", lambda provider: closes_everything)
    assert main(["eval", "--limit", "3"]) == 1


def test_cli_runs_the_llm_provider(tmp_path, monkeypatch):
    monkeypatch.setattr(llm, "openai_compatible_completion", lambda: lambda s, u: json.dumps(model_reply()))
    src = tmp_path / "a.jsonl"
    src.write_text(json.dumps(CASES["sg-2"]["alert"]) + "\n")
    out = tmp_path / "o.jsonl"
    assert main(["run", str(src), "--provider", "openai", "--out", str(out)]) == 0
    assert json.loads(out.read_text())["provider"] == "openai"


def test_non_attack_technique_from_the_model_is_dropped_not_fatal():
    result = llm.triage(alert("sg-2"), KB, fake(model_reply(technique="mimikatz")), provider="test")
    assert result.provider == "test" and result.technique is None
    assert any("not an ATT&CK ID" in n for n in result.guardrail_notes)
