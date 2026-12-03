import json
import logging
import threading
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from triage import knowledge, llm, log, offline
from triage.evaluate import Outcome, load_set
from triage.service import Settings, create_app

KEY = "k" * 40
CASES = load_set(Path(__file__).resolve().parent.parent / "data" / "eval_synthetic.jsonl")
ALERT = CASES[0]["alert"]  # Kerberoasting, Sigma format


@pytest.fixture
def client():
    return TestClient(create_app(Settings(api_keys=(KEY,), max_body_bytes=4096, max_batch=3)))


def auth(key=KEY):
    return {"x-api-key": key}


def test_health_needs_no_key(client):
    assert client.get("/healthz").json() == {"status": "ok", "provider": "offline"}


@pytest.mark.parametrize("headers", [{}, {"x-api-key": "wrong"}, {"authorization": "Bearer nope"}])
def test_triage_needs_a_valid_key(client, headers):
    assert client.post("/triage", json=ALERT, headers=headers).status_code == 401


def test_bearer_token_and_key_rotation():
    other = "o" * 40
    c = TestClient(create_app(Settings(api_keys=(KEY, other))))
    assert c.post("/triage", json=ALERT, headers={"authorization": f"Bearer {other}"}).status_code == 200


def test_triage_returns_result_and_latency(client):
    body = client.post("/triage", json=ALERT, headers=auth()).json()
    assert body["result"]["alert_id"] == "sg-1" and body["result"]["verdict"] == "true_positive"
    assert body["latency_ms"] >= 0 and body["input_tokens"] is None


def test_unknown_format_is_422(client):
    assert client.post("/triage", json={"foo": "bar"}, headers=auth()).status_code == 422


def test_body_over_the_limit_is_413_with_or_without_content_length(client):
    big = {**ALERT, "pad": "x" * 5000}
    assert client.post("/triage", json=big, headers=auth()).status_code == 413

    def chunks():
        yield json.dumps(big).encode()[:3000]
        yield json.dumps(big).encode()[3000:]

    assert client.post("/triage", content=chunks(), headers={**auth(), "content-type": "application/json"}).status_code == 413


def test_bad_content_length_is_413(client):
    assert client.post("/triage", content=b"{}", headers={**auth(), "content-length": "abc"}).status_code == 413


def test_batch(client):
    body = client.post("/triage/batch", json={"alerts": [ALERT, {"foo": 1}]}, headers=auth()).json()
    assert body["results"][0]["response"]["result"]["alert_id"] == "sg-1"
    assert body["results"][1]["error"].startswith("unrecognised alert format")


def test_batch_size_is_limited(client):
    assert client.post("/triage/batch", json={"alerts": [ALERT] * 4}, headers=auth()).status_code == 413
    assert client.post("/triage/batch", json={"alerts": []}, headers=auth()).status_code == 422


def test_concurrency_cap_sheds_load():
    settings = Settings(api_keys=(KEY,), max_concurrency=1)
    release = threading.Event()
    entered = threading.Event()

    def slow(alert):
        entered.set()
        release.wait(5)
        return Outcome(offline.triage(alert, knowledge.load()), 1.0)

    c = TestClient(create_app(settings, triage_fn=slow))
    t = threading.Thread(target=lambda: c.post("/triage", json=ALERT, headers=auth()))
    t.start()
    entered.wait(5)
    assert c.post("/triage", json=ALERT, headers=auth()).status_code == 429
    release.set()
    t.join()


@pytest.mark.parametrize("keys", [(), ("short",)])
def test_weak_or_missing_key_refuses_to_start(keys):
    with pytest.raises(ValueError):
        Settings(api_keys=keys)


def test_unknown_provider_refuses_to_start():
    with pytest.raises(ValueError):
        Settings(api_keys=(KEY,), provider="magic")


def test_settings_from_env(monkeypatch):
    monkeypatch.setenv("TRIAGE_API_KEY", f"{KEY}, {'z' * 40}")
    monkeypatch.setenv("TRIAGE_MAX_BATCH", "7")
    s = Settings.from_env()
    assert s.api_keys == (KEY, "z" * 40) and s.max_batch == 7


def test_llm_provider_is_wired(monkeypatch):
    monkeypatch.setenv("TRIAGE_MODEL", "m")
    reply = llm.ModelReply("not json", input_tokens=11, output_tokens=2)
    monkeypatch.setattr(llm, "openai_compatible_completion", lambda: lambda s, u: reply)
    c = TestClient(create_app(Settings(api_keys=(KEY,), provider="openai")))
    body = c.post("/triage", json=ALERT, headers=auth()).json()
    assert body["result"]["provider"] == "openai->offline" and body["input_tokens"] == 11


def test_logs_are_json_and_never_contain_alert_content(client, capsys):
    secret = "Sup3rS3cretPassw0rd-in-a-command-line"
    alert = {
        "id": "x1",
        "rule": {"title": "PS", "tags": ["attack.t1059.001"]},
        "event": {"CommandLine": f"net use \\\\h /u:a {secret}"},
    }
    log.configure("DEBUG")  # bind the handler to the captured stderr; even at DEBUG only a hash is written
    client.post("/triage", json=alert, headers=auth())
    client.post("/triage", json=alert, headers={"x-api-key": "bad"})
    lines = [json.loads(line) for line in capsys.readouterr().err.splitlines() if line.startswith("{")]
    assert lines and secret not in json.dumps(lines)
    done = next(entry for entry in lines if entry["event"] == "alert triaged")
    assert done["alert_id"] == "x1" and done["verdict"] and "latency_ms" in done
    assert any(entry["event"] == "request rejected" for entry in lines)
    assert any(entry["event"] == "alert fingerprint" and len(entry["sha256"]) == 64 for entry in lines)


def test_formatter_keeps_only_the_exception_type():
    record = logging.LogRecord("triage", logging.ERROR, __file__, 1, "boom", None, None)
    try:
        raise RuntimeError("secret detail")
    except RuntimeError:
        import sys

        record.exc_info = sys.exc_info()
    out = json.loads(log.JsonFormatter().format(record))
    assert out["error"] == "RuntimeError" and "secret detail" not in json.dumps(out)
