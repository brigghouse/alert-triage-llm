"""The Wazuh integration script, run against the real service app through a fake urlopen."""

import importlib.util
import io
import json
import urllib.error
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from triage.service import Settings, create_app

ROOT = Path(__file__).resolve().parent.parent
KEY = "w" * 40
WAZUH_ALERT = {
    "id": "1733230000.12345",
    "timestamp": "2026-11-30T10:07:00Z",
    "agent": {"id": "003", "name": "WS04"},
    "rule": {
        "id": "60122",
        "level": 10,
        "description": "Multiple Windows logon failures",
        "mitre": {"id": ["T1110"]},
        "groups": ["windows"],
    },
    "data": {"win": {"eventdata": {"targetUserName": "bsmith", "ipAddress": "10.0.20.44"}}},
}


@pytest.fixture
def script(tmp_path, monkeypatch):
    monkeypatch.setenv("LLM_TRIAGE_OUTPUT", str(tmp_path / "llm-triage.json"))
    monkeypatch.setenv("LLM_TRIAGE_LOG", str(tmp_path / "integrations.log"))
    spec = importlib.util.spec_from_file_location("custom_llm_triage", ROOT / "integrations" / "custom-llm-triage.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    client = TestClient(create_app(Settings(api_keys=(KEY,))))

    def fake_urlopen(request, timeout):
        resp = client.post("/triage", content=request.data, headers=dict(request.header_items()))
        if resp.status_code >= 400:
            raise urllib.error.HTTPError(request.full_url, resp.status_code, "error", {}, None)
        return io.BytesIO(resp.content)

    monkeypatch.setattr(module.urllib.request, "urlopen", fake_urlopen)
    alert_file = tmp_path / "alert.json"
    alert_file.write_text(json.dumps(WAZUH_ALERT))
    return module, alert_file, tmp_path


def lines(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def test_result_is_written_as_a_json_line(script):
    module, alert_file, tmp = script
    assert module.main(["x", str(alert_file), KEY, "http://triage:8080/triage"]) == 0
    (entry,) = lines(tmp / "llm-triage.json")
    assert entry["integration"] == "custom-llm-triage"
    assert entry["llm_triage"]["wazuh_alert_id"] == WAZUH_ALERT["id"] and entry["llm_triage"]["agent"] == "WS04"
    assert entry["llm_triage"]["verdict"] == "needs_review" and entry["llm_triage"]["status"] == "ok"
    assert "bsmith" not in (tmp / "integrations.log").read_text()  # the script's own log holds no alert content


def test_bad_key_is_recorded_as_an_error(script):
    module, alert_file, tmp = script
    module.main(["x", str(alert_file), "wrong", "http://triage:8080/triage"])
    (entry,) = lines(tmp / "llm-triage.json")
    assert entry["llm_triage"] == {**entry["llm_triage"], "status": "error", "error": "HTTP 401"}


def test_own_results_are_not_triaged_again(script):
    module, alert_file, tmp = script
    alert_file.write_text(json.dumps({**WAZUH_ALERT, "rule": {**WAZUH_ALERT["rule"], "groups": ["llm_triage"]}}))
    assert module.main(["x", str(alert_file), KEY, "http://triage:8080/triage"]) == 0
    assert not (tmp / "llm-triage.json").exists()


def test_non_http_hook_url_is_refused(script):
    module, alert_file, tmp = script
    module.main(["x", str(alert_file), KEY, "file:///etc/passwd"])
    assert lines(tmp / "llm-triage.json")[0]["llm_triage"]["error"] == "ValueError"


def test_bad_arguments_and_unreadable_file(script):
    module, alert_file, tmp = script
    assert module.main(["x"]) == 2
    assert module.main(["x", str(tmp / "missing.json"), KEY, "http://t/triage"]) == 1


def test_rules_file_is_valid_xml():
    import xml.etree.ElementTree as ET  # noqa: S405 - our own file

    root = ET.fromstring((ROOT / "integrations" / "local_rules.xml").read_text())  # noqa: S314
    assert {r.get("id") for r in root.iter("rule")} == {"100500", "100501", "100502", "100503", "100504"}
