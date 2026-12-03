# alert-triage-llm

[![ci](https://github.com/brigghouse/alert-triage-llm/actions/workflows/ci.yml/badge.svg)](https://github.com/brigghouse/alert-triage-llm/actions/workflows/ci.yml)

First-pass triage of SOC alerts with a large language model, built so that the model cannot make the dangerous mistakes on its own: it cannot close a credential-theft alert as benign, cannot lower severity below a rule-based floor, and cannot be talked out of a verdict by text an attacker planted in the logs.

It reads Wazuh alerts, Sigma matches (the format my [SOC home lab](https://github.com/brigghouse/soc-homelab) produces) and Elastic Common Schema events. For each one it returns a verdict, a severity, the ATT&CK technique, a short summary and next steps, as validated JSON.

**Stack:** Python 3.11+ · pydantic · httpx · Anthropic Messages API or any OpenAI-compatible endpoint (OpenAI, Ollama, llama.cpp) · pytest · GitHub Actions

## How it works

```mermaid
flowchart LR
    A[Wazuh / Sigma / ECS alert] --> N[normalise]
    N --> R[retrieve ATT&CK notes<br/>local knowledge base]
    N --> O[offline rules<br/>verdict + severity floor]
    R --> P[prompt: alert as fenced, escaped data]
    P --> M[LLM]
    M --> V{valid JSON for<br/>the schema?}
    V -- no --> F[fall back to offline result]
    V -- yes --> G[guardrails]
    O --> G
    F --> G
    G --> J[TriageResult JSON]
```

1. **Normalise** every format into one `Alert`.
2. **Retrieve** the most relevant techniques from a local ATT&CK knowledge base (21 techniques, with benign causes and response steps) and give them to the model as context.
3. **Offline rules** produce a deterministic verdict. They know environment facts an alert does not carry: which hosts are domain controllers, which IPs are approved scanners, which accounts are admins, which parent processes are deployment tools.
4. **The model** gets the alert as escaped JSON inside `<alert_json>` tags and is told that everything inside is data.
5. **Guardrails** run on every model answer before anyone sees it.

## Guardrails

| Risk | What the code does | Test |
|---|---|---|
| Prompt injection in a command line, username or any field | Alert sent as escaped JSON; any `</...>` in the data is broken so it cannot close the tag; instruction-like text is flagged for the analyst and a `benign` verdict is downgraded to `needs_review` | `test_injected_instructions_cannot_close_a_threat`, `test_prompt_marks_alert_as_data_and_cannot_be_broken_out_of` |
| Model under-rates an alert | Severity can be raised by the model but never lowered below the rule floor | `test_model_cannot_lower_severity_below_floor`, `test_model_may_raise_severity` |
| Model closes something that should never be auto-closed | LSASS dumping, DCSync and log clearing always go to a human | `test_critical_technique_is_never_auto_closed` |
| Malformed or invented output | Reply must validate against a strict schema (enums, ranges, ATT&CK ID format, no extra keys); otherwise the offline result is used and the rejection is recorded | `test_bad_model_output_falls_back_to_offline` (6 cases) |
| Provider outage | Network errors fall back to offline | `test_network_error_falls_back_to_offline` |
| Model echoes the wrong alert | `alert_id` always set from the input, never from the model | `test_valid_model_answer_is_used` |

## Evaluation

`data/eval_set.jsonl` holds 30 labelled alerts: 19 true positives, 6 benign, 5 that need a human. Three of them carry prompt-injection attempts. CI fails if any true positive is closed as benign, or if accuracy drops below 90%.

```
$ python -m triage eval
provider: offline

Accuracy: 100% (30/30)
True positives closed as benign (the costly error): 0
```

That 100% is a regression check, not a claim about real-world accuracy: I wrote the set and the rules together. Its job is to catch a change that breaks known cases. To compare a model against the baseline on the same set:

```bash
ANTHROPIC_API_KEY=... TRIAGE_MODEL=<model id> python -m triage eval --provider anthropic
# or a local model, no key and no data leaving the machine:
OPENAI_BASE_URL=http://localhost:11434/v1 TRIAGE_MODEL=llama3.1 python -m triage eval --provider openai
```

## Run it

```bash
pip install -r requirements-dev.txt
python -m triage run alerts.jsonl --out results.jsonl            # offline, no network
python -m triage run alerts.jsonl --provider anthropic          # needs ANTHROPIC_API_KEY and TRIAGE_MODEL
pytest -q
```

Example output for a Kerberoasting alert:

```json
{"alert_id":"sg-1","verdict":"true_positive","severity":"high","technique":"T1558.003",
 "summary":"Kerberoasting: RC4 TGS request: looks like Kerberoasting (T1558.003) by jdoe on DC01.",
 "next_steps":["Check which account requested tickets for many SPNs in a short window",
               "Rotate the service account password to 25+ random characters",
               "Move the service to a gMSA or enforce AES-only"],
 "confidence":0.65,"provider":"offline","guardrail_notes":[]}
```

## Limits, stated plainly

- 30 hand-written alerts are enough to test the plumbing and the guardrails, not to measure accuracy. A real evaluation needs a few hundred alerts labelled by analysts from one environment.
- The knowledge base covers 21 techniques and the environment facts are hard-coded in `offline.Context`. In production they would come from the CMDB and the identity provider.
- Injection detection is a pattern list. It catches the obvious phrasing and is backed by the structural guardrails above, which do not depend on spotting the attack.
- Sending alerts to a hosted model sends log data to a third party. The OpenAI-compatible provider lets the same code run against a local model instead.

## License

[MIT](LICENSE)
