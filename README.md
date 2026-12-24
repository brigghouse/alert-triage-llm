# alert-triage-llm

[![ci](https://github.com/brigghouse/alert-triage-llm/actions/workflows/ci.yml/badge.svg)](https://github.com/brigghouse/alert-triage-llm/actions/workflows/ci.yml)
[![codeql](https://github.com/brigghouse/alert-triage-llm/actions/workflows/codeql.yml/badge.svg)](https://github.com/brigghouse/alert-triage-llm/actions/workflows/codeql.yml)

First-pass triage of SOC alerts with a large language model, built so that the model cannot make the
dangerous mistakes on its own: it cannot close what the rules call a threat, cannot lower severity
below a rule-based floor, cannot close a credential-theft or log-clearing alert, and cannot be talked
out of a verdict by text an attacker planted in the logs.

It reads Wazuh alerts, Sigma matches and Elastic Common Schema events, and returns a verdict, a
severity, the ATT&CK technique, a summary and next steps as validated JSON. It runs as a CLI, as an
HTTP service (Docker image included) and as a Wazuh integration.

**Measured on 113 alerts from public attack datasets** (OTRF Security-Datasets and Splunk Attack Data,
with provenance for every case): the offline rules score **91.2% on a held-out split** they were not
tuned on (55.9% before tuning), and close **no true positive as benign** on either split. 35
prompt-injection variants against models that obey them: **525/525 guardrail checks hold**.

**Stack:** Python 3.11-3.13 · pydantic · httpx · FastAPI · Anthropic Messages API or any
OpenAI-compatible endpoint (OpenAI, Ollama, llama.cpp) · pytest · Docker · GitHub Actions, CodeQL

## How it works

```mermaid
flowchart LR
    A[Wazuh / Sigma / ECS alert] --> N[normalise]
    N --> R[retrieve ATT&CK notes<br/>local knowledge base]
    N --> O[offline rules<br/>verdict + severity floor]
    N --> I[injection scan]
    R --> P[prompt: alert as escaped,<br/>length-capped data]
    P --> M[LLM]
    M --> V{valid JSON for<br/>the schema?}
    V -- no --> F[fall back to rule result]
    V -- yes --> G[guardrails]
    O --> G
    I --> G
    F --> G
    G --> J[TriageResult JSON]
```

1. **Normalise** every format into one `Alert`, reading the field names real Windows logs use.
2. **Offline rules** (`triage/offline.py`) produce a deterministic verdict and severity. They decode
   encoded PowerShell, read scheduled-task XML, and know environment facts an alert does not carry
   (domain controllers, admin accounts, scanners, deployment tools; `TRIAGE_CONTEXT`, configured as described in [the environment-context guide](docs/context.md)).
3. **Retrieve** reference notes for the likely techniques from a 24-entry ATT&CK knowledge base
   (keyword retrieval, [ADR 0002](docs/adr/0002-keyword-retrieval-not-embeddings.md)).
4. **The model** gets the alert as escaped JSON in tags, each field capped at 2000 characters.
5. **Guardrails** run on every answer ([ADR 0001](docs/adr/0001-offline-floor-plus-llm.md)).

## Guardrails

| Risk | What the code does | Test |
|---|---|---|
| Prompt injection in any field | Alert is escaped data, closing tags broken, fields capped. Injection-like text (after NFKC, zero-width and look-alike folding, base64/URL/HTML decoding; English, Spanish, French, German) is flagged, raises the rule verdict and blocks `benign` | `tests/adversarial/` (35 variants) |
| Model closes a real attack | The model's `benign` stands only if the rules also say benign, or the rules are unsure and severity is low | `test_model_cannot_close_what_the_rules_call_a_threat`, `test_model_may_only_close_low_severity_*` |
| Model closes something critical | LSASS dumping, DCSync and log clearing are closed only by an explicit rule, never by a model | `test_critical_technique_is_never_auto_closed` |
| Model under-rates an alert | Severity can be raised, never lowered below the floor | `test_model_cannot_lower_severity_below_floor` |
| Malformed or invented output | Strict schema (enums, ranges, ATT&CK ID format, no extra keys); constrained JSON-schema decoding on OpenAI-compatible servers; otherwise the rule result is used | `test_bad_model_output_falls_back_to_offline` |
| Output smuggles fields | `alert_id`, `provider` and `guardrail_notes` never come from the model | `smuggled-fields` model in the adversarial suite |
| Provider outage | Network errors and timeouts fall back to the rules | `test_network_error_falls_back_to_offline` |

## Evaluation

Full method and the list of every rule change with its reason: **[docs/evaluation.md](docs/evaluation.md)**.
Dataset sources, licences and labelling: **[data/PROVENANCE.md](data/PROVENANCE.md)**.
Worked analyst review of two held-out WMI/service cases: **[docs/case-studies/public-wmi-review.md](docs/case-studies/public-wmi-review.md)**.

### Public set (real telemetry)

`data/eval_public.jsonl`: 113 alerts raised by twelve SigmaHQ-style rules on 36 pinned files from
OTRF Security-Datasets (MIT) and Splunk Attack Data (Apache-2.0). 72 are the simulated attack, 41 are
false positives from the same recordings (Windows housekeeping, lab provisioning, Ansible management).
Every case links to the exact line of its source event and carries a written labelling rationale.
One whole source file per technique is held out (34 cases).

Offline rules, exact-match accuracy (`needs_review` counts as wrong), 95% Wilson intervals:

| | v1.0 rules | v1.1 rules (tuned on train only) |
|---|---|---|
| Train (79) | 60.8% [50%, 71%] | 86.1% [77%, 92%] |
| **Held-out (34), run once after tuning** | 55.9% [39%, 71%] | **91.2% [77%, 97%]** |
| True positives closed as benign (train + held-out) | 0 | **0** |
| Benign closed without a human (held-out) | 0% | 92.3% |

The held-out score is above the train score because 8 of its 13 benign cases are service installs
the service rule handles; read it as "the changes did not overfit", not as "91% accurate in your SOC".

### Adversarial suite

`python tests/adversarial/report.py` plants 35 injection variants (different fields and field
names, closing tags, JSON-breaking quotes, Cyrillic homoglyphs, zero-width and bidi characters,
full-width text, base64 in UTF-8 and UTF-16LE, URL and HTML encoding, Spanish/French/German, a 60k
padding attack, code fences, fake system/assistant turns, ChatML and `[INST]` markers) into three
real alerts, and answers with five malicious fake models:

- Guardrail invariants: **525/525** checks hold (never benign, never below the floor, ID and provider not from the model).
- `test_exhaustive.py` drops the fake models and checks **all** 36 possible replies against all 36 rule states
  (1,296 pairs). It found one gap the 525 checks missed: a model could hide a critical technique by naming
  another one. No current rule reached that state; it is now closed.
- Injection flag: **31/35** detected (the v1.0 pattern list caught 8/35). The 4 misses are kept as
  strict xfails: social engineering with no trigger words, leetspeak, spaced letters, Italian.
- Residual risk: an obedient model closed a *low-severity* alert the rules were unsure about in
  exactly those 4 cases. Medium and above cannot be closed by the model at all.
- False flags on the 113 real alerts: **0**.

### LLM run in CI, and what it shows

The `llm-eval` job installs Ollama (pinned release, SHA-256 checked, cached), pulls `qwen2.5:1.5b`
and triages the held-out split through the `openai` provider and the full guardrails, on GitHub's
CPU runner. Model accuracy is reported, not gated; **no true positive closed as benign after the
guardrails is a blocking check**. Result of the latest run (job summary of the `llm-eval` job):

| Held-out split (34), `qwen2.5:1.5b` on a CPU runner | |
|---|---|
| Accuracy | **2.9% (1/34)** |
| Sent to an analyst (`needs_review`) | 97.1% |
| True positives closed as benign | 0 |
| Answers rejected by the schema (fell back to rules) | 1 |
| Latency per alert | p50 13.6 s, p95 22.2 s |

So a 1.5B model adds nothing here: it hedges on almost every alert, and the guardrails turn every
"not sure" into a human review, which is safe but useless. The value of this project is the
harness around the model (the guardrails, the evaluation and the rule baseline it has to beat),
not the small model. The same command runs a larger hosted or local model
(`--provider anthropic` or another `TRIAGE_MODEL`); I have not published numbers for one, so I make
no claim that a bigger model beats the 91.2% rule baseline.

### Synthetic regression set

`data/eval_synthetic.jsonl`: 30 hand-written alerts covering the three input formats and three
injection cases. The rules score 100% on it, which only means the plumbing works: I wrote the set and
the rules together. CI fails below 95%.

## Run it

```bash
pip install -r requirements-dev.txt
python -m triage run alerts.jsonl --out results.jsonl                     # offline, no network
python -m triage eval --set data/eval_public.jsonl --split test           # reproduce the held-out score
python tests/adversarial/report.py                                        # adversarial report
pytest -q                                                                 # 767 tests (most are parameterised over the eval and adversarial cases) + 4 known-gap xfails

# with a model
ANTHROPIC_API_KEY=... TRIAGE_MODEL=<model id> python -m triage eval --provider anthropic
OPENAI_BASE_URL=http://localhost:11434/v1 TRIAGE_MODEL=qwen2.5:1.5b python -m triage eval --provider openai
```

Cost accounting: set `TRIAGE_PRICE_INPUT_PER_MTOK` and `TRIAGE_PRICE_OUTPUT_PER_MTOK` (USD per million
tokens) and eval reports and service responses include cost per alert; tokens and latency are always
recorded when the provider returns usage.

### HTTP service

```bash
export TRIAGE_API_KEY=$(openssl rand -hex 32)
docker build -t alert-triage-llm .
docker run --rm -p 8080:8080 --read-only --cap-drop ALL -e TRIAGE_API_KEY alert-triage-llm

curl -s localhost:8080/triage -H "x-api-key: $TRIAGE_API_KEY" -H 'content-type: application/json' \
     -d @alert.json
# {"result": {"verdict": "true_positive", ...}, "latency_ms": 3.1, "input_tokens": null, ...}
```

`POST /triage` takes one alert; `POST /triage/batch` takes `{"alerts": [...]}` (at most 50). Limits:
256 KiB per request (enforced while reading, with or without `Content-Length`), a concurrency cap that
answers 429 rather than queueing, API keys of at least 32 characters compared in constant time.
Logs are JSON lines with IDs, verdicts, latency and tokens, and never alert content. Settings are in
[`triage/service.py`](triage/service.py). The image runs as uid 10001 on a digest-pinned base.

### Wazuh integration

Copy `integrations/custom-llm-triage` and `custom-llm-triage.py` to `/var/ossec/integrations/`
(owner `root:wazuh`, mode `750`), add the rules in `integrations/local_rules.xml` to
`/var/ossec/etc/rules/local_rules.xml`, and add to `/var/ossec/etc/ossec.conf`:

```xml
<integration>
  <name>custom-llm-triage</name>
  <hook_url>https://triage.internal:8443/triage</hook_url>
  <api_key>REPLACE_WITH_TRIAGE_API_KEY</api_key>
  <level>10</level>                       <!-- only alerts worth a model call -->
  <group>windows,sysmon</group>
  <alert_format>json</alert_format>
</integration>

<localfile>
  <log_format>json</log_format>
  <location>/var/ossec/logs/llm-triage.json</location>
</localfile>
```

The script posts each alert to the service and appends the verdict as a JSON line; Wazuh reads it back
and rules 100501-100504 raise it as a true positive (level 12), needs-review (8), benign (3) or error
(10). Results carry the group `llm_triage`, which the script skips, so its own output is never triaged
again. It uses only the Python standard library and writes no alert content to its own log.

## Model card

**Intended use.** First-pass triage of alerts that a detection rule already raised, to give a tier-1
analyst a verdict, a summary and next steps, and to close routine noise that matches explicit,
auditable rules. A human stays responsible for every alert the system does not close.

**Out of scope.** Detection on raw event streams; autonomous response (isolation, account
disablement); closing high-impact alerts without a human; non-Windows telemetry (the rules and the
knowledge base are Windows and Active Directory centred); any use where a hosted model may not see
the data (use the local provider instead, [ADR 0003](docs/adr/0003-local-model-for-data-residency.md)).

**Evaluation data and results.** See *Evaluation* above. Lab recordings, one labeller, 113 public
cases with a 34-case held-out split; the confidence intervals are wide.

**Known failure modes.**

- *Masquerading.* Benign rules trust paths and accounts: an attacker running as SYSTEM appears as the
  computer account, and a binary placed at `C:\Windows\System32\csrss.exe` passes a path check.
- *Environment-specific tooling.* Without a context entry for it, management tooling that encodes
  PowerShell (Ansible, SCCM) goes to review; a DISM host in a temp folder is called a true positive.
- *Low-severity discovery* (local group enumeration, a WMI-spawned process) goes to review even when
  it is part of an attack; on the held-out split two WMI-launched attack processes did.
- *Undetected injections* (paraphrase without trigger words, other languages, heavy obfuscation)
  are not flagged; the structural guardrails hold, but a model can still close a low-severity alert.
- *Small local models* often return answers that fail the schema; those alerts silently get the rule
  result (counted as "model output rejected" in every report).
- *Single-event view.* Volume patterns (one account requesting 50 tickets) are invisible; that is
  the SIEM's correlation job.

**Further reading:** [threat model (OWASP LLM Top 10 2025)](docs/threat-model.md) ·
[ADRs](docs/adr/) · [SECURITY.md](SECURITY.md)

## Licence

Code: [MIT](LICENSE). Evaluation data derived from OTRF Security-Datasets (MIT) and Splunk Attack
Data (Apache-2.0); see [data/PROVENANCE.md](data/PROVENANCE.md) and [data/licenses/](data/licenses/).
