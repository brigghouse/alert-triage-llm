# Threat model

## System

```
log source -> SIEM (Wazuh / Sigma / Elastic) -> [integration] -> triage service -> LLM provider
                                                                   |   (Anthropic, OpenAI or local Ollama)
                                                                   v
                                                          verdict JSON -> SIEM -> analyst
```

**Assets:** the verdict an analyst acts on (above all: a real attack must not be closed), the alert
data (often personal data and sometimes secrets in command lines), the provider API key and spend,
and the service's availability.

**Trust boundaries:**

1. *Log content -> triage.* Every alert field can be written by an attacker: process names, command
   lines, user names, scheduled-task XML, even field names. This is the main boundary.
2. *Triage -> LLM provider.* Alert data leaves the host when a hosted model is used.
3. *Model output -> triage.* The model's answer is untrusted output, not a decision.
4. *Caller -> service.* Anyone who can reach the port.

**Attacker goals:** get a real intrusion closed as benign or rated low; flood or bankrupt the
service; read other alerts or the system prompt; use the SOC's own tooling against it.

## OWASP Top 10 for LLM Applications 2025: control and test

| Risk | How it applies here | Control | Test |
|---|---|---|---|
| **LLM01 Prompt injection** | An attacker plants instructions in a log field so the model closes the alert | Alert sent as escaped JSON in tags; closing tags broken; fields capped at 2000 chars; structural floor: model cannot close what the rules call a threat, cannot close a medium+ alert the rules are unsure about, cannot lower severity, cannot close a critical technique; detector (NFKC, zero-width and look-alike folding, base64/URL/HTML decoding, 4 languages) flags and escalates | `tests/adversarial/`: 35 variants x 3 real alerts x 5 malicious models, 525/525 invariant checks hold; 31/35 detected, 4 known gaps as strict xfails; 0 false flags on 113 real alerts |
| **LLM02 Sensitive information disclosure** | Alerts carry user names, hosts and command-line secrets; logs and providers can leak them | Logs carry IDs, verdicts and costs only, never alert content (a SHA-256 at DEBUG); `openai` provider runs against a local model so nothing leaves the host (ADR 0003); only normalised fields go into the prompt, not the raw event | `test_logs_are_json_and_never_contain_alert_content`, `test_formatter_keeps_only_the_exception_type`, Wazuh script log test |
| **LLM03 Supply chain** | Dependencies, CI actions, base image, model weights and the Ollama binary | Exact pins in requirements; actions pinned by SHA; base image pinned by digest; Ollama release and actionlint checked against SHA-256; Dependabot for pip, actions and Docker; pip-audit and CodeQL in CI | `lint` and `codeql` jobs |
| **LLM04 Data and model poisoning** | Poisoned reference data or evaluation data would skew decisions or hide regressions | The knowledge base is a reviewed JSON file in the repo; evaluation sources pinned by commit and SHA-256 with per-case provenance; no training or fine-tuning on alerts | `test_public_set.py` (provenance, pinning, split) |
| **LLM05 Improper output handling** | Model output becomes a ticket, a Wazuh event, or a closed alert | Output must validate against a strict pydantic schema (enums, ranges, no extra keys) or the rule result is used; `alert_id` and `provider` are never taken from the model; a non-ATT&CK technique is dropped; output is data, never executed | `test_bad_model_output_falls_back_to_offline` (5 cases), `smuggled-fields` and `schema-break` models in the adversarial suite |
| **LLM06 Excessive agency** | A triage model with tools or the power to close tickets is a remote-control channel | The model has no tools and no actions; it returns a suggestion that the guardrails can only make more cautious. Closing critical techniques needs an explicit rule | `test_model_cannot_close_what_the_rules_call_a_threat`, `test_critical_technique_is_never_auto_closed` |
| **LLM07 System prompt leakage** | An attacker learns the prompt and tunes the injection | The prompt holds no secrets and is public in this repo; security does not depend on it staying secret, only on the code-level guardrails | Design (ADR 0001) |
| **LLM08 Vector and embedding weaknesses** | Poisoned or over-broad retrieval | No vector store: keyword retrieval over a 24-entry reviewed file, matched on token boundaries (ADR 0002) | `test_keywords_match_whole_tokens_only`, retrieval tests |
| **LLM09 Misinformation** | A confident wrong summary misleads the analyst | Every result carries the rules' reasoning, guardrail notes and a confidence; the README model card states failure modes; accuracy measured on public data with a held-out split | `docs/evaluation.md`, CI eval gates |
| **LLM10 Unbounded consumption** | Large or many requests exhaust tokens, CPU or money | API key; 256 KiB body limit enforced while reading; 50 alerts per batch; concurrency cap answers 429; prompt fields capped; injection scan bounded at 200k chars; `max_tokens` and timeouts on providers; per-alert token and cost accounting | `test_body_over_the_limit_is_413_*`, `test_batch_size_is_limited`, `test_concurrency_cap_sheds_load`, `test_scan_budget_is_bounded`, `test_prompt_caps_long_fields_*` |

## Other threats

| Threat | Control | Residual risk |
|---|---|---|
| Unauthenticated use of the service | API key required (at least 32 chars, constant-time compare, rotation list); the service refuses to start without one | No per-key rate limit or audit trail per caller; put it behind your gateway |
| Masquerading as a benign pattern (a task named `\Microsoft\Windows\...`, a service in System32) | Benign rules also require the computer account, no shell in the action, specific process paths | An attacker with SYSTEM on a host acts as the computer account; these closures are only as good as the host's integrity |
| Loop: triage output re-ingested and triaged again | The Wazuh script skips alerts in group `llm_triage` | Depends on the rule group being kept |
| Container escape or tampering | Non-root uid 10001, works with a read-only root filesystem, no build tools in the image | Run with `--cap-drop ALL` and a seccomp profile in production |
| Transport | The service speaks HTTP; terminate TLS in front of it | Plain HTTP between Wazuh and the service if deployed without a proxy |

## Known gaps

- Injection detection misses paraphrases without trigger words, leetspeak, spaced letters and
  languages other than the four covered (measured: 4 of 35 variants). The structural guardrails
  still hold for these; the residual risk is a model closing a **low-severity** alert the rules
  were unsure about.
- The environment context (domain controllers, admin accounts, scanners) is a JSON file, not a live
  CMDB, so it can go stale.
- Runtime dependencies are pinned by version, not by hash.
