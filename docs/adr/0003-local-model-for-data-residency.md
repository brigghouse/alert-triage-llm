# ADR 0003: Support a local model so alert data can stay on site

- Status: accepted
- Date: 2026-12-03

## Context

Alerts contain user names, host names, internal IPs and sometimes secrets typed on command lines.
Sending them to a hosted model is a transfer of personal data to a processor (UK GDPR Articles 28
and 44 onwards when it leaves the UK) and may break a customer's or regulator's data-residency terms.
Some SOCs cannot do it at all.

## Decision

Two provider types behind one interface (`Completion`):

- `anthropic`: the hosted Messages API.
- `openai`: any `/v1/chat/completions` server. Pointed at Ollama or llama.cpp on the same host or
  network, no alert data leaves it. It asks for JSON-schema constrained output, which local servers
  turn into a grammar, so small models still produce the required keys.

CI exercises the local path for real: the `llm-eval` job runs `qwen2.5:1.5b` on Ollama (pinned
release, checksum verified) over the held-out split on a CPU runner.

## Consequences

- Small local models are weaker than hosted ones; the guardrails (ADR 0001) make that a quality
  problem, not a safety one, and the evaluation reports the difference.
- CPU inference is slow (from seconds to minutes per alert depending on the CPU), so the local option suits triage of
  alerts that already passed the rules, not raw event streams. The service's concurrency cap stops
  a backlog from piling up.
- Token and cost accounting works for both providers when they return usage; cost needs prices set
  in the environment, because prices change.
