# Security policy

## Reporting a vulnerability

Please report security problems privately through GitHub's
[private vulnerability reporting](https://github.com/brigghouse/alert-triage-llm/security/advisories/new)
for this repository, not in a public issue. Include what you found, how to reproduce it and the
impact you expect. I aim to reply within 7 days.

Bypasses of the triage guardrails are in scope and welcome, especially any alert content that gets a
true positive closed as `benign` or rated below the rule floor. Please include the alert JSON; if it
works, it becomes a case in `tests/adversarial/`.

## Supported versions

Only the latest commit on `main` is supported. This is a portfolio project, not a product with
releases or an SLA.

## Deployment notes

- Set `TRIAGE_API_KEY` to a random value of at least 32 characters (`openssl rand -hex 32`); the
  service will not start without one. Rotate by listing two keys, comma-separated.
- Terminate TLS in front of the service; it speaks plain HTTP.
- Run the container read-only, as the non-root user it ships with, with capabilities dropped:
  `docker run --read-only --cap-drop ALL --security-opt no-new-privileges ...`
- To keep alert data on site, use the `openai` provider against a local model (ADR 0003).
- The design and its limits are in [docs/threat-model.md](docs/threat-model.md).
