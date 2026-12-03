# ADR 0002: Keyword retrieval over a small reviewed knowledge base, not embeddings

- Status: accepted
- Date: 2026-12-03

## Context

The model gets ATT&CK background (benign causes, response steps) for the techniques an alert
probably shows. The usual pattern is a vector store with embedded documents.

## Decision

Keep a 24-entry JSON knowledge base (`triage/data/attack_kb.json`) and retrieve by (a) the technique
ID the detection rule already tags, which scores +10, then (b) keyword overlap, matched on token
boundaries so `104` does not match the `1104` at the end of a SID.

## Why

- **The alert usually names the technique.** Sigma, Wazuh and Elastic rules carry ATT&CK tags, so
  retrieval is mostly a lookup. Semantic search adds little to an exact ID match.
- **Explainable and testable.** Why a technique was retrieved is one line of reasoning; tests pin it.
- **No new attack surface.** No embedding model or store to poison or to send alert text to
  (OWASP LLM08), and no network dependency for the offline path.
- **Size.** At 24 entries a linear scan is microseconds.

## Consequences

- Retrieval misses alerts with no tag and wording the keywords do not cover; the model then gets
  "no matching technique" and the rules fall back to `needs_review`.
- At a few hundred techniques, or when free-text documents (playbooks, past tickets) are added,
  embeddings become worth it. `knowledge.retrieve(alert, kb, k)` is the seam: a vector store can sit
  behind the same function without changing callers.
