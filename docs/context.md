# Environment context

The offline rules use a small set of environment facts to reduce avoidable false positives: known administrators, approved scanners, domain controllers, and software deployment parent processes. In an organisation, maintain these values from an approved inventory or CMDB and review them when ownership changes. They are inputs to a triage decision, not proof that an event is safe.

## Configure the context file

Create a JSON file and point `TRIAGE_CONTEXT` at it before starting the CLI or service:

```json
{
  "admin_users": ["soc-admin", "svc-backup"],
  "approved_scanners": ["192.0.2.25"],
  "domain_controllers": ["CORP-DC01", "CORP-DC02"],
  "trusted_parents": ["ccmexec.exe", "ansible-playbook"]
}
```

```bash
export TRIAGE_CONTEXT=/etc/alert-triage/context.json
python -m triage run alerts.jsonl --out results.jsonl
```

For Docker, mount the file read-only and set `TRIAGE_CONTEXT` to its in-container path. The service loads context when it starts; restart it after updating the file.

## Important merge behaviour

The file overrides only keys it contains. Omitted keys retain the built-in example defaults (`it-admin`, `svc_backup`, `svc_deploy`, `10.0.50.10`, `DC01`, `DC02`, and the default deployment parents). To avoid carrying those examples into your environment unintentionally, provide all four keys even when a list should be empty, as in the complete example above.

## Matching details

- `admin_users`: exact user-name match after the alert user is lower-cased; store names in lower case.
- `approved_scanners`: exact source-IP string match; use the address form your telemetry emits.
- `domain_controllers`: exact short host-name match after the alert host is reduced to its first DNS label and upper-cased; store short names in upper case.
- `trusted_parents`: exact executable basename match; the loader lower-cases configured values. Do not use broad substrings such as `sccm` or `install`, which could trust a lookalike executable.

A context match can affect benign reasons or severity. Review every value with the system owner, keep the list narrow, and retain human review for events that lack enough telemetry to establish legitimacy. Do not put secrets in this file; it contains identity and inventory data and should be access-controlled accordingly.

Implementation: [`triage/offline.py`](../triage/offline.py). The context file is local deployment configuration and should not contain real organisation values in a public commit.
