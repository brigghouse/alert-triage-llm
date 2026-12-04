# Case review: when offline triage should hand off

These two walkthroughs use cases from the **held-out public evaluation split**. They are not from Ian's live homelab or a production SOC. The labels come from the source dataset and the single-labeller rationales in [`data/PROVENANCE.md`](../../data/PROVENANCE.md); they are benchmark labels, not independent incident adjudications.

The saved v1.1 result is [`docs/results/offline-v1.1-public-test.json`](../results/offline-v1.1-public-test.json). Across 34 held-out alerts, the offline rules matched 31 labels, sent three to `needs_review`, and closed no true positive as benign. This note examines one true-positive hand-off and one benign hand-off.

## Case 1 — WMI spawned an attack process

| Field | Value |
|---|---|
| Alert ID | `otrf/covenant_sharpwmi_create_dcerpc_wmi#wmiprvse-child#L845` |
| Dataset ground truth | True positive, T1047 (WMI) |
| Offline v1.1 result | `needs_review` |
| Provenance | OTRF Security-Datasets, commit `d9d40ef123d2c87d5d3df28c96bcab4f0faccc87`, source event 845 |

The event records `WmiPrvSE.exe` as the parent of `GruntHTTP2.exe` on `WORKSTATION6`; the account context is `THESHIRE\pgustavo`. The public dataset documents this as the process started by the remote WMI execution in its simulated attack. The rule conservatively routes the process to a human rather than asserting a true positive from the parent-child relation alone.

### Analyst handling

1. Confirm the process event and source record around the recorded UTC time; do not trust the image name or path alone.
2. Pivot for WMI activity on the source and target hosts, the account's logon/session, related child processes, and network events in the same window.
3. In this replay, the pinned dataset provenance corroborates the attack label. In a real environment, establish that context from the organisation's telemetry and change records.
4. If corroborated, escalate as likely malicious remote execution and follow the organisation's incident process. Do not let the model or rule close it as benign.

## Case 2 — Domain controller service installation

| Field | Value |
|---|---|
| Alert ID | `splunk/T1021.002__atomic_red_team__windows-system#service-install#L7759` |
| Dataset ground truth | Benign setup activity |
| Offline v1.1 result | `needs_review` |
| Provenance | Splunk Attack Data, commit `282ddc739c551822584515f10fc7849d1f736bba`, Windows System event 7045 / record 81752 |

The event names `Active Directory Web Services`, launched from `%systemroot%\ADWS\Microsoft.ActiveDirectory.WebServices.exe` as `LocalSystem`. The dataset rationale says this domain-controller role service was installed while the lab domain controller was being built, before the Atomic Red Team exercise. The generic rule does not have that environment context, so human review is appropriate.

### Analyst handling

1. Verify the service name, image path, signer, host role, install time, and adjacent System events.
2. Compare the time with an approved domain-controller build/change record and the host's known-good baseline.
3. If those checks agree, close as expected administrative activity and note the corroborating change record. Without them, keep the alert open for review.

## What these cases show

- The offline rules route both an ambiguous attack event and environment-specific setup activity to review. `needs_review` is a workflow hand-off, not a benign verdict.
- The held-out set's exact-match score counts `needs_review` as wrong; operationally, review can be the safer outcome when the alert lacks environment context.
- The benchmark is based on labelled public attack recordings, not production base rates. Its labels are authored by one researcher and do not measure analyst agreement.
- The 1.5B LLM's held-out aggregate result is 2.9% accuracy and 97.1% sent to review; no per-case model disposition is claimed in this walkthrough.

## Source pointers

- Evaluation result: [`offline-v1.1-public-test.json`](../results/offline-v1.1-public-test.json)
- Dataset, licences and labelling rationale: [`data/PROVENANCE.md`](../../data/PROVENANCE.md)
- Held-out alert records: [`data/eval_public.jsonl`](../../data/eval_public.jsonl), lines 16, 18 and 91
- Evaluation method and limits: [`docs/evaluation.md`](../evaluation.md)
