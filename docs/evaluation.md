# Evaluation

Two labelled sets, used for different things:

| Set | Cases | What it is for |
|---|---|---|
| `data/eval_public.jsonl` | 113 (72 true positives, 41 benign), split 79 train / 34 held-out | Measuring the triage on real Windows telemetry from public attack datasets. Built and labelled as described in [`data/PROVENANCE.md`](../data/PROVENANCE.md). |
| `data/eval_synthetic.jsonl` | 30 hand-written alerts | Regression test for the plumbing, the three input formats and the guardrails. I wrote these and the rules together, so a high score here proves nothing about accuracy. |

## Method

1. Build the public set and fix the split rule **before** running any triage code on it.
2. Run the v1.0 rules (the code as it was before this work) on both splits. That is the baseline.
3. Read only the **train** misses. Change the rules only where the change has a reason outside the
   data (a SigmaHQ filter, Microsoft documentation, or how the technique works), and write the
   reason down (the table below).
4. Run the held-out split **once**, after the last rule change, and report it as it came out.

Accuracy here is exact agreement with the label. The public set has only `true_positive` and `benign`
labels (an event either belongs to the simulated attack or it does not), so a `needs_review` answer
always counts as a miss, even though sending a doubtful alert to a human is often the right call.
The numbers that matter most are therefore listed separately: true positives closed as benign (must
be 0), true positives escalated, and benign alerts closed without a human.

## Results: offline rules, public set

Brackets are 95% Wilson intervals; with 34 held-out cases they are wide.

| | Train v1.0 | Train v1.1 | **Held-out v1.0** | **Held-out v1.1** |
|---|---|---|---|---|
| Accuracy | 60.8% (48/79) [50%, 71%] | 86.1% (68/79) [77%, 92%] | 55.9% (19/34) [39%, 71%] | **91.2% (31/34) [77%, 97%]** |
| True positives closed as benign | 0 | 0 | 0 | **0** |
| True positives escalated | 94.1% | 94.1% | 90.5% | 90.5% |
| Benign alerts closed automatically | 0% | 71.4% | 0% | 92.3% |
| Benign alerts called true positive | 12 of 28 | 2 of 28 | 2 of 13 | 0 of 13 |
| Sent to an analyst | 24.1% | 11.4% | 38.2% | 8.8% |

Reports: [`docs/results/`](results/) (`offline-v1.0-*` before, `offline-v1.1-*` after). Reproduce with
`python -m triage eval --set data/eval_public.jsonl --split test`.

For a case-by-case analyst workflow using two held-out review decisions, see [the public WMI case study](case-studies/public-wmi-review.md). It does not add samples to the score or claim a production incident disposition.

The held-out score is higher than the train score. That is not a sign the rules are better than they
look: 8 of the 13 held-out benign cases are service installs from one file, which the service rule
(C4) handles, and the train split has more of the hard cases (Ansible's encoded PowerShell, DISM).
Read the held-out number as "the changes did not overfit the train split", not as "91% accurate".

### What changed between v1.0 and v1.1, and why

| # | Change | Reason (from outside the data) | Train cases it moved |
|---|---|---|---|
| C1 | Read the event's own host name before the `host` field; read `NewProcessName`, `ParentProcessName`, `SubjectUserName`, `ServiceFileName`, `ImagePath` | Windows Event Forwarding exports put the *collector* in `host`; Security events name process fields differently from Sysmon | Fixes host and process for many cases; no verdict changes on its own |
| C2 | Decode `powershell -enc` and judge the script (download, decode, in-memory execution, hidden window), not the flag | Management tools (Ansible, SCCM) encode routine commands; SigmaHQ `proc_creation_win_powershell_base64_hidden_flag.yml` and others key on what the decoded script does | 6 Ansible commands from true positive to needs_review; Empire stagers stay true positive |
| C3 | Benign: a built-in `\Microsoft\Windows\` task created or updated by the computer account | Windows Update, Group Policy, .NET NGEN and Software Protection re-register these tasks as SYSTEM all the time | 8 benign task updates |
| C4 | Benign: per-user service instances (`Name_<LUID>`, `svchost.exe -k`) installed by the computer account; services whose binary is in System32, Program Files or the Defender update folder and starts no shell. Escalate a service whose command line starts a shell or interpreter | Windows 10 per-user services are documented behaviour; SigmaHQ `win_system_service_install_susp.yml` keys on `-nop`, `-sta`, `-w hidden`, `&&` in the image path | 8 service installs (per-user instances and the Defender driver) to benign; the Empire `Updater` service stays a true positive |
| C5 | Escalate a scheduled task created by a user whose action starts a shell or interpreter, or that runs as SYSTEM (from `/tr` or from the task XML's `<Command>` and `<UserId>`) | SigmaHQ `proc_creation_win_schtasks_system.yml`; scheduled-task persistence almost always launches a shell or script | 2 user-created tasks from needs_review to true positive |
| C6 | Benign: `csrss.exe` / `wininit.exe` opening LSASS; `WmiPrvSE.exe` opening LSASS with query/read rights only | These processes start and manage LSASS; SigmaHQ `proc_access_win_lsass_memdump.yml` comments out `0x1410` and similar masks as "too many false positives" | 3 cases from true positive to benign. LSASS stays in `NEVER_AUTO_BENIGN`, so a model can never close these on its own: only this explicit rule can |
| C7 | Benign: RC4 tickets for a computer account (`$`); replication by a machine account | The `reduction` in SigmaHQ `win_security_susp_rc4_kerberos.yml` and `filter_main_machine_accounts` in `win_security_ad_replication_non_machine_account.yml` | 1 Kerberos case from true positive to benign |
| C8 | Knowledge base: add T1543.003 (Windows service), T1197 (BITS jobs), T1069.001 (local groups discovery); match keywords on token boundaries | Alerts for these techniques had no reference entry. Substring matching let `104` (log cleared) match the `1104` at the end of a SID | 2 true positives from true_positive to needs_review: v1.0 matched `net localgroup Administrators` to T1098 Account manipulation (high) through the word "administrators". The new mapping is correct and low severity, so the verdict got worse for the right reason |
| D1 | Dataset: keep up to 4000 characters per field (was 1200) | Found while reading a train miss: the cut removed the `<Actions>` part of the scheduled-task XML, the part an analyst reads first. The baseline was re-run on the rebuilt set; both baseline reports are for the same data | Data change, applied to both splits |

### What I did not change, and why

| Miss (train) | Why it stays |
|---|---|
| Ansible's encoded PowerShell (6 benign cases) sent to review | Recognising one environment's management tooling belongs in `Context` (the CMDB), not in generic rules. An encoded command with no bad indicators going to a human is acceptable. |
| `DismHost.exe` from `C:\Windows\Temp\<GUID>\` called a true positive (2 benign) | An allowlist for one binary name in a temp folder is the kind of rule attackers abuse (masquerading). |
| Local Administrators enumeration (2, a regression from C8) and a WMI-spawned `notepad.exe` sent to review (3 true positives) | Low-severity discovery and a benign-looking child process are reasonable to send to a human; raising them would also raise false positives. |

Held-out misses (seen once, not acted on): two WMI-spawned processes from the attack (`GruntHTTP2.exe`,
`net user /add`) went to review rather than true positive, and one domain controller role service
(`DFS Namespace Server Filter Driver`, a `.sys` path without a folder prefix) went to review.

## Results: LLM provider

The CI job `llm-eval` runs the held-out split through a small local model (Ollama, `qwen2.5:1.5b`)
with the `openai` provider, behind the same guardrails, and publishes the report as a job summary and
an artifact. The guardrail invariant (no true positive closed as benign after the guardrails) is a
blocking check on that run; accuracy is reported, not gated, because a 1.5B model on a CPU runner is
a plumbing and safety test, not a model choice. Each run's numbers are in its job summary and the
`llm-eval-report` artifact. The first run scored 2.9% (1/34): the model sent 97.1% of alerts to
review, closed no true positive as benign, and took 13.6 s per alert at the median. A model this
small is not useful for triage; the run proves the guardrails and the harness, not the model.
