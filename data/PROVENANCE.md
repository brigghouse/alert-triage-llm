# Provenance of `eval_public.jsonl`

`data/eval_public.jsonl` holds 113 labelled alerts (72 true positives, 41 benign) built from two public
attack-simulation datasets. Every case can be traced to one event in one pinned file. The build is
reproducible:

```bash
python tools/public_eval/fetch.py     # downloads the 36 files below, pinned by commit and SHA-256
python tools/public_eval/build.py     # rebuilds data/eval_public.jsonl byte for byte
```

## Sources and licences

| Dataset | Repository | Commit | Licence | Licence text |
|---|---|---|---|---|
| OTRF Security-Datasets (formerly Mordor), (c) 2021 Open Threat Research Forge | https://github.com/OTRF/Security-Datasets | `d9d40ef123d2c87d5d3df28c96bcab4f0faccc87` | MIT | [licenses/MIT-OTRF-Security-Datasets.txt](licenses/MIT-OTRF-Security-Datasets.txt) |
| Splunk Attack Data, (c) 2023 Splunk Inc | https://github.com/splunk/attack_data | `282ddc739c551822584515f10fc7849d1f736bba` | Apache-2.0 | [licenses/Apache-2.0-splunk-attack_data.txt](licenses/Apache-2.0-splunk-attack_data.txt) |

The raw files are **not** redistributed here; `fetch.py` downloads them into the git-ignored `.cache/`.
What this repository contains is a derived work: selected events, with some fields dropped and long
values truncated, wrapped in an alert. As the Apache License 2.0 (section 4) asks, this is a statement
that the Splunk-derived records were **modified**: extracted from the original logs, filtered by the
detection rules in `tools/public_eval/rules.py`, deduplicated, trimmed and reformatted as Sigma-style
matches. The OTRF-derived records were changed in the same way; the MIT notice for them is in
`licenses/`. Neither project endorses this work.

The detection logic in `tools/public_eval/rules.py` is my own Python, written after reading the
*selection* part of the SigmaHQ rules it names (github.com/SigmaHQ/sigma, Detection Rule License 1.1).
No Sigma rule text is copied; the file path of each rule is given so the reader can compare.

## How a case is made

1. **Events.** Each file is read as Windows events (OTRF JSON lines in a zip, Splunk XML, or Splunk
   classic `WinEventLog` text, see `readers.py`). The SHA-256 is checked before parsing.
2. **Detection.** Twelve rules (`rules.py`) modelled on SigmaHQ rule selections are run on every event.
   The Sigma *filter* sections are deliberately left out, so broad rules fire on the background noise
   of the recordings too. Those false positives are the benign cases: real activity recorded on the
   same hosts at the same time as the attack, not invented examples.
3. **Deduplication.** Hits that an analyst would see as the same alert (the same process and command
   line, the Sysmon and Security copies of one process, the same task or service name) are merged,
   across all files. At most 8 cases are kept per (file, rule, label), so one noisy file cannot
   dominate the score.
4. **Labels.** Every remaining hit was read by hand and labelled in `tools/public_eval/labels.json`
   with one of the written rationales below. The build stops if any hit has no label or exclusion.
   Labels use information the triage code does not have: the dataset's own metadata (the documented
   adversary commands, users and hosts) and, for encoded PowerShell, the decoded command.
5. **Split.** One whole source file per technique (the file whose id has the lowest SHA-256) is held
   out as the `test` split; techniques with a single file stay in `train`. Splitting by file keeps
   near-identical events of one recording from landing on both sides. The rule was fixed before any
   triage code was run on this data, and it does not look at labels or results.

Every case carries `provenance`: dataset, licence, file path, commit, the line (and record number where
the format has one) of the source event, its EventID, and the dataset's metadata file.

## Files

| Source id | Technique | What the recording shows | File | Licence | Split | TP | Benign | SHA-256 |
|---|---|---|---|---|---|---|---|---|
| `otrf/psh_lsass_memory_dump_comsvcs` | T1003.001 | LSASS memory dump via comsvcs.dll MiniDump (Atomic Red Team T1003.001 test 3) | [psh_lsass_memory_dump_comsvcs.zip](https://github.com/OTRF/Security-Datasets/blob/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/atomic/windows/credential_access/host/psh_lsass_memory_dump_comsvcs.zip) | MIT | train | 2 | 0 | `0af9e920220d` |
| `otrf/cmd_lsass_memory_dumpert_syscalls` | T1003.001 | LSASS memory dump via direct syscalls (Outflank Dumpert) | [cmd_lsass_memory_dumpert_syscalls.zip](https://github.com/OTRF/Security-Datasets/blob/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/atomic/windows/credential_access/host/cmd_lsass_memory_dumpert_syscalls.zip) | MIT | train | 1 | 0 | `a28dbf708685` |
| `otrf/empire_mimikatz_logonpasswords` | T1003.001 | Empire Mimikatz sekurlsa::logonpasswords | [empire_mimikatz_logonpasswords.zip](https://github.com/OTRF/Security-Datasets/blob/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/atomic/windows/credential_access/host/empire_mimikatz_logonpasswords.zip) | MIT | train | 1 | 0 | `bb4c057b62d7` |
| `otrf/rdp_interactive_taskmanager_lsass_dump` | T1003.001 | LSASS dump through Task Manager in an RDP session | [rdp_interactive_taskmanager_lsass_dump.zip](https://github.com/OTRF/Security-Datasets/blob/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/atomic/windows/credential_access/host/rdp_interactive_taskmanager_lsass_dump.zip) | MIT | test | 2 | 1 | `a7761e64c891` |
| `otrf/empire_dcsync_dcerpc_drsuapi_DsGetNCChanges` | T1003.006 | Empire DCSync (DRSUAPI DsGetNCChanges) | [empire_dcsync_dcerpc_drsuapi_DsGetNCChanges.zip](https://github.com/OTRF/Security-Datasets/blob/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/atomic/windows/credential_access/host/empire_dcsync_dcerpc_drsuapi_DsGetNCChanges.zip) | MIT | test | 2 | 0 | `fe1fcc96c0ff` |
| `otrf/covenant_dcsync_dcerpc_drsuapi_DsGetNCChanges` | T1003.006 | Covenant DCSync (DRSUAPI DsGetNCChanges) | [covenant_dcsync_dcerpc_drsuapi_DsGetNCChanges.zip](https://github.com/OTRF/Security-Datasets/blob/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/atomic/windows/credential_access/host/covenant_dcsync_dcerpc_drsuapi_DsGetNCChanges.zip) | MIT | train | 0 | 0 | `ccbb0e91c03f` |
| `otrf/empire_psexec_dcerpc_tcp_svcctl` | T1021.002 | Empire Invoke-PsExec (remote service creation over svcctl) | [empire_psexec_dcerpc_tcp_svcctl.zip](https://github.com/OTRF/Security-Datasets/blob/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/atomic/windows/lateral_movement/host/empire_psexec_dcerpc_tcp_svcctl.zip) | MIT | train | 3 | 0 | `8f40e7fc86bb` |
| `otrf/empire_wmi_dcerpc_wmi_IWbemServices_ExecMethod` | T1047 | Empire Invoke-WMI remote process creation | [empire_wmi_dcerpc_wmi_IWbemServices_ExecMethod.zip](https://github.com/OTRF/Security-Datasets/blob/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/atomic/windows/lateral_movement/host/empire_wmi_dcerpc_wmi_IWbemServices_ExecMethod.zip) | MIT | train | 2 | 1 | `96f1dbd9c5b0` |
| `otrf/covenant_sharpwmi_create_dcerpc_wmi` | T1047 | Covenant SharpWMI remote process creation | [covenant_sharpwmi_create_dcerpc_wmi.zip](https://github.com/OTRF/Security-Datasets/blob/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/atomic/windows/lateral_movement/host/covenant_sharpwmi_create_dcerpc_wmi.zip) | MIT | test | 1 | 1 | `6ff5d99660a2` |
| `otrf/empire_wmic_add_user_backdoor` | T1136.001 | Empire remote WMIC adding a local user | [empire_wmic_add_user_backdoor.zip](https://github.com/OTRF/Security-Datasets/blob/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/atomic/windows/lateral_movement/host/empire_wmic_add_user_backdoor.zip) | MIT | test | 4 | 3 | `88502d9a8d90` |
| `otrf/schtask_create` | T1053.005 | Remote scheduled task creation with schtasks /S | [schtask_create.zip](https://github.com/OTRF/Security-Datasets/blob/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/atomic/windows/lateral_movement/host/schtask_create.zip) | MIT | train | 2 | 0 | `74394c64b660` |
| `otrf/empire_schtasks_creation_standard_user` | T1053.005 | Empire userland scheduled task persistence | [empire_schtasks_creation_standard_user.zip](https://github.com/OTRF/Security-Datasets/blob/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/atomic/windows/persistence/host/empire_schtasks_creation_standard_user.zip) | MIT | train | 2 | 0 | `b073a18420c9` |
| `otrf/empire_schtasks_creation_execution_elevated_user` | T1053.005 | Empire elevated scheduled task persistence | [empire_schtasks_creation_execution_elevated_user.zip](https://github.com/OTRF/Security-Datasets/blob/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/atomic/windows/persistence/host/empire_schtasks_creation_execution_elevated_user.zip) | MIT | train | 2 | 17 | `74662dc5c52f` |
| `otrf/empire_uac_shellapi_fodhelper` | T1548.002 | UAC bypass through fodhelper.exe ms-settings hijack | [empire_uac_shellapi_fodhelper.zip](https://github.com/OTRF/Security-Datasets/blob/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/atomic/windows/privilege_escalation/host/empire_uac_shellapi_fodhelper.zip) | MIT | train | 6 | 0 | `b8cc7aae826f` |
| `otrf/cmd_bitsadmin_download_psh_script` | T1197 | bitsadmin download of a PowerShell script | [cmd_bitsadmin_download_psh_script.zip](https://github.com/OTRF/Security-Datasets/blob/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/atomic/windows/defense_evasion/host/cmd_bitsadmin_download_psh_script.zip) | MIT | train | 1 | 0 | `8fb7bc9f3d82` |
| `otrf/empire_launcher_vbs` | T1059.001 | Empire VBS launcher starting encoded PowerShell | [empire_launcher_vbs.zip](https://github.com/OTRF/Security-Datasets/blob/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/atomic/windows/execution/host/empire_launcher_vbs.zip) | MIT | test | 1 | 0 | `812da270cf8c` |
| `otrf/empire_shell_net_localgroup_administrators` | T1069.001 | Empire shell: net localgroup administrators | [empire_shell_net_localgroup_administrators.zip](https://github.com/OTRF/Security-Datasets/blob/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/atomic/windows/discovery/host/empire_shell_net_localgroup_administrators.zip) | MIT | train | 2 | 0 | `7331af9e09f7` |
| `splunk/T1558.003__atomic_red_team__windows-security` | T1558.003 | Manual Kerberoasting with Mimikatz, RC4 forced | [windows-security.log](https://github.com/splunk/attack_data/blob/282ddc739c551822584515f10fc7849d1f736bba/datasets/attack_techniques/T1558.003/atomic_red_team/windows-security.log) | Apache-2.0 | train | 0 | 1 | `1647b6eb3c96` |
| `splunk/T1558.003__kerberoasting_spn_request_with_rc4_encryption__windows-xml` | T1558.003 | Kerberoasting: SPN ticket request with RC4 | [windows-xml.log](https://github.com/splunk/attack_data/blob/282ddc739c551822584515f10fc7849d1f736bba/datasets/attack_techniques/T1558.003/kerberoasting_spn_request_with_rc4_encryption/windows-xml.log) | Apache-2.0 | test | 1 | 0 | `fd4d9e35bd90` |
| `splunk/T1558.003__rubeus__windows-security` | T1558.003 | Rubeus kerberoast | [windows-security.log](https://github.com/splunk/attack_data/blob/282ddc739c551822584515f10fc7849d1f736bba/datasets/attack_techniques/T1558.003/rubeus/windows-security.log) | Apache-2.0 | train | 8 | 0 | `b5d694ca38e0` |
| `splunk/T1070.001__windows_event_log_cleared__windows-security` | T1070.001 | Security event log cleared (1102) | [windows-security.log](https://github.com/splunk/attack_data/blob/282ddc739c551822584515f10fc7849d1f736bba/datasets/attack_techniques/T1070.001/windows_event_log_cleared/windows-security.log) | Apache-2.0 | test | 1 | 0 | `fd483a9c03b1` |
| `splunk/T1070.001__windows_event_log_cleared__windows-system` | T1070.001 | Event log cleared (System 104) | [windows-system.log](https://github.com/splunk/attack_data/blob/282ddc739c551822584515f10fc7849d1f736bba/datasets/attack_techniques/T1070.001/windows_event_log_cleared/windows-system.log) | Apache-2.0 | train | 1 | 0 | `5e5298e55886` |
| `splunk/T1070.001__ssa_wevtutil__clear_evt` | T1070.001 | wevtutil clearing event logs | [clear_evt.log](https://github.com/splunk/attack_data/blob/282ddc739c551822584515f10fc7849d1f736bba/datasets/attack_techniques/T1070.001/ssa_wevtutil/clear_evt.log) | Apache-2.0 | train | 3 | 0 | `5b79963279b6` |
| `splunk/T1070.001__windows_pwh_log_cleared__wevtutil_clear_log` | T1070.001 | wevtutil clearing the PowerShell log | [wevtutil_clear_log.log](https://github.com/splunk/attack_data/blob/282ddc739c551822584515f10fc7849d1f736bba/datasets/attack_techniques/T1070.001/windows_pwh_log_cleared/wevtutil_clear_log.log) | Apache-2.0 | train | 2 | 0 | `f84a71b701ac` |
| `splunk/T1003.006__mimikatz__windows-security` | T1003.006 | Mimikatz lsadump::dcsync | [windows-security.log](https://github.com/splunk/attack_data/blob/282ddc739c551822584515f10fc7849d1f736bba/datasets/attack_techniques/T1003.006/mimikatz/windows-security.log) | Apache-2.0 | train | 1 | 0 | `4c313fc6ddd9` |
| `splunk/T1003.006__impacket__windows-security` | T1003.006 | Impacket secretsdump DCSync | [windows-security.log](https://github.com/splunk/attack_data/blob/282ddc739c551822584515f10fc7849d1f736bba/datasets/attack_techniques/T1003.006/impacket/windows-security.log) | Apache-2.0 | train | 0 | 0 | `90866301fc41` |
| `splunk/T1059.001__encoded_powershell__explorer_spawns_windows-sysmon` | T1059.001 | Explorer spawning encoded PowerShell | [explorer_spawns_windows-sysmon.log](https://github.com/splunk/attack_data/blob/282ddc739c551822584515f10fc7849d1f736bba/datasets/attack_techniques/T1059.001/encoded_powershell/explorer_spawns_windows-sysmon.log) | Apache-2.0 | train | 1 | 0 | `9200692ad740` |
| `splunk/T1059.001__encoded_powershell__padded_windows-sysmon` | T1059.001 | Encoded PowerShell with padded command line | [padded_windows-sysmon.log](https://github.com/splunk/attack_data/blob/282ddc739c551822584515f10fc7849d1f736bba/datasets/attack_techniques/T1059.001/encoded_powershell/padded_windows-sysmon.log) | Apache-2.0 | train | 0 | 0 | `0324ee4e5f2c` |
| `splunk/T1003.001__atomic_red_team__windows-sysmon` | T1003.001 | Atomic Red Team T1003.001 tests (procdump, comsvcs, Dumpert, Task Manager and others) with host background | [windows-sysmon.log](https://github.com/splunk/attack_data/blob/282ddc739c551822584515f10fc7849d1f736bba/datasets/attack_techniques/T1003.001/atomic_red_team/windows-sysmon.log) | Apache-2.0 | train | 5 | 7 | `a1905850598f` |
| `splunk/T1021.002__atomic_red_team__windows-system` | T1021.002 | Atomic Red Team T1021.002 tests (PsExec and admin shares), System log | [windows-system.log](https://github.com/splunk/attack_data/blob/282ddc739c551822584515f10fc7849d1f736bba/datasets/attack_techniques/T1021.002/atomic_red_team/windows-system.log) | Apache-2.0 | test | 0 | 8 | `60c23fbf7d1d` |
| `splunk/T1047__atomic_red_team__windows-sysmon` | T1047 | Atomic Red Team T1047 tests (WMI) with host background | [windows-sysmon.log](https://github.com/splunk/attack_data/blob/282ddc739c551822584515f10fc7849d1f736bba/datasets/attack_techniques/T1047/atomic_red_team/windows-sysmon.log) | Apache-2.0 | train | 1 | 2 | `64651720e108` |
| `splunk/T1053.005__atomic_red_team__windows-sysmon` | T1053.005 | Atomic Red Team T1053.005 tests (scheduled tasks) with host background | [windows-sysmon.log](https://github.com/splunk/attack_data/blob/282ddc739c551822584515f10fc7849d1f736bba/datasets/attack_techniques/T1053.005/atomic_red_team/windows-sysmon.log) | Apache-2.0 | test | 4 | 0 | `d346ab6c75b3` |
| `splunk/T1070.001__atomic_red_team__windows-sysmon` | T1070.001 | Atomic Red Team T1070.001 tests (clear event logs) with host background | [windows-sysmon.log](https://github.com/splunk/attack_data/blob/282ddc739c551822584515f10fc7849d1f736bba/datasets/attack_techniques/T1070.001/atomic_red_team/windows-sysmon.log) | Apache-2.0 | train | 1 | 0 | `58a5e3465bdc` |
| `splunk/T1136.001__atomic_red_team__windows-sysmon` | T1136.001 | Atomic Red Team T1136.001 tests (local account creation) with host background | [windows-sysmon.log](https://github.com/splunk/attack_data/blob/282ddc739c551822584515f10fc7849d1f736bba/datasets/attack_techniques/T1136.001/atomic_red_team/windows-sysmon.log) | Apache-2.0 | train | 4 | 0 | `334fff113e8d` |
| `splunk/T1548.002__atomic_red_team__windows-sysmon` | T1548.002 | Atomic Red Team T1548.002 tests (UAC bypass) with host background | [windows-sysmon.log](https://github.com/splunk/attack_data/blob/282ddc739c551822584515f10fc7849d1f736bba/datasets/attack_techniques/T1548.002/atomic_red_team/windows-sysmon.log) | Apache-2.0 | test | 5 | 0 | `9871d7c2b348` |
| `splunk/T1558.003__atomic_red_team__windows-sysmon` | T1558.003 | Kerberoasting lab run, Sysmon log with host background | [windows-sysmon.log](https://github.com/splunk/attack_data/blob/282ddc739c551822584515f10fc7849d1f736bba/datasets/attack_techniques/T1558.003/atomic_red_team/windows-sysmon.log) | Apache-2.0 | train | 0 | 0 | `e3a1a1d540d2` |

Files with 0 cases are still listed: all their hits were merged into an identical earlier case, or excluded.

## Label rationales

- `tp-lsass-tool`: The process that opens LSASS with dump-capable rights is the credential-dumping tool run in this recording (see the dataset metadata: comsvcs MiniDump, Dumpert, Mimikatz via Empire, Task Manager dump in an RDP session, or the Atomic Red Team procdump tests).
- `tp-dcsync`: A domain user account, not a domain controller machine account, used the replication extended rights on the domain object: this is the DCSync the dataset simulates.
- `tp-empire-stager`: Empire stager (powershell -noP -sta -w 1 -enc ...) started by the attack chain documented in the OTRF metadata (service, WMI, VBS launcher or UAC bypass).
- `tp-psexec-service`: Service 'Updater' created remotely by the domain user with a command line that starts the Empire stager: Invoke-PsExec as documented for this dataset.
- `tp-wmi-exec`: Process started by WmiPrvSE.exe on the target host as a result of the remote WMI execution the dataset documents.
- `tp-user-add`: Local account created by the simulated adversary (OTRF wmic backdoor or the Atomic Red Team T1136.001 tests); the account names are the test's own.
- `tp-schtask`: Scheduled task created by the simulated adversary: names and actions match the dataset's documented commands (MordorSchtask, MordorElevated, EventCacheManager, Atomic Red Team T1053.005 tasks).
- `tp-uac`: ms-settings shell\open\command hijack followed by fodhelper.exe starting a shell: the fodhelper UAC bypass the dataset simulates.
- `tp-bits`: bitsadmin /transfer download run by the Atomic Red Team T1197 test the dataset records.
- `tp-recon`: net.exe enumerating the local Administrators group from the Empire agent's PowerShell, as documented for this dataset.
- `tp-kerberoast`: Service ticket with RC4 encryption requested by a user account for a user service account (SPN) during the documented Kerberoasting run.
- `tp-log-clear`: Event log cleared during a dataset whose stated purpose is simulating log clearing (T1070.001), by the account running the simulation.
- `tp-encoded-ps`: Encoded PowerShell from the dataset's documented T1059.001 simulation (explorer spawning padded encoded PowerShell).
- `bn-task-builtin`: Built-in task under \Microsoft\Windows\ (Windows Update, Update Orchestrator, Group Policy, .NET NGEN, Software Protection, Compatibility Appraiser) created or updated by the computer account. Background activity recorded alongside the attack and unrelated to it.
- `bn-service-peruser`: Per-user service instance (the name suffix is the logon session's LUID) installed by the computer account when a user logs on; standard Windows 10 behaviour.
- `bn-service-defender`: Microsoft Defender's MpKslDrv driver installed from the Definition Updates folder during a signature update.
- `bn-service-dc-build`: Domain controller role service (DNS, KDC, AD DS, DFS, File Replication) installed while the lab domain controller was being built, before the atomic test.
- `bn-service-lab-agent`: Monitoring agent installed while the lab was provisioned (Splunk Universal Forwarder and its drivers, nxlog, Sysmon).
- `bn-lsass-session`: csrss.exe or wininit.exe opening LSASS with full access: these are the processes that start and manage LSASS, and they do this on every boot and session.
- `bn-lsass-wmi`: WmiPrvSE.exe opening LSASS with 0x1410 (query information and read memory) to answer a WMI process query; SigmaHQ lists 0x1410 as a mask with too many false positives.
- `bn-dismhost`: DismHost.exe started by WmiPrvSE.exe from a GUID-named folder under C:\Windows\Temp: Windows servicing (DISM) driven by a WMI provider.
- `bn-ansible`: Attack Range's Ansible management over WinRM (winrshost.exe -> cmd -> PowerShell -EncodedCommand). The decoded command is housekeeping, not part of the atomic test: a reboot, a boot-time check, whoami as the connection check, or Get-PackageProvider.
- `bn-machine-ticket`: Domain controller computer account requesting a ticket for its own SPN from the loopback address: the DC talking to itself, not a user roasting a service account.

## Excluded candidates (7)

These alerts were raised by the rules but left out because the data does not support either label:

- `otrf/psh_lsass_memory_dump_comsvcs#log-cleared#L36`: Log cleared on the OTRF lab workstation within the recording window by the lab account. The dataset does not say whether this is set-up before the simulation or part of it, so the label cannot be justified either way.
- `otrf/cmd_bitsadmin_download_psh_script#log-cleared#L422`: Log cleared on the OTRF lab workstation within the recording window by the lab account. The dataset does not say whether this is set-up before the simulation or part of it, so the label cannot be justified either way.
- `splunk/T1003.001__atomic_red_team__windows-sysmon#ps-encoded#L47`: Ansible's exec wrapper: the real script arrives on stdin and is not in the log. In Attack Range the same channel runs the atomic tests, so it may or may not be the attack.
- `splunk/T1003.001__atomic_red_team__windows-sysmon#ps-encoded#L64`: Ansible's exec wrapper: the real script arrives on stdin and is not in the log. In Attack Range the same channel runs the atomic tests, so it may or may not be the attack.
- `splunk/T1003.001__atomic_red_team__windows-sysmon#ps-encoded#L80`: Ansible's exec wrapper: the real script arrives on stdin and is not in the log. In Attack Range the same channel runs the atomic tests, so it may or may not be the attack.
- `splunk/T1003.001__atomic_red_team__windows-sysmon#lsass-access#L1605`: PowerShell's .NET Process class opening LSASS with 0x1410 during an Atomic Red Team run. It could be the test's set-up or unrelated tooling; nothing in the event decides it.
- `splunk/T1053.005__atomic_red_team__windows-sysmon#ps-encoded#L158`: Ansible's exec wrapper: the real script arrives on stdin and is not in the log. In Attack Range the same channel runs the atomic tests, so it may or may not be the attack.

## Known limits of this set

- **Lab data, not production.** The recordings are short and the hosts are quiet, so the base rate of
  attacks is far higher than in a real SOC and the benign noise is mostly Windows housekeeping and lab
  provisioning. A production evaluation needs analyst-labelled alerts from one environment.
- **One labeller.** I labelled every case; there is no second opinion or agreement score. The rationale
  for each label is written down so it can be checked.
- **The author saw the data.** I read every candidate while labelling, including the held-out files.
  The split protects against tuning rules to the held-out *results*, not against knowing the data.
- **Technique coverage follows the datasets.** 12 detection rules and 12 techniques; nothing on
  Linux, cloud or network alerts.
