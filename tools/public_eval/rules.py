"""Detection rules that turn raw Windows events into alerts for the public evaluation set.

Each rule is a simplified Python version of the *selection* of a public SigmaHQ rule (the path in
``sigma`` points to the rule in github.com/SigmaHQ/sigma). The Sigma ``filter_*`` sections are left out
on purpose: a broad rule produces the kind of noisy alert stream a SOC actually triages, so the
benign cases in the set are real false positives from the same recordings, not invented ones.
Deciding which hits are noise is the job of the triage code under test, not of these rules.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass


def _l(event: dict, key: str) -> str:
    return str(event.get(key) or "").lower()


def _proc(event: dict) -> str:
    return _l(event, "Image") or _l(event, "NewProcessName")


def _cmd(event: dict) -> str:
    return _l(event, "CommandLine")


def _is_proc_create(event: dict) -> bool:
    return (event.get("EventID") == 1 and "sysmon" in _l(event, "Channel")) or event.get("EventID") == 4688


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    technique: str
    tactic: str
    level: str
    sigma: str
    match: Callable[[dict], bool]


LSASS_MASKS = ("0x1010", "0x1038", "0x1410", "0x1438", "0x143a", "0x1fffff", "0x1f3fff", "0x1f1fff", "0x1f0fff", "0x40")
DS_REPLICATION_GUIDS = (
    "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",
    "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2",
    "89e95b76-444d-4c62-991a-0facbeda640c",
    "replicating directory changes all",
    "replicating directory changes in filtered set",
)


def lsass_access(e: dict) -> bool:
    return (
        e.get("EventID") == 10
        and _l(e, "TargetImage").endswith("\\lsass.exe")
        and any(m == _l(e, "GrantedAccess") for m in LSASS_MASKS)
    )


def dcsync(e: dict) -> bool:
    props = _l(e, "Properties")
    return e.get("EventID") == 4662 and any(g in props for g in DS_REPLICATION_GUIDS)


def kerberos_rc4(e: dict) -> bool:
    return e.get("EventID") == 4769 and _l(e, "TicketEncryptionType") == "0x17" and _l(e, "Status") in ("", "0x0")


def log_cleared(e: dict) -> bool:
    if e.get("EventID") == 1102 or (e.get("EventID") == 104 and "system" in _l(e, "Channel")):
        return True
    cmd = _cmd(e)
    return _is_proc_create(e) and (
        (_proc(e).endswith("\\wevtutil.exe") and any(f" {x} " in f"{cmd} " for x in ("cl", "clear-log")))
        or "clear-eventlog" in cmd
    )


def service_install(e: dict) -> bool:
    return e.get("EventID") in (7045, 4697)


def wmi_child(e: dict) -> bool:
    return _is_proc_create(e) and (_l(e, "ParentImage") or _l(e, "ParentProcessName")).endswith("\\wmiprvse.exe")


def schtasks_create(e: dict) -> bool:
    if e.get("EventID") in (4698, 4702):  # created or updated (win_security_susp_scheduled_task_update.yml)
        return True
    return _is_proc_create(e) and _proc(e).endswith("\\schtasks.exe") and "/create" in _cmd(e)


def encoded_powershell(e: dict) -> bool:
    if not _is_proc_create(e):
        return False
    proc, cmd = _proc(e), _cmd(e)
    if not (proc.endswith(("\\powershell.exe", "\\pwsh.exe")) or "powershell" in cmd):
        return False
    return any(f" {flag} " in f" {cmd} " for flag in ("-e", "-en", "-enc", "-enco", "-encodedcommand", "-ec"))


def uac_ms_settings(e: dict) -> bool:
    if e.get("EventID") in (12, 13) and "\\ms-settings\\shell\\open\\command" in _l(e, "TargetObject"):
        return True
    return _is_proc_create(e) and (_l(e, "ParentImage")).endswith("\\fodhelper.exe")


def bitsadmin_download(e: dict) -> bool:
    cmd = _cmd(e)
    return (
        _is_proc_create(e)
        and _proc(e).endswith("\\bitsadmin.exe")
        and any(x in cmd for x in ("/transfer", "/addfile", "/download"))
    )


def user_created(e: dict) -> bool:
    if e.get("EventID") == 4720:
        return True
    cmd = _cmd(e)
    return _is_proc_create(e) and _proc(e).endswith(("\\net.exe", "\\net1.exe")) and " user " in cmd and "/add" in cmd


def local_admin_group_recon(e: dict) -> bool:
    cmd = _cmd(e)
    return (
        _is_proc_create(e)
        and _proc(e).endswith(("\\net.exe", "\\net1.exe"))
        and "localgroup" in cmd
        and "administrators" in cmd
        and "/add" not in cmd
    )


RULES: tuple[Rule, ...] = (
    Rule(
        "lsass-access",
        "LSASS process access with dump-capable rights",
        "T1003.001",
        "credential-access",
        "high",
        "rules/windows/process_access/proc_access_win_lsass_memdump.yml",
        lsass_access,
    ),
    Rule(
        "ds-replication",
        "Active Directory replication rights used (possible DCSync)",
        "T1003.006",
        "credential-access",
        "high",
        "rules/windows/builtin/security/win_security_ad_replication_non_machine_account.yml",
        dcsync,
    ),
    Rule(
        "kerberos-rc4",
        "Kerberos service ticket requested with RC4 encryption",
        "T1558.003",
        "credential-access",
        "medium",
        "rules/windows/builtin/security/win_security_susp_rc4_kerberos.yml",
        kerberos_rc4,
    ),
    Rule(
        "log-cleared",
        "Windows event log cleared",
        "T1070.001",
        "defense-evasion",
        "high",
        "rules/windows/builtin/security/win_security_audit_log_cleared.yml",
        log_cleared,
    ),
    Rule(
        "service-install",
        "New service installed",
        "T1543.003",
        "persistence",
        "medium",
        "rules/windows/builtin/system/service_control_manager/win_system_service_install_susp.yml",
        service_install,
    ),
    Rule(
        "wmiprvse-child",
        "Process spawned by the WMI provider host",
        "T1047",
        "execution",
        "medium",
        "rules/windows/process_creation/proc_creation_win_wmiprvse_spawning_process.yml",
        wmi_child,
    ),
    Rule(
        "schtask-create",
        "Scheduled task created",
        "T1053.005",
        "persistence",
        "low",
        "rules/windows/process_creation/proc_creation_win_schtasks_creation.yml",
        schtasks_create,
    ),
    Rule(
        "ps-encoded",
        "PowerShell with an encoded command",
        "T1059.001",
        "execution",
        "high",
        "rules/windows/process_creation/proc_creation_win_powershell_base64_encoded_cmd.yml",
        encoded_powershell,
    ),
    Rule(
        "uac-ms-settings",
        "UAC bypass via ms-settings handler (fodhelper)",
        "T1548.002",
        "privilege-escalation",
        "high",
        "rules/windows/process_creation/proc_creation_win_uac_bypass_fodhelper.yml",
        uac_ms_settings,
    ),
    Rule(
        "bitsadmin-download",
        "File download with bitsadmin",
        "T1197",
        "defense-evasion",
        "medium",
        "rules/windows/process_creation/proc_creation_win_bitsadmin_download.yml",
        bitsadmin_download,
    ),
    Rule(
        "user-created",
        "Local user account created",
        "T1136.001",
        "persistence",
        "medium",
        "rules/windows/builtin/security/win_security_user_creation.yml",
        user_created,
    ),
    Rule(
        "local-admin-recon",
        "Local Administrators group enumerated",
        "T1069.001",
        "discovery",
        "low",
        "rules/windows/process_creation/proc_creation_win_net_groups_and_accounts_recon.yml",
        local_admin_group_recon,
    ),
)
