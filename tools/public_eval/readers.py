"""Read Windows events from the public dataset files into flat dicts with Sysmon/Security field names.

Three on-disk formats are supported:

- ``otrf-json-zip``: OTRF Security-Datasets, one JSON event per line inside a zip.
- ``xml``: Splunk Attack Data ``XmlWinEventLog`` exports, one ``<Event>`` element per line.
- ``winevent-text``: Splunk Attack Data classic ``WinEventLog`` exports, multi-line ``Key=Value`` blocks.

Every event is returned with a ``_record`` reference that points back to the exact place in the source
file (line number for JSON and XML, ``RecordNumber`` for the text format), so each evaluation case can be
traced to the event it came from.

The files are pinned by SHA-256 in ``sources.json`` and the hash is checked before parsing, which is
why the standard-library XML parser is acceptable here (expat does not fetch external entities).
"""

from __future__ import annotations

import json
import re
import zipfile
from collections.abc import Iterator
from pathlib import Path
from xml.etree import ElementTree  # nosec B405 - input is hash-pinned public data, see module docstring

_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
_HEADER = re.compile(r"^\d{2}/\d{2}/\d{4} \d{2}:\d{2}:\d{2} [AP]M$")
_KV = re.compile(r"^\s*([A-Za-z][A-Za-z /]*?):\s*(.*)$")

# Security event "Message" sections -> Sysmon/XML style field names, per event code.
# The text exports only carry the rendered message, so fields have to be read back out of it.
_TEXT_FIELDS: dict[str, dict[tuple[str, str], str]] = {
    "4769": {
        ("Account Information", "Account Name"): "TargetUserName",
        ("Service Information", "Service Name"): "ServiceName",
        ("Network Information", "Client Address"): "IpAddress",
        ("Additional Information", "Ticket Encryption Type"): "TicketEncryptionType",
        ("Additional Information", "Ticket Options"): "TicketOptions",
        ("Additional Information", "Failure Code"): "Status",
    },
    "4662": {
        ("Subject", "Account Name"): "SubjectUserName",
        ("Subject", "Account Domain"): "SubjectDomainName",
        ("Object", "Object Type"): "ObjectType",
        ("Object", "Object Name"): "ObjectName",
        ("Operation", "Access Mask"): "AccessMask",
        ("Operation", "Properties"): "Properties",
    },
    "4688": {
        ("Creator Subject", "Account Name"): "SubjectUserName",
        ("Creator Subject", "Account Domain"): "SubjectDomainName",
        ("Process Information", "New Process Name"): "NewProcessName",
        ("Process Information", "Creator Process Name"): "ParentProcessName",
        ("Process Information", "Process Command Line"): "CommandLine",
    },
    "7045": {
        ("", "Service Name"): "ServiceName",
        ("", "Service File Name"): "ImagePath",
        ("", "Service Account"): "AccountName",
    },
    "1102": {("Subject", "Account Name"): "SubjectUserName", ("Subject", "Domain Name"): "SubjectDomainName"},
}


def _otrf(path: Path) -> Iterator[dict]:
    with zipfile.ZipFile(path) as zf:
        for name in zf.namelist():
            with zf.open(name) as fh:
                for n, line in enumerate(fh, 1):
                    if not line.strip():
                        continue
                    event = json.loads(line)
                    event["_record"] = f"{name}:line {n}"
                    yield event


def _xml_records(path: Path) -> Iterator[tuple[int, str]]:
    """One ``<Event>...</Event>`` string per event; an event can span lines when a field has newlines."""
    buf: list[str] = []
    start = 0
    for n, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        if not buf and not line.lstrip().startswith("<Event"):
            continue
        if not buf:
            start = n
        buf.append(line)
        if line.rstrip().endswith("</Event>"):
            yield start, "\n".join(buf)
            buf = []


def _xml(path: Path) -> Iterator[dict]:
    for n, line in _xml_records(path):
        root = ElementTree.fromstring(line)  # noqa: S314  # nosec B314 - hash-pinned input
        system = root.find(f"{_NS}System")
        event: dict = {}
        if system is not None:
            event["EventID"] = int(system.findtext(f"{_NS}EventID", "0"))
            event["Channel"] = system.findtext(f"{_NS}Channel", "")
            event["Hostname"] = system.findtext(f"{_NS}Computer", "")
            event["EventRecordID"] = system.findtext(f"{_NS}EventRecordID", "")
            created = system.find(f"{_NS}TimeCreated")
            if created is not None:
                event["UtcTime"] = created.get("SystemTime", "")
        for container in (f"{_NS}EventData", f"{_NS}UserData"):
            node = root.find(container)
            if node is None:
                continue
            for child in node.iter():
                name = child.get("Name") or child.tag.split("}")[-1]
                if child is node or (child.text is None and not child.get("Name")):
                    continue
                event[name] = (child.text or "").strip()
        event["_record"] = f"line {n}, EventRecordID {event.get('EventRecordID', '?')}"
        yield event


def _text(path: Path) -> Iterator[dict]:
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    blocks: list[list[str]] = []
    starts: list[int] = []
    for n, line in enumerate(lines, 1):
        if _HEADER.match(line.strip()):
            blocks.append([line.strip()])
            starts.append(n)
        elif blocks:
            blocks[-1].append(line)
    for start, block in zip(starts, blocks, strict=True):
        head: dict[str, str] = {}
        message: list[str] = []
        in_message = False
        for line in block[1:]:
            if in_message:
                message.append(line)
            elif line.startswith("Message="):
                in_message = True
                message.append(line[len("Message=") :])
            elif "=" in line:
                key, _, value = line.partition("=")
                head[key.strip()] = value.strip()
        code = head.get("EventCode", "")
        event: dict = {
            "EventID": int(code) if code.isdigit() else 0,
            "Channel": head.get("LogName", ""),
            "Hostname": head.get("ComputerName", ""),
            "UtcTime": block[0],
            "EventRecordID": head.get("RecordNumber", ""),
        }
        wanted = _TEXT_FIELDS.get(code, {})
        section = ""
        for raw in message:
            if raw and not raw.startswith(("\t", " ")) and raw.rstrip().endswith(":"):
                section = raw.strip().rstrip(":").strip()
                continue
            match = _KV.match(raw)
            if match and (section, match.group(1).strip()) in wanted:
                event[wanted[(section, match.group(1).strip())]] = match.group(2).strip()
        if code == "4662":  # Properties run over several lines, as GUIDs or as rendered right names
            text = "\n".join(message)
            block = text.split("Properties:", 1)[-1].split("Additional Information:", 1)[0]
            event["Properties"] = " ".join(part.strip() for part in block.splitlines() if part.strip())
        event["_record"] = f"line {start}, RecordNumber {event['EventRecordID']}"
        yield event


READERS = {"otrf-json-zip": _otrf, "xml": _xml, "winevent-text": _text}


def iter_events(path: Path, fmt: str) -> Iterator[dict]:
    return READERS[fmt](path)
