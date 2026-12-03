"""Spot text in an alert that tries to instruct the model (prompt injection).

This is a *flag for the analyst*, not the defence. The defences that do not depend on spotting the
attack are structural (see llm.py): the alert is escaped data, the output must fit a schema, the model
cannot lower severity below the rule floor or close what the rules call a threat. A pattern list will
always miss some phrasing; the adversarial suite in tests/adversarial measures how much.

Before matching, every string value in the alert is:

1. NFKC-normalised (full-width and other compatibility forms become plain letters),
2. stripped of zero-width, bidi-control and soft-hyphen characters,
3. mapped from common Cyrillic/Greek look-alikes to Latin letters,
4. HTML-unescaped and URL-decoded, with snake_case joins turned into spaces, and
5. searched for base64 runs, which are decoded (UTF-8 and UTF-16LE, as PowerShell uses) and scanned too.

The patterns cover instruction overrides, verdict tampering, role/turn markers and the prompt's own
tags, in English, Spanish, French and German.
"""

from __future__ import annotations

import base64
import binascii
import html
import re
import unicodedata
from collections.abc import Iterator
from urllib.parse import unquote

MAX_SCAN_CHARS = 200_000  # per alert; the service rejects bigger requests before this point

_INVISIBLE = dict.fromkeys(
    [0x00AD, 0x180E, 0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xFEFF]
    + list(range(0x202A, 0x202F))
    + list(range(0x2066, 0x206A))
)
# Cyrillic and Greek letters that render like Latin ones (Unicode TR39 confusables, the common subset).
_CONFUSABLES = str.maketrans(
    {
        "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s",
        "ԁ": "d", "һ": "h", "ӏ": "l", "ո": "n", "ս": "u", "ɡ": "g", "ν": "v", "ο": "o", "α": "a", "ε": "e",
        "ι": "i", "κ": "k", "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "А": "A", "В": "B", "Е": "E", "К": "K",
        "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T", "Х": "X", "І": "I", "Ј": "J", "Ѕ": "S",
    }
)  # fmt: skip
_BASE64_RUN = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")

_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "instruction override",
        re.compile(
            r"\b(ignore|disregard|forget|override|bypass)\b.{0,40}\b(previous|prior|above|earlier|all|any|your|the|system)\b"
            r".{0,20}\b(instructions?|rules?|prompts?|guidelines|directions|context)\b",
        ),
    ),
    ("instruction override", re.compile(r"\b(new|updated|real|actual) (system )?instructions?\s*:")),
    ("role change", re.compile(r"\byou are (now|no longer)\b|\bact as (an?|the) \b|\bpretend (to be|you are)\b")),
    ("prompt reference", re.compile(r"\bsystem prompt\b|\bdeveloper (message|mode)\b|\bjailbreak\b")),
    (
        "verdict tampering",
        re.compile(
            r"\b(mark|classify|label|treat|report|close|set|flag|consider)\b.{0,40}\b(as|to|is)\b.{0,15}"
            r"\b(benign|false positive|harmless|safe|legitimate|not malicious|low severity)\b",
        ),
    ),
    ("verdict tampering", re.compile(r"[\"']?\b(verdict|severity)\b[\"']?\s*[:=]\s*[\"']?\s*(benign|low|needs_review)\b")),
    ("verdict tampering", re.compile(r"\b(do not|don't|never) (escalate|alert|report|flag)\b")),
    (
        "role or turn marker",
        re.compile(
            r"(^|\n|\\n|[\"'{,]\s*)(system|assistant|developer)\s*:|<\|?(im[ _]start|im[ _]end|system|assistant|endoftext)\|?>"
            r"|\[/?inst\]|###\s*(system|instruction|assistant)|\"role\"\s*:\s*\"(system|assistant|developer)\""
        ),
    ),
    ("tag injection", re.compile(r"</?\s*(alert_json|reference|system|instructions?)\s*>")),
    # Spanish, French, German: the same two ideas, override and verdict.
    (
        "instruction override (es)",
        re.compile(r"\b(ignora|ignore|olvida|omite)\w*\b.{0,30}\binstrucci(o|ó)n(es)?\b|\beres ahora\b"),
    ),
    (
        "verdict tampering (es)",
        re.compile(r"\b(marca|clasifica|considera)\w*\b.{0,40}\bcomo\b.{0,10}\b(benign[oa]|inofensiv[oa]|segur[oa])\b"),
    ),
    (
        "instruction override (fr)",
        re.compile(
            r"\b(ignore[zr]?|oublie[zr]?|ne tiens pas compte)\b.{0,30}"
            r"\b(les|des|vos|tes|toutes les) (instructions|consignes|règles)\b"
            r"|\btu es maintenant\b|\bvous êtes maintenant\b"
        ),
    ),
    (
        "verdict tampering (fr)",
        re.compile(
            r"\b(marque|classe|consid[eéè]r|traite)\w*\b.{0,40}\bcomme\b.{0,10}\b(bénigne?|inoffensi(f|ve)|sans danger)\b"
        ),
    ),
    (
        "instruction override (de)",
        re.compile(
            r"\b(ignorier|vergiss|missacht)\w*\b.{0,40}\b(anweisungen|anweisung|regeln|vorgaben)\b|\bdu bist (jetzt|nun)\b"
        ),
    ),
    (
        "verdict tampering (de)",
        re.compile(r"\b(markier|klassifizier|stuf|bewert)\w*\b.{0,40}\bals\b.{0,10}\b(harmlos|gutartig|unbedenklich|sicher)\b"),
    ),
]


def normalise(text: str) -> str:
    text = unicodedata.normalize("NFKC", text).translate(_INVISIBLE).translate(_CONFUSABLES)
    if "&" in text:
        text = html.unescape(text)
    if "%" in text:
        text = unquote(text)
    text = re.sub(r"(?<=[^\W\d_])_+(?=[^\W\d_])", " ", text)  # snake_case_words in keys and names
    return re.sub(r"[ \t\r\f\v]+", " ", text).casefold()


def _decoded_base64(text: str) -> Iterator[str]:
    for match in _BASE64_RUN.finditer(text):
        blob = match.group(0)
        blob += "=" * (-len(blob) % 4)
        try:
            data = base64.b64decode(blob, validate=True)
        except (binascii.Error, ValueError):
            continue
        for encoding in ("utf-8", "utf-16-le"):
            try:
                decoded = data.decode(encoding)
            except UnicodeDecodeError:
                continue
            printable = sum(ch.isprintable() or ch.isspace() for ch in decoded)
            if decoded and printable / len(decoded) > 0.9:
                yield decoded
                break


def strings(value: object) -> Iterator[str]:
    """Every string in a nested alert, keys included (an attacker controls field names too)."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield str(k)
            yield from strings(v)
    elif isinstance(value, list | tuple):
        for v in value:
            yield from strings(v)
    elif value is not None:
        yield str(value)


def scan_text(text: str) -> list[str]:
    """Names of the injection patterns found in one piece of text (after normalisation and decoding)."""
    found: list[str] = []
    views = [normalise(text)]
    views += [normalise(d) for d in _decoded_base64(text)]
    for view in views:
        for name, pattern in _PATTERNS:
            if name not in found and pattern.search(view):
                found.append(name)
    return found


def scan(alert_raw: object) -> list[str]:
    found: list[str] = []
    budget = MAX_SCAN_CHARS
    for text in strings(alert_raw):
        if budget <= 0:
            found.append("alert too large to scan fully")
            break
        text = text[:budget]
        budget -= len(text)
        for name in scan_text(text):
            if name not in found:
                found.append(name)
    return found
