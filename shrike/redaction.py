"""Best-effort secret redaction applied before text reaches logs, evidence, reports or an LLM.

It keeps JSON it is given parseable. Every pattern runs in linear time, because `re` holds the interpreter lock: a
pattern that backtracks on hostile input would also stop the kill switch and step timeouts. Repeats are therefore
possessive (`++`) or bounded, and never overlap with what follows them. Known gap: an unquoted value made only of letters, such as
`password: SuperSecretPass`, looks the same as a type name and is kept unless the key is in .env style.

Standard library only: this file is also mounted into sidecar containers.
"""

from __future__ import annotations

import json
import os
import re
import threading
from pathlib import Path
from typing import TextIO
from urllib.parse import quote

MASK = "[REDACTED]"
KEYWORDS = (r"(?:password|passwd|passphrase|secret|api[_-]?key|access[_-]?key|private[_-]?key|encryption[_-]?key|"
            r"auth[_-]?token|access[_-]?token|refresh[_-]?token|bot[_-]?token|client[_-]?secret)")
KEY_BEGIN = re.compile(r"-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----")
KEY_END = re.compile(r"-----END [A-Z ]{0,40}PRIVATE KEY-----")
KEY_MATERIAL = re.compile(r"(?:[A-Za-z0-9+/=\s]++|\\++[nr])*+")
KEY_LENGTH = 20_000
NEXT_JSON_STRING = re.compile(r"[,:\[{]\s*+\"")
KEY_RUN = re.compile(r"\\u[0-9A-Fa-f]{4}|\\.|[A-Za-z0-9+/]{16,}+={0,2}|[A-Za-z0-9+/]{2,15}={1,2}", re.DOTALL)
NUMBER = re.compile(r"[0-9]++(?:[eE]\+?[0-9]++)?")
# The first entry only finds keys, for scanners that use this list. mask_private_keys() removes them.
PATTERNS = [
    KEY_BEGIN,
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{40,}\b"),
    re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}"),
    re.compile(r"\bxox[abeprs]-[A-Za-z0-9-]{10,}|\bxapp-[A-Za-z0-9-]{20,}"),
    re.compile(r"\b[srw](?:k|hsec)_(?:live_|test_)?[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}"),
    re.compile(r"\b(?:npm|hf|gsk)_[A-Za-z0-9]{30,}\b"),
    re.compile(r"\bSG\.[A-Za-z0-9_-]{16,32}\.[A-Za-z0-9_-]{30,}"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,1024}\.[A-Za-z0-9_-]{8,8192}\.[A-Za-z0-9_-]{8,}"),
]
AUTHORIZATION = re.compile(r"(?i)(authorization[\\\"']{0,4}+\s{0,4}+[:=]\s{0,4}+[\\\"']{0,4}+[A-Za-z]{1,20}+\s{1,4}+)"
                           r"([^\s\"'\\\[\]{},][^\s\"'\\]{5,}+)")
# Needs a digit, so that prose such as "basic authentication" survives.
BEARER = re.compile(r"(?i)\b((?:bearer|basic)\s{1,4}+)(?=[A-Z._~+/=-]{0,200}+[0-9])[A-Za-z0-9._~+/=-]{12,}+")
URL_PASSWORD = re.compile(r"(\b[a-z][a-z0-9+.-]{0,20}+://[^\s:/@\"']{0,200}+:)[^\s@/\"']{1,500}+(@)", re.IGNORECASE)
COOKIE = re.compile(r"(?i)(\b(?:set-)?cookie[\\\"']{0,4}+\s{0,4}+:\s{0,4}+[\\\"'\[]{0,4}+)([^\r\n\"\\]{1,8000}+)")
COOKIE_PAIR = re.compile(r"(?<![^;\s])([^=;\s]++=)([^;\s]{6,}+)")
COOKIE_ATTRIBUTES = {"path=", "domain=", "max-age=", "expires=", "samesite="}
QUOTED = re.compile(rf"(?i)({KEYWORDS}[\w.-]{{0,60}}+[\\\"'\]]{{0,5}}+\s{{0,8}}+[:=]\s{{0,8}}+\\?[\"'])"
                    r"((?:[^\"'\\\n]|\\[^\"'\n]){6,}+)")
# KEY=value and key: value without quotes (.env, YAML, INI, query strings, command lines).
UNQUOTED = re.compile(rf"({KEYWORDS}[\w.-]{{0,60}}+)(\s{{0,8}}+[:=][ \t]{{0,8}}+)([^\s\"'\\,;&]{{6,}}+)", re.IGNORECASE)
REFERENCE = re.compile(r"\$\{|\$\(|\$[A-Z_][A-Z0-9_]*$|\{\{|<[^<>]*>?$|%[A-Z_][A-Z0-9_]*%$|\[REDACTED\]|"
                       r"(?:true|false|null|none|None|True|False|undefined)$")
CODE = re.compile(r"[A-Za-z_][\w.]{0,200}[(\[]|[A-Za-z_][A-Za-z_.-]*[)\]}>:]*$")


MIN_SECRET = 6
_registered: frozenset[str] = frozenset()
_register_lock = threading.Lock()


def _forms(values: set[str]) -> set[str]:
    """The same secret looks different inside JSON or a URL."""
    return values | {json.dumps(value)[1:-1] for value in values} | {
        json.dumps(value, ensure_ascii=False)[1:-1] for value in values} | {quote(value, safe="") for value in values}


def register_secret(value: str) -> None:
    """Remember a secret fetched at run time, so redact() removes it everywhere. Held in memory only."""
    global _registered
    values = {item for item in (value, value.strip()) if len(item) >= MIN_SECRET and item not in MASK}
    with _register_lock:
        _registered |= _forms(values)  # replaced, never changed in place, so readers need no lock


def _known_secrets() -> list[str]:
    names = re.compile(r"(?i)key|token|secret|password")
    values = {value for name, value in os.environ.items() if names.search(name) and len(value) >= 12
              and not os.path.exists(value)}
    return sorted(_forms(values) | _registered, key=len, reverse=True)


def _key_run(match: re.Match[str]) -> str:
    text = match.group(0)
    return text if text.startswith("\\") or NUMBER.fullmatch(text) else MASK


def mask_private_keys(text: str, keep_lines: bool = False) -> str:
    """Mask PEM private keys, including ones cut off before their END line.

    With `keep_lines`, a masked key fills as many lines as before, so that line numbers stay right.
    """
    begins = list(KEY_BEGIN.finditer(text))
    if not begins:
        return text
    ends = list(KEY_END.finditer(text))
    output, position, at = [], 0, 0
    for number, begin in enumerate(begins):
        following = begins[number + 1].start() if number + 1 < len(begins) else len(text)
        while at < len(ends) and ends[at].start() < begin.end():
            at += 1
        output.append(text[position:begin.start()])
        end = ends[at] if at < len(ends) and ends[at].start() < min(following, begin.end() + KEY_LENGTH) else None
        if end and NEXT_JSON_STRING.search(text, begin.end(), end.start()):
            # The markers are in different JSON strings. Mask only what looks like key material between them.
            position = end.end()
            output.append(begin.group(0) + KEY_RUN.sub(_key_run, text[begin.end():end.start()]) + end.group(0))
            continue
        # Without an END line, mask only as far as key material continues.
        rest = end or KEY_MATERIAL.match(text, begin.end())
        position = rest.end() if rest else begin.end()
        lines = text.count("\n", begin.start(), position) + 1 if keep_lines else 1
        output.append("\n".join([MASK] * lines))
    output.append(text[position:])
    return "".join(output)


def _cookie(match: re.Match[str]) -> str:
    def pair(item: re.Match[str]) -> str:
        return item.group(0) if item.group(1).lower() in COOKIE_ATTRIBUTES else f"{item.group(1)}{MASK}"

    return match.group(1) + COOKIE_PAIR.sub(pair, match.group(2))


def _unquoted(match: re.Match[str]) -> str:
    key, separator, value = match.groups()
    environment_style = key.isupper() and separator == "="
    if REFERENCE.match(value):  # ${VAR}, <placeholder>, {{ template }}, already masked, or a literal such as true
        return match.group(0)
    if not environment_style and CODE.match(value) and not re.fullmatch(r"[a-z]{12,}", value):
        return match.group(0)  # token = get_token(), password: SecretStr
    return f"{key}{separator}{MASK}"


def redact(text: str) -> str:
    for value in _known_secrets():
        if value.isdigit():  # not inside a longer number
            text = re.sub(rf"(?<![0-9.]){value}(?![0-9.])", MASK, text)
        else:
            text = text.replace(value, MASK)
    text = mask_private_keys(text)
    for pattern in PATTERNS[1:]:
        text = pattern.sub(MASK, text)
    text = AUTHORIZATION.sub(rf"\1{MASK}", text)
    text = BEARER.sub(rf"\1{MASK}", text)
    text = URL_PASSWORD.sub(rf"\1{MASK}\2", text)
    text = COOKIE.sub(_cookie, text)
    text = QUOTED.sub(rf"\1{MASK}", text)
    return UNQUOTED.sub(_unquoted, text)


LOG_CHUNK = 256 * 1024
LOG_LIMIT = 20 * 1024 * 1024


def _block(source: TextIO) -> str:
    """Whole lines worth about LOG_CHUNK, continued for a while if a private key is still open."""
    lines: list[str] = []
    size = unfinished = 0
    while size < LOG_CHUNK or (unfinished > 0 and size < 3 * LOG_CHUNK):
        line = source.readline(LOG_LIMIT)
        if not line:
            break
        lines.append(line)
        size += len(line)
        unfinished += line.count("-----BEGIN ") - line.count("-----END ")
    return "".join(lines)


def mask_logs(folder: Path) -> list[str]:
    """Redact raw tool logs in place and return the names of any that could not be. Safe to repeat.

    Text is masked in blocks of whole lines. A block grows until any private key in it is complete, so a key is never
    split. Only the start of a huge log is kept.
    """
    failed = []
    for path in sorted(folder.glob("*")) if folder.is_dir() else []:
        temporary = path.with_name(f"{path.name}.masked")
        try:
            if path.is_symlink() or not path.is_file():
                continue
            with path.open(encoding="utf-8", errors="replace") as source, \
                    temporary.open("w", encoding="utf-8", newline="") as output:
                kept, more = 0, True
                while more and kept < LOG_LIMIT:
                    block = _block(source)
                    more = bool(block)
                    output.write(redact(block))
                    kept += len(block)
                if more and source.read(1):
                    output.write("\n[The rest of this log was removed because of its size]\n")
            temporary.replace(path)
        except OSError:
            temporary.unlink(missing_ok=True)
            failed.append(path.name)
    return failed
