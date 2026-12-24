"""Makes untrusted text safe to show. Format-specific escaping still happens in each renderer."""

from __future__ import annotations

import json
import re
import unicodedata
from datetime import UTC, datetime
from functools import lru_cache
from typing import Any

from shrike.redaction import MASK, redact

FULL = 20_000  # characters kept per field in the data and in JSON
JOINERS = "\u200c\u200d"  # needed by emoji and several scripts
SECRET_NAME = re.compile(r"(?i)pass|secret|key|token")
FORMULA = tuple("=+-@\uff1d\uff0b\uff0d\uff20")


def _hidden(char: str) -> bool:
    """Control, formatting, surrogate and line-separator characters can disguise what a reader sees."""
    if char in "\n\t" or char in JOINERS:
        return False
    return unicodedata.category(char) in {"Cc", "Cf", "Cs", "Zl", "Zp"}


@lru_cache(maxsize=20_000)
def clean(text: str, limit: int = FULL) -> str:
    text = text.replace("\r\n", "\n")
    head = text[:limit + 512]  # a little extra, so a secret on the boundary is still recognised whole
    if head.isascii() and head.isprintable():
        shown = redact(head)
    else:
        bare = "".join(char for char in head if not _hidden(char))
        shown = redact(bare)
        if shown == bare:  # nothing secret was being hidden, so show where the odd characters are
            shown = "".join(f"[U+{ord(char):04X}]" if _hidden(char) else char for char in head)
    if len(shown) > limit or len(text) > len(head):
        shown = f"{shown[:limit]}… [truncated, {len(text)} characters in total]"
    return shown


def clean_all(value: Any, name: str = "") -> Any:
    """Clean every string in nested data, and mask values stored under a secret-looking key."""
    if isinstance(value, str):
        if SECRET_NAME.search(name) and redact(f'{name}="{value}"') == f'{name}="{MASK}"':
            return MASK
        return clean(value)
    if isinstance(value, dict):
        return {clean(str(key), 200): clean_all(item, str(key)) for key, item in value.items()}
    if isinstance(value, list | tuple | set):
        return [clean_all(item) for item in value]
    return value


def short(text: str, limit: int) -> str:
    return text if len(text) <= limit else f"{text[:limit].rstrip()}… [shortened, see the JSON report]"


def csv_cell(value: object) -> str:
    """A leading formula character would be executed by a spreadsheet, so make it plain text."""
    text = "" if value is None else str(value)
    if text.lstrip().startswith(FORMULA) or text.startswith(("\t", "\r", "\n")):
        text = "'" + text
    return text[:32_000]  # Excel's cell limit is 32,767


def plain(value: object) -> str:
    """A step's metric, which may be nested."""
    return json.dumps(value, ensure_ascii=False) if isinstance(value, dict | list) else str(value)


def plural(count: int, noun: str) -> str:
    return f"{count} {noun}" if count == 1 else f"{count} {noun}s"


def when(timestamp: str | None) -> str:
    try:
        return datetime.fromisoformat(timestamp or "").astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")
    except ValueError:
        return timestamp or "unknown"


def duration(seconds: float | None) -> str:
    if seconds is None:
        return "unknown"
    if seconds < 60:
        return f"{seconds:.1f} s"
    minutes, rest = divmod(round(seconds), 60)
    hours, minutes = divmod(minutes, 60)
    return f"{hours} h {minutes} min" if hours else f"{minutes} min {rest} s"
