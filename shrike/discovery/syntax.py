"""Small, linear-time helpers for reading call chains and nested brackets without a full parser."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

LITERALS = {'"': re.compile(r'"(?:\\.|[^"\\])*"?', re.DOTALL), "'": re.compile(r"'(?:\\.|[^'\\])*'?", re.DOTALL),
            "`": re.compile(r"`(?:\\.|[^`\\])*`?", re.DOTALL)}
DELIMITERS = {pair: re.compile(rf"[\"'`{re.escape(pair)}]") for pair in ("()", "[]", "{}")}
LINK = re.compile(r"\s{0,200}(?:\.|\?\.|->|\?->|::)\s{0,200}(\w{1,80})(?:<[^<>()]{0,200}>)?\s{0,20}\(")
# A leading string argument, optionally named. The literal must be the whole argument to count as static.
FIRST_STRING = re.compile(r"""\s{0,200}(?:\w{1,40}\s{0,5}:\s{0,5})?@?(?:"([^"\n]{0,500})"|'([^'\n]{0,500})')\s{0,200}(?=,|\)|$)""")


def closing(text: str, start: int, pair: str = "()", limit: int = 1_000_000) -> int:
    """Offset of the bracket that closes one opened just before `start`, or the end of the range searched."""
    depth, position, end = 1, start, min(len(text), start + limit)
    pattern = DELIMITERS[pair]
    while found := pattern.search(text, position, end):
        char, position = found.group(), found.end()
        if char in LITERALS:
            literal = LITERALS[char].match(text, found.start(), end)
            position = literal.end() if literal else position
        elif char == pair[0]:
            depth += 1
        else:
            depth -= 1
            if not depth:
                return found.start()
    return end


@dataclass(frozen=True)
class Call:
    name: str
    args: str
    offset: int  # of `args` in the text


def chain(text: str, position: int, limit: int = 1_000_000) -> Iterator[Call]:
    """The calls in `.a(...).b(...)` starting at `position`."""
    for _ in range(40):
        link = LINK.match(text, position)
        if not link:
            return
        end = closing(text, link.end(), limit=limit)
        yield Call(link.group(1), text[link.end():end], link.end())
        position = end + 1


def first_string(args: str) -> str | None:
    """The first argument if it is a plain string literal."""
    found = FIRST_STRING.match(args)
    return None if found is None else found.group(1) if found.group(1) is not None else found.group(2)


def split_arguments(args: str) -> list[str]:
    """Top-level comma-separated arguments."""
    parts, start, position = [], 0, 0
    pattern = re.compile(r"[\"'`,()\[\]{}]")
    depth = 0
    while found := pattern.search(args, position):
        char, position = found.group(), found.end()
        if char in LITERALS:
            literal = LITERALS[char].match(args, found.start())
            position = literal.end() if literal else position
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif not depth:
            parts.append(args[start:found.start()].strip())
            start = position
    return [*parts, args[start:].strip()]


def quoted(text: str) -> list[str]:
    return [left or right for left, right in re.findall(r"\"([^\"\n]{0,300})\"|'([^'\n]{0,300})'", text)]
