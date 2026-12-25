"""Licences that Python packages state about themselves, where they are installed inside the project (a .venv folder).

Python lockfiles hold no licences. Only the metadata files are read; nothing is imported or run.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from email.parser import HeaderParser
from itertools import islice
from pathlib import Path

from shrike.discovery.files import decode, is_link, read_regular
from shrike_supply.project import Project

MAX_METADATA = 1024 * 1024
MAX_ENTRIES = 20_000
FOLDER = re.compile(r"([A-Za-z0-9_.]{1,200})-([^-/]{1,100})\.dist-info")


def python_key(name: str, version: str) -> tuple[str, str]:
    return re.sub(r"[-_.]+", "-", name).lower(), version.lower()


def _stated(text: str) -> str:
    """The most exact statement: an SPDX expression, else a short licence field, else classifiers."""
    headers = HeaderParser().parsestr(text)
    if expression := headers.get("License-Expression"):
        return str(expression).strip()
    classifiers = [str(item).rpartition("::")[2].strip() for item in headers.get_all("Classifier") or []
                   if str(item).startswith("License ::")]
    named = [item for item in classifiers if item != "OSI Approved"]
    field = str(headers.get("License") or "").strip()
    if field and len(field) <= 100 and "\n" not in field and field.upper() != "UNKNOWN":
        return field
    # Several classifiers may be a choice or a sum. Reading them as a sum errs on the strict side.
    plain = [" ".join(re.sub(r"[()]", " ", item).split()) for item in named]
    return " AND ".join(f"({item})" for item in plain) if len(plain) > 1 else "".join(plain)


def python_licences(project: Project, wanted: set[tuple[str, str]]) -> dict[tuple[str, str], str]:
    found: dict[tuple[str, str], str] = {}
    for key, path in _metadata(project) if wanted else ():
        if key in wanted and key not in found and not is_link(path.parent):
            try:
                found[key] = _stated(decode(read_regular(path, MAX_METADATA)))
            except (OSError, ValueError):
                continue
    return {key: text for key, text in found.items() if text}


def _metadata(project: Project) -> Iterator[tuple[tuple[str, str], Path]]:
    for folder in project.installed:
        if not folder.endswith("site-packages"):
            continue
        try:
            for entry in islice((project.root / folder).iterdir(), MAX_ENTRIES):
                if match := FOLDER.fullmatch(entry.name):
                    yield python_key(match[1], match[2]), entry / "METADATA"
        except OSError:
            continue
