"""Notices that a project changed while it was scanned. Steps read it one after the other, so an edit in between means that
their results describe different versions. Size and time of change are compared: hashing everything twice would be slow."""

from __future__ import annotations

from pathlib import Path

from shrike.context import StepContext
from shrike.contracts import Model

SEEN = "source_files"
SHOWN = 5


class SeenFiles(Model):
    files: dict[str, str]  # path -> size and time of change


def stamp(path: Path) -> str:
    try:
        info = path.stat()
    except OSError:
        return "gone"
    return f"{info.st_size} {info.st_mtime_ns}"


def changes(ctx: StepContext) -> list[str]:
    """One coverage gap if files that discovery saw have changed since. New files do not show here."""
    seen = ctx.load(SEEN, SeenFiles)
    changed = sorted(name for name, before in seen.files.items() if stamp(ctx.target / name) != before) if seen else []
    if not changed:
        return []
    more = f" and {len(changed) - SHOWN} more" if len(changed) > SHOWN else ""
    return [(f"{len(changed)} files changed while the scan ran, so its results may describe different versions of them: "
            f"{', '.join(changed[:SHOWN])}{more}. Scan again to get one consistent result")]
