"""Which files of a scan may leave the disk, and as what type."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote

from shrike.paths import real
from shrike.redaction import redact
from shrike.reporting.images import LINKABLE, read_png
from shrike.reporting.model import ReportData
from shrike.store import SCAN_ID, Store

REPORTS = {"report.html": "text/html; charset=utf-8", "report.pdf": "application/pdf", "report.csv": "text/csv; charset=utf-8",
           "report.json": "application/json", "report.sarif": "application/json"}
TEXT = LINKABLE | {".html", ".htm", ".svg", ".xml"}  # shown as plain text, so a browser never interprets it
MAX_TEXT = 2 * 1024 * 1024
MAX_REPORT = 100 * 1024 * 1024
BAD_PART = re.compile(r'[\x00-\x1f\\/:*?"<>|]|^\.{0,2}$|[. ]$')


@dataclass(frozen=True)
class Served:
    body: bytes
    content_type: str
    download: str | None = None


def _inside(store: Store, scan_id: str, folder: str, parts: list[str]) -> Path | None:
    """An ordinary file in this folder of the scan, or None. Names are checked before the disk is touched, because merely
    looking at a network path makes Windows log in to the server it names."""
    if not SCAN_ID.fullmatch(scan_id) or not parts or any(BAD_PART.search(part) for part in parts):
        return None
    base = store.root / "runs" / scan_id / folder  # not resolved: if any of it is a link, the check below fails
    try:
        path = real(base.joinpath(*parts))
        return path if path.is_relative_to(base) and path.is_file() else None
    except (OSError, ValueError):
        return None


def named(data: ReportData) -> set[str]:
    """Every artifact that the report itself would mention."""
    if not data.evidence_included:
        return set()
    proofs = [proof for item in [*data.findings, *data.false_positives] for proof in item.evidence]
    proofs += [proof for case in data.cases for proof in case.evidence]
    return ({proof.artifact for proof in proofs if proof.artifact} | {shot.artifact for shot in data.screenshots}
            | {path for step in data.coverage for path in step.artifacts})


def _evidence(store: Store, data: ReportData, artifact: str) -> Path | None:
    folder, *parts = artifact.split("/")
    if folder != "evidence" or artifact not in named(data):  # logs/ holds raw tool output, so it is never served
        return None
    path = _inside(store, data.scan_id, folder, parts)
    return path if path and path.suffix.lower() in TEXT | {".png"} else None


def evidence_url(store: Store, data: ReportData, artifact: str | None) -> str | None:
    if artifact and _evidence(store, data, artifact):
        return f"/scans/{data.scan_id}/{quote(artifact, safe='/')}"
    return None


def evidence(store: Store, data: ReportData, artifact: str) -> Served | None:
    path = _evidence(store, data, artifact)
    if path is None:
        return None
    if path.suffix.lower() == ".png":
        try:
            return Served(read_png(store.run_dir(data.scan_id), artifact)[0], "image/png")
        except ValueError:
            return None
    with path.open("rb") as stream:
        raw = stream.read(MAX_TEXT + 1)
    text = redact(raw[:MAX_TEXT].decode("utf-8", "replace"))
    if len(raw) > MAX_TEXT:
        text += f"\n\n[Only the first {MAX_TEXT // 1024 // 1024} MB are shown]\n"
    return Served(text.encode(), "text/plain; charset=utf-8")


def reports(store: Store, scan_id: str) -> list[str]:
    return [name for name in REPORTS if _inside(store, scan_id, "report", [name])]


def report(store: Store, scan_id: str, name: str) -> Served | None:
    path = _inside(store, scan_id, "report", [name]) if name in REPORTS else None
    if path is None or path.stat().st_size > MAX_REPORT:
        return None
    download = None if name == "report.html" else f"shrike-{scan_id}{path.suffix}"
    return Served(path.read_bytes(), REPORTS[name], download)
