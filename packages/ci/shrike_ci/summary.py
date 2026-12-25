"""A short Markdown summary for a pull request. The full report has the details.

Titles, paths and reasons can come from the scanned project, so they must not be able to form links, HTML, mentions
or references to other issues.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from shrike.contracts import FindingStatus, Severity
from shrike.orchestration.runner import LIMITED, exit_code, limits, saved_config
from shrike.reporting import ReportData, build
from shrike.reporting.model import ReportFinding
from shrike.reporting.text import plural
from shrike.store import Store

# GitHub refuses a comment of more than 65,536 characters. Each part has its own share, so none can push out another.
FINDINGS_SIZE, UNTESTED_SIZE = 30_000, 20_000
MAX_FINDINGS = 20
MAX_LINES = 40
# An entity is never read as Markdown. Mentions and references are looked for after entities are decoded, so the
# characters that start one are also followed by a zero-width space.
BREAK = "&#8203;"
ESCAPES = str.maketrans({char: f"&#{ord(char)};" for char in "&<>\\`*_[]|"}
                        | {char: f"&#{ord(char)};{BREAK}" for char in "@#!~$%^"})
LINK = re.compile(r"(?i)://|\bwww\.|\bGH-")


def escaped(text: str, limit: int = 200) -> str:
    line = " ".join(text[:limit * 2].split())
    if len(line) > limit or len(text) > limit * 2:
        line = line[:limit].rstrip() + "…"
    return LINK.sub(lambda match: match[0][:-1] + BREAK + match[0][-1], line.translate(ESCAPES))


def fitting(lines: list[str], size: int, count: int) -> tuple[list[str], int]:
    """The first lines that fit, and how many were left out."""
    kept: list[str] = []
    for line in lines[:count]:
        size -= len(line) + 1
        if size < 0:
            break
        kept.append(line)
    return kept, len(lines) - len(kept)


def _result(code: int, status: str, blocking: int, fail_on: Severity) -> str:
    found = f"{plural(blocking, 'finding')} of severity {fail_on.value} or above."
    if code == 130:
        return f"**Cancelled.** The scan was stopped, so this is not a pass. Until then: {found}"
    if status not in {"completed", "incomplete"}:
        return f"**Not finished.** The scan did not run to its end, so this is not a pass. So far: {found}"
    if code == 1:
        return f"**Incomplete.** Part of the scan did not run, so this is not a pass. What ran reported {found}"
    if code == 2:
        return f"**Failed.** {found}"
    if code == LIMITED:
        return f"**Limited.** The scan was narrowed, so this is not a full pass. What ran reported {found}"
    return f"**Passed.** Everything in scope ran, with {found}"


def _row(item: ReportFinding) -> str:
    place = f"{item.file}:{item.line}" if item.file and item.line else item.file or item.url or item.package or ""
    where = f"<code>{escaped(place)}</code>" if place else "-"
    return f"| {item.severity.value} | {escaped(item.title, 160)} | {where} | {item.status.value} | {escaped(item.finding_id, 40)} |"


def _findings(findings: list[ReportFinding]) -> list[str]:
    if not findings:
        return ["No findings. That does not prove that there are no problems."]
    ordered = sorted(findings, key=lambda item: (-item.severity.rank, item.status is not FindingStatus.VERIFIED))
    rows, left = fitting([_row(item) for item in ordered], FINDINGS_SIZE, MAX_FINDINGS)
    lines = ["| Severity | Finding | Where | Status | Id |", "| --- | --- | --- | --- | --- |", *rows]
    return [*lines, "", f"{plural(left, 'more finding')} in the full report."] if left else lines


def _untested(data: ReportData, narrowed: Iterable[str]) -> list[str]:
    lines = [f"- {escaped(line, 300)}" for line in narrowed]
    lines += [f"- {escaped(step.title)}: {step.status.replace('_', ' ')}. {escaped(step.reason, 300)}"
              for step in data.not_run() if not step.out_of_scope]
    lines += [f"- {escaped(step.title)}: {escaped(gap, 300)}" for step in data.coverage for gap in step.gaps]
    if outside := [step.title for step in data.not_run() if step.out_of_scope]:
        # First, because it is one line and says the most.
        lines.insert(0, f"- Left out by the mode, the settings or the plan: {escaped(', '.join(outside), 2000)}")
    kept, left = fitting(lines, UNTESTED_SIZE, MAX_LINES)
    if left:
        kept.append(f"- And {left} more in the full report")
    return kept or ["Everything that Shrike knows how to check ran, without known gaps."]


def markdown(store: Store, scan_id: str) -> str:
    """Raises ValueError if another version of Shrike saved settings that this one cannot read."""
    data, scan = build(store, scan_id), saved_config(store, scan_id).scan
    fail_on = Severity(store.scan(scan_id)["options"].get("fail_on") or "high")
    blocking = sum(item.severity.rank >= fail_on.rank for item in data.findings)
    counts = [(level.value, sum(item.severity is level for item in data.findings)) for level in Severity]
    narrowed = limits(scan)
    if off := [name for name in ("security", "functional", "ui", "nonfunctional") if not getattr(scan, name)]:
        narrowed.append(f"Turned off in the configuration: {', '.join(off)}")
    if scan.offline:
        narrowed.append("Offline: scanners could not use the network, so data about known flaws may be old or missing")
    return "\n".join([
        f"## Shrike: {escaped(data.project, 100)}", "",
        _result(exit_code(store, scan_id, fail_on), data.scan_status, blocking, fail_on), "",
        "| " + " | ".join(name.capitalize() for name, _ in counts) + " |", "|" + " ---: |" * len(counts),
        "| " + " | ".join(str(count) for _, count in counts) + " |", "",
        "### Findings", "", *_findings(data.findings), "",
        "### Not tested", "", *_untested(data, narrowed), "",
        (f"Scan {scan_id}, {data.mode} mode, Shrike {escaped(data.shrike_version, 40)}. Unverified findings can be false "
         f"alarms. Marked as false positives and not counted: {len(data.false_positives)}."), ""])
