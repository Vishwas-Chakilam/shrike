"""Judges a scan that has already ended. `shrike scan` does the same for its own scan with --fail-on.

Exit codes are those of `shrike scan`. The options here only ever relax two things: findings that an earlier scan
already had, and checks that did not run.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field

from shrike import catalog
from shrike.contracts import Finding, FindingStatus, Severity
from shrike.orchestration.runner import (
    LIMITED,
    RAN,
    coverage_problems,
    examines,
    exit_code,
    is_finished,
    limits,
    phases_left_out,
    saved_config,
    step_rows,
    unchecked_types,
)
from shrike.store import Store


class UnknownStep(ValueError):
    pass


@dataclass
class Verdict:
    code: int
    blocking: list[Finding]  # open findings that count, worst first
    known: int = 0  # as severe, but the baseline had them already
    missing: list[str] = field(default_factory=list)  # what was not checked


def _blocking(store: Store, scan_id: str, fail_on: Severity) -> list[Finding]:
    return sorted((item for item in store.findings(scan_id)
                   if item.status is not FindingStatus.FALSE_POSITIVE and item.severity.rank >= fail_on.rank),
                  key=lambda item: -item.severity.rank)


def _checked_something(store: Store, scan_id: str) -> bool:
    rows = step_rows(store, scan_id)
    return any(examines(spec) and spec.name in rows and rows[spec.name]["status"] in RAN for spec in catalog.STEPS)


def _absent(store: Store, scan_id: str, required: Sequence[str]) -> list[str]:
    """Required steps that gave no result. A check that was not suitable for the project also counts: whoever asks for it
    here wants to know. Raises ValueError for a name that no step has."""
    rows = step_rows(store, scan_id)
    absent = []
    for name in required:
        steps = [spec.name for spec in catalog.STEPS if spec.name == name or spec.name.startswith(f"{name}.")]
        if not steps:
            raise UnknownStep(f"{name} is not a step. See: shrike phases")
        for step in steps:
            status = rows[step]["status"] if step in rows else "not run"
            if status not in RAN:
                absent.append(f"{step}, which is required: {status}")
    return absent


def judge(store: Store, scan_id: str, fail_on: Severity, baseline: str | None = None,
          allow_incomplete: bool = False, required: Sequence[str] = ()) -> Verdict:
    scan = saved_config(store, scan_id).scan
    found = _blocking(store, scan_id, fail_on)
    # A finding that has become severe enough only now is not a known one. Neither is one that the baseline missed
    # because its check did not run: that cannot be told apart from a new one.
    known = {item.fingerprint for item in _blocking(store, baseline, fail_on)} if baseline else set()
    blocking = [item for item in found if item.fingerprint not in known]
    problems = [f"{name}: {reason}" for name, reason in coverage_problems(store, scan_id)]
    untested = [f"{kind}: none of its checks ran to completion" for kind in unchecked_types(store, scan_id)]
    verdict = Verdict(0, blocking, len(found) - len(blocking), [*limits(scan), *problems, *untested])
    status = store.scan(scan_id)["status"]
    if not baseline and not allow_incomplete:
        verdict.code = exit_code(store, scan_id, fail_on)
    elif status == "cancelled":
        verdict.code = 130
    elif status == "error" or not is_finished(store, scan_id) or not _checked_something(store, scan_id):
        verdict.code = 1  # there is no result that could be allowed
    elif (status != "completed" or problems) and not allow_incomplete:
        verdict.code = 1
    elif blocking:
        verdict.code = 2
    elif (phases_left_out(scan) or untested) and not allow_incomplete:
        verdict.code = LIMITED
    if absent := _absent(store, scan_id, required):
        verdict.missing = [*absent, *verdict.missing]
        verdict.code = verdict.code if verdict.code == 130 else 1
    return verdict
