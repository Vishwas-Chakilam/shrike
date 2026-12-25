"""What changed between two scans of a project. Used by the regression step and by `shrike compare`.

A missing finding proves nothing if its check did not run, so every step is judged by whether it ran properly in both scans.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Collection
from typing import Any

from shrike.catalog import BY_NAME
from shrike.config import Config
from shrike.contracts import CaseStatus, Finding, FindingStatus, Model, Severity, StepStatus, TestCase
from shrike.paths import same_folder
from shrike.store import Store

SELF = "quality.regression"
RAN = {StepStatus.PASSED.value, StepStatus.FAILED.value, StepStatus.COMPLETED.value}
LOST = {StepStatus.ERROR.value, StepStatus.BLOCKED.value}
ENDED = {"completed", "incomplete", "cancelled", "error"}
NUMBERED = re.compile(r"-M?\d{3,}$")  # such as API-004: the number changes when a case is added before it
OTHER_APP = "The scans tested different applications"
BY_MODEL = "Proposed by a model, which may differ each time"


class ScanInfo(Model):
    scan_id: str
    status: str
    mode: str
    created: str
    target: str


class Item(Model):
    finding_id: str
    fingerprint: str
    step: str
    severity: Severity
    category: str
    title: str
    location: str
    reason: str = ""


class CaseItem(Model):
    step: str
    title: str
    detail: str


class StepGap(Model):
    step: str
    reason: str
    lost: bool = False  # it ran in the old scan and broke in the new one, so new problems may be hidden


class Comparison(Model):
    old: ScanInfo
    new: ScanInfo
    differences: list[str] = []
    compared: list[str] = []
    not_compared: list[StepGap] = []
    new_findings: list[Item] = []
    fixed: list[Item] = []
    still_open: list[Item] = []
    dismissed: list[Item] = []
    not_checked_again: list[Item] = []
    not_checked_before: list[Item] = []
    stopped_passing: list[CaseItem] = []
    not_run_again: list[CaseItem] = []
    notes: list[str] = []

    @property
    def summary(self) -> str:
        parts = [f"{len(self.new_findings)} new, {len(self.fixed)} fixed, {len(self.still_open)} still open",
                 f"tests that stopped passing: {len(self.stopped_passing)}"]
        if self.not_checked_again:
            parts.append(f"{len(self.not_checked_again)} not checked again")
        if self.not_checked_before:
            parts.append(f"{len(self.not_checked_before)} not checked before")
        if self.not_run_again:
            parts.append(f"tests without a full result now: {len(self.not_run_again)}")
        return ", ".join(parts)


def previous(store: Store, scan_id: str) -> str | None:
    """The last completed scan of the same folder that started before this one."""
    scans = store.scans()  # newest first
    here = next(index for index, row in enumerate(scans) if row["scan_id"] == scan_id)
    return next((row["scan_id"] for row in scans[here + 1:]
                 if row["status"] == "completed" and same_folder(row["target"], scans[here]["target"])), None)


class _Scan:
    def __init__(self, store: Store, scan_id: str, skip: set[str]) -> None:
        self.row = store.scan(scan_id)
        self.config = Config.model_validate_json(self.row["config"])
        self.steps = {row["name"]: row for row in store.steps(scan_id) if row["name"] not in skip}
        self.origin = store.finding_steps(scan_id)
        self.reporters = store.finding_reporters(scan_id)
        self.findings = {item.fingerprint: item for item in store.findings(scan_id)
                         if self.origin[item.fingerprint] not in skip}

    @property
    def info(self) -> ScanInfo:
        return ScanInfo(**{name: self.row[name] for name in ScanInfo.model_fields})

    def status(self, step: str) -> str:
        return self.steps[step]["status"] if step in self.steps else "not run"

    def why_not(self, step: str) -> str:
        """Why this step did not run properly, or "" if it did."""
        status = self.status(step)
        if status in RAN:
            return ""
        result = self.steps[step]["result"] if step in self.steps else None
        return f"{status}, {result.reason}" if result and result.reason else status

    def item(self, finding: Finding, reason: str = "") -> Item:
        place = f"{finding.file}:{finding.line}" if finding.file and finding.line else finding.file
        return Item(finding_id=finding.finding_id, fingerprint=finding.fingerprint, severity=finding.severity,
                    category=finding.category, title=finding.title, step=self.origin[finding.fingerprint],
                    location=place or finding.url or finding.package or "", reason=reason)

    def cases(self, skip: set[str]) -> dict[tuple[str, str], list[TestCase]]:
        found: dict[tuple[str, str], list[TestCase]] = defaultdict(list)
        for name, row in self.steps.items():
            for case in row["result"].cases if row["result"] and name not in skip else []:
                found[name, case.title if NUMBERED.search(case.case_id) else case.case_id].append(case)
        return found


def _differences(old: _Scan, new: _Scan) -> list[str]:
    def settings(scan: _Scan) -> dict[str, Any]:
        given = scan.row["options"]
        chosen = {f"scan.{name}": value for name, value in scan.config.scan.model_dump(exclude={"interactive"}).items()}
        return chosen | {"target URL": given.get("target_url"), "requirements document": given.get("brd"),
                         "test accounts": len(scan.config.accounts)}

    before, after = settings(old), settings(new)
    found = [f"{name}: {before[name] or 'none'} then, {after[name] or 'none'} now"
             for name in before if before[name] != after[name]]
    if not same_folder(old.row["target"], new.row["target"]):
        found.append(f"folder: {old.row['target']} then, {new.row['target']} now")
    if old.row["created"] > new.row["created"]:
        found.append("order: the scan compared with is the more recent one")
    return found


def _by_model(finding: Finding) -> bool:
    return "llm" in finding.scanner.lower() or finding.rule_id.lower().startswith("llm")


def compare(store: Store, old_id: str, new_id: str, skip: Collection[str] = ()) -> Comparison:
    """`skip` names steps to say nothing about."""
    old, new = (_Scan(store, scan_id, {SELF, *skip}) for scan_id in (old_id, new_id))
    result = Comparison(old=old.info, new=new.info, differences=_differences(old, new))
    other_app: set[str] = set()
    if old.row["options"].get("target_url") != new.row["options"].get("target_url"):
        other_app = {name for name, spec in BY_NAME.items() if spec.phase == "dynamic"}
    _compare_steps(old, new, other_app, result)
    _compare_findings(old, new, other_app, result)
    _compare_cases(old.cases(other_app), new.cases(other_app), result)
    return result


def _compare_steps(old: _Scan, new: _Scan, other_app: set[str], result: Comparison) -> None:
    for name in dict.fromkeys([*old.steps, *new.steps]):
        spec = BY_NAME.get(name)
        if spec and spec.section == "core":
            continue
        then, now = old.why_not(name), new.why_not(name)
        if then and now:
            continue  # neither scan says anything about it
        if name in other_app:
            result.not_compared.append(StepGap(step=name, reason=OTHER_APP))
        elif then or now:
            result.not_compared.append(StepGap(step=name, reason=f"Now: {now}" if now else f"Then: {then}",
                                               lost=new.status(name) in LOST))
        else:
            result.compared.append(name)
            known = set(old.steps[name]["result"].coverage_gaps)
            if gaps := [gap for gap in new.steps[name]["result"].coverage_gaps if gap not in known]:
                result.notes.append(f"{name} names gaps that it did not name before, so its missing findings count as not checked again: "
                                    f"{'; '.join(gaps[:3])}")


def _doubt(old: _Scan, new: _Scan, step: str) -> str:
    """Why the silence of this step does not show that its old findings are gone. "" if it does."""
    if reason := new.why_not(step):
        return f"{step} now: {reason}"
    known = set(old.steps[step]["result"].coverage_gaps) if step in old.steps and old.steps[step]["result"] else set()
    fresh = [gap for gap in new.steps[step]["result"].coverage_gaps if gap not in known]
    return f"{step} now leaves something out: {fresh[0]}" if fresh else ""


def _compare_findings(old: _Scan, new: _Scan, other_app: set[str], result: Comparison) -> None:
    for key, finding in new.findings.items():
        before, step = old.findings.get(key), new.origin[key]
        if finding.status is FindingStatus.FALSE_POSITIVE:
            if before and before.status is not FindingStatus.FALSE_POSITIVE:
                result.dismissed.append(new.item(finding, "Now marked as a false positive"))
        elif step in other_app:
            result.not_checked_before.append(new.item(finding, OTHER_APP))
        elif before and before.status is not FindingStatus.FALSE_POSITIVE:
            result.still_open.append(new.item(finding))
        elif not before and (reason := old.why_not(step)):
            result.not_checked_before.append(new.item(finding, f"{step} then: {reason}"))
        elif _by_model(finding):
            result.not_checked_before.append(new.item(finding, BY_MODEL))
        else:
            result.new_findings.append(new.item(finding))
    for key, finding in old.findings.items():
        step = old.origin[key]
        if finding.status is FindingStatus.FALSE_POSITIVE or (key in new.findings and step not in other_app):
            continue
        if step in other_app:
            result.not_checked_again.append(old.item(finding, OTHER_APP))
        elif reason := next(filter(None, (_doubt(old, new, name) for name in old.reporters[key])), ""):
            result.not_checked_again.append(old.item(finding, reason))
        elif _by_model(finding):
            result.not_checked_again.append(old.item(finding, BY_MODEL))
        else:
            result.fixed.append(old.item(finding))


def _compare_cases(old: dict[tuple[str, str], list[TestCase]], new: dict[tuple[str, str], list[TestCase]],
                   result: Comparison) -> None:
    """Several cases can share a title. Together they passed only if each one did."""
    for (step, name), before in old.items():
        if any(case.status is not CaseStatus.PASSED for case in before):
            continue
        after = new.get((step, name), [])
        if failed := next((case for case in after if case.status is CaseStatus.FAILED), None):
            result.stopped_passing.append(CaseItem(step=step, title=failed.title, detail=failed.detail))
        elif weaker := next((case for case in after if case.status is not CaseStatus.PASSED), None):
            result.not_run_again.append(CaseItem(step=step, title=before[0].title,
                                                 detail=f"Now {weaker.status.value}: {weaker.detail}"))
        elif not after:
            result.not_run_again.append(CaseItem(step=step, title=before[0].title, detail="Not part of the new scan"))


def as_text(result: Comparison) -> str:
    """Plain text for the evidence and the terminal."""
    lines = [f"Then: {result.old.scan_id}, {result.old.created}, {result.old.mode} mode, {result.old.status}",
             f"Now:  {result.new.scan_id}, {result.new.created}, {result.new.mode} mode", "", result.summary]

    def section(title: str, rows: list[str]) -> None:
        if rows:
            lines.extend(["", f"{title} ({len(rows)})", *("  " + row.replace("\n", " ") for row in rows)])

    def findings(items: list[Item]) -> list[str]:
        ordered = sorted(items, key=lambda item: (-item.severity.rank, item.step, item.title))
        return [f"{item.severity.value}  {item.step}  {item.title}  {item.location}"
                + (f"  ({item.reason})" if item.reason else "") for item in ordered]

    def tests(items: list[CaseItem]) -> list[str]:
        return [f"{item.step}  {item.title}  ({item.detail})" for item in items]

    section("Settings that differ", result.differences)
    section("New", findings(result.new_findings))
    section("Tests that passed then and fail now", tests(result.stopped_passing))
    section("Fixed", findings(result.fixed))
    section("Still open", findings(result.still_open))
    section("Dismissed", findings(result.dismissed))
    section("Not checked again, so not known to be fixed", findings(result.not_checked_again))
    section("Not checked before, so not known to be new", findings(result.not_checked_before))
    section("Tests that passed then and gave no full result now", tests(result.not_run_again))
    section("Checks that were not compared", [f"{gap.step}  {gap.reason}" for gap in result.not_compared])
    section("Notes", result.notes)
    return "\n".join(lines) + "\n"
