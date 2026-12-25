"""Works out what a scan covered of each standard, from its recorded results and `mapping.yaml`. Changes nothing."""

from __future__ import annotations

import re
from collections import Counter
from enum import StrEnum
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml
from pydantic import Field, field_validator

from shrike.catalog import STEPS
from shrike.contracts import CaseStatus, FindingStatus, Model, ReportSection, Severity
from shrike.reporting import ReportData, build
from shrike.reporting.model import Coverage, ReportCase, ReportFinding
from shrike.store import Store

STEP = "standards.coverage"
ASSESSING = {"static", "provision", "dynamic"}  # phases whose steps look at the project itself
EXECUTED = {CaseStatus.PASSED, CaseStatus.FAILED, CaseStatus.PARTIAL}
MAX_IDS = 5
MAX_REASON = 110
NOTE = ("Shrike's own estimate, made from the steps that ran. Automated checks reach a small part of each item. This is "
        "not an audit and does not show that the project meets any standard.")
TAG = re.compile(r"(A|API|LLM)0*(\d{1,2}):(\d{4})\b")
CWE = re.compile(r"CWE-0*(\d{1,6})\b", re.IGNORECASE)


class Result(StrEnum):
    ISSUES = "Issues found"
    CLEAR = "Checked, no issues found"
    PARTLY = "Partly checked"
    NOT_CHECKED = "Not checked"
    PERSON = "Needs a person"


# --- the mapping ---------------------------------------------------------------------------------


class Check(Model):
    step: str = ""
    type: str = ""
    cases: list[str] = []
    metric: str = ""


class Item(Model):
    id: str
    title: str
    checks: list[Check] = []
    tags: list[str] = []
    cwe: list[int] = []
    category: list[str] = []
    rules: list[str] = []
    missing: str = Field(min_length=1)
    problems: bool = False
    full: bool = False
    person: bool = False

    @field_validator("checks", mode="before")
    @classmethod
    def _names(cls, value: Any) -> Any:
        return [{"step": item} if isinstance(item, str) else item for item in value]


class Standard(Model):
    id: str
    title: str
    version: str
    source: str
    about: str
    items: list[Item]

    @property
    def name(self) -> str:
        return f"{self.title} {self.version}".strip()


@lru_cache(maxsize=1)
def standards() -> tuple[Standard, ...]:
    text = (Path(__file__).parent / "mapping.yaml").read_text(encoding="utf-8")
    return tuple(Standard.model_validate(item) for item in yaml.safe_load(text))


# --- the answer ----------------------------------------------------------------------------------


class Row(Model):
    id: str
    title: str
    result: Result
    checked_by: list[str] = Field([], description="Steps that ran and look at part of this item")
    findings: list[str] = []
    basis: str
    missing: str


class Matrix(Model):
    id: str
    title: str
    version: str
    source: str
    about: str
    counts: dict[str, int]
    items: list[Row]


class Assessment(Model):
    scan_id: str
    scan_status: str
    mode: str
    note: str = NOTE
    assessed: bool = Field(description="Whether any step that looks at the project ran to completion")
    standards: list[Matrix]


def _plural(count: int, noun: str) -> str:
    return f"{count} {noun}" if count == 1 else f"{count} {noun}s"


def _tag(text: str) -> str | None:
    """"A05:2021 - Security Misconfiguration" -> "A5:2021". The year matters: numbers move between editions."""
    match = TAG.match(text.strip())
    return f"{match[1]}{int(match[2])}:{match[3]}" if match else None


def _belongs(finding: ReportFinding, item: Item) -> bool:
    if finding.category in item.category or finding.rule_id in item.rules:
        return True
    wanted = {_tag(tag) for tag in (item.id, *item.tags)} - {None}
    if wanted & {_tag(text) for text in finding.owasp}:
        return True
    # A dependency's CWE describes the library's code, not this project's.
    return finding.category != "SCA" and any(
        int(match[1]) in item.cwe for match in map(CWE.match, finding.cwe) if match)


class _Scan:
    def __init__(self, data: ReportData) -> None:
        self.steps = {step.name: step for step in data.coverage}
        self.cases: dict[str, list[ReportCase]] = {}
        for case in data.cases:
            if case.status in EXECUTED:
                self.cases.setdefault(case.step, []).append(case)
        self.findings = [item for item in data.findings if item.status is not FindingStatus.FALSE_POSITIVE]

    def row(self, item: Item) -> Row:
        ran: list[Coverage] = []
        idle: dict[str, list[str]] = {}  # why -> titles of the steps that say nothing about this item
        cases: list[ReportCase] = []
        for check in item.checks:
            names = [step.name for step in STEPS if check.type in step.types] if check.type else [check.step]
            if not names:
                idle.setdefault("not part of this installation", []).append(f"A {check.type} step")
            for name in names:
                step = self.steps.get(name)
                chosen = [case for case in self.cases.get(name, []) if case.category in check.cases]
                if step is None:
                    idle.setdefault("not installed", []).append(name)
                elif not step.ran:
                    idle.setdefault(_reason(step), []).append(step.title)
                elif (check.cases and not chosen) or (check.metric and not step.metrics.get(check.metric)):
                    idle.setdefault("ran, but had no result about this", []).append(step.title)
                else:
                    cases += chosen
                    if step not in ran:
                        ran.append(step)
        for reason, titles in list(idle.items()):  # one step can be listed for two different results
            idle[reason] = [title for title in dict.fromkeys(titles) if title not in {step.title for step in ran}]
        missed = "; ".join(f"{', '.join(titles)} ({reason})" for reason, titles in idle.items() if titles)

        found = [finding for finding in self.findings if _belongs(finding, item)]
        real = [finding for finding in found if finding.severity is not Severity.INFO]
        failed = [case for case in cases if case.status is not CaseStatus.PASSED]
        broken = [step for step in ran if item.problems and step.status == "failed"]
        gaps = any(step.gaps for step in ran)
        if real or failed or broken:
            result = Result.ISSUES
        elif item.person:
            result = Result.PERSON
        elif not ran:
            result = Result.NOT_CHECKED
        elif item.full and not found and not missed and not gaps and all(step.status == "passed" for step in ran):
            result = Result.CLEAR
        else:
            result = Result.PARTLY

        basis = []
        if real:
            open_ = sum(finding.status is FindingStatus.UNVERIFIED for finding in real)
            basis.append(f"{_plural(len(real), 'finding')}{f', {open_} unverified' if open_ else ''}: {_ids(real)}")
        if notes := [finding for finding in found if finding not in real]:
            basis.append(f"{_plural(len(notes), 'note')} for information: {_ids(notes)}")
        if cases:
            basis.append(f"{len(cases) - len(failed)} of {_plural(len(cases), 'test')} passed")
        if ran:
            basis.append(f"Ran: {', '.join(step.title for step in ran)}")
        # `missing` describes what the checks leave out, so it would mislead when none of them ran.
        missing = [] if result is Result.NOT_CHECKED and missed else [item.missing]
        if gaps:
            missing.append("These steps also left gaps, listed under limitations")
        if missed:
            missing.append(f"No result from: {missed}")
        return Row(id=item.id, title=item.title, result=result, checked_by=[step.name for step in ran],
                   findings=[finding.finding_id for finding in found], basis=". ".join(basis) or "Nothing",
                   missing=". ".join(missing) + ".")


def _reason(step: Coverage) -> str:
    text = " ".join((step.reason or step.status).split()).rstrip(".")
    text = text if len(text) <= MAX_REASON else text[:MAX_REASON].rstrip() + "…"
    return text if step.status == "skipped" else f"{step.status.replace('_', ' ')}: {text}"


def _ids(findings: list[ReportFinding]) -> str:
    more = len(findings) - MAX_IDS
    return ", ".join(item.finding_id for item in findings[:MAX_IDS]) + (f" and {more} more" if more > 0 else "")


def assess(store: Store, scan_id: str) -> Assessment:
    data = build(store, scan_id)
    scan = _Scan(data)
    result = []
    for standard in standards():
        rows = [scan.row(item) for item in standard.items]
        counts = Counter(row.result for row in rows)
        result.append(Matrix(**standard.model_dump(exclude={"items"}), items=rows,
                             counts={kind.value: counts[kind] for kind in Result}))
    return Assessment(
        scan_id=scan_id, scan_status=data.scan_status, mode=data.mode, standards=result,
        assessed=any(step.ran and step.phase in ASSESSING and step.section != "core" for step in data.coverage))


def sections(assessment: Assessment) -> list[ReportSection]:
    """One table with the totals, then one for each standard."""
    names = [f"{item.title} {item.version}".strip() for item in assessment.standards]
    summary = ReportSection(
        title="Coverage of testing standards", note=NOTE,
        introduction="How much of each public list this scan looked at. The tables that follow show every item.",
        columns=["List", *(kind.value for kind in Result)],
        rows=[[name, *(str(item.counts[kind.value]) for kind in Result)]
              for name, item in zip(names, assessment.standards, strict=True)])
    return [summary, *(ReportSection(
        title=name, introduction=item.about, columns=["Item", "Result", "Based on", "What is missing"],
        rows=[[f"{row.id}: {row.title}", row.result.value, row.basis, row.missing] for row in item.items],
        note=f"Titles are Shrike's own short descriptions. Source of the list: {item.source}" if item.source else "")
        for name, item in zip(names, assessment.standards, strict=True))]
