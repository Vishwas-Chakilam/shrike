"""Requirements traceability: what the executed test cases say about each requirement. Nothing is inferred."""

from __future__ import annotations

from collections import Counter, defaultdict

from shrike.context import StepContext
from shrike.contracts import (
    CaseStatus,
    RequirementSet,
    StepResult,
    StepStatus,
    TestCase,
    TraceMatrix,
    TraceRow,
)


def verdict(statuses: set[CaseStatus]) -> str:
    if not statuses - {CaseStatus.SKIPPED}:
        return "not_tested"
    if CaseStatus.FAILED in statuses:
        return "failed"
    if statuses == {CaseStatus.PASSED}:
        return "passed"
    if statuses <= {CaseStatus.BLOCKED, CaseStatus.SKIPPED}:
        return "blocked"
    return "partial"


UNMATCHED = "No file or endpoint name matches this requirement, so it may not be implemented. Check it by hand"


def run(ctx: StepContext) -> StepResult:
    found = ctx.load("requirements", RequirementSet)
    if found is None or not found.requirements:
        supplied = ctx.options.get("brd")
        return StepResult(
            status=StepStatus.BLOCKED if supplied else StepStatus.SKIPPED, summary="No requirements to trace",
            reason="No requirement could be extracted from the supplied document" if supplied
            else "No requirements were supplied or inferred")
    cases: list[tuple[str, TestCase]] = [
        (row["name"], case) for row in ctx.store.steps(ctx.scan_id) if row["result"] for case in row["result"].cases]
    owners: defaultdict[str, set[str]] = defaultdict(set)
    for step, case in cases:
        owners[case.case_id].add(step)
    linked: defaultdict[str, list[tuple[str, TestCase]]] = defaultdict(list)
    for step, case in cases:
        for requirement_id in dict.fromkeys(case.requirement_ids):
            linked[requirement_id].append((step, case))
    rows, unmatched = [], []
    for requirement in found.requirements:
        matches = linked.pop(requirement.requirement_id, [])
        result = verdict({case.status for _, case in matches})
        counts = Counter(case.status.value for _, case in matches)
        note = ", ".join(f"{count} {status}" for status, count in sorted(counts.items()))
        if result == "not_tested" and requirement.origin == "supplied" and not requirement.components:
            unmatched.append(requirement.requirement_id)
            note = f"{note}. {UNMATCHED}" if note else UNMATCHED
        rows.append(TraceRow(
            requirement_id=requirement.requirement_id, text=requirement.text, origin=requirement.origin, result=result,
            # Two steps may number their cases alike, so name the step when an id is ambiguous.
            case_ids=list(dict.fromkeys(f"{step}:{case.case_id}" if len(owners[case.case_id]) > 1 else case.case_id
                                        for step, case in matches)),
            note=note or "No test case is linked to this requirement"))
    path = ctx.save("trace", TraceMatrix(rows=rows))
    totals = Counter(row.result for row in rows)
    gaps = []
    if untested := [row.requirement_id for row in rows if row.result == "not_tested"]:
        gaps.append(f"{len(untested)} requirement(s) were not tested: {', '.join(untested[:50])}"
                    + (f" and {len(untested) - 50} more" if len(untested) > 50 else ""))
    if unmatched:
        gaps.append(f"{len(unmatched)} supplied requirement(s) may not be implemented, because no file or endpoint name "
                    f"matches them: {', '.join(unmatched[:50])}"
                    + (f" and {len(unmatched) - 50} more" if len(unmatched) > 50 else ""))
    if linked:
        gaps.append(f"Test cases refer to unknown requirements: {', '.join(sorted(linked)[:20])}")
    return StepResult(
        status=StepStatus.COMPLETED, artifacts=[path], coverage_gaps=gaps, metrics=dict(sorted(totals.items())),
        summary=f"{len(rows)} requirements: " + ", ".join(
            f"{totals[name]} {name.replace('_', ' ')}" for name in ("passed", "failed", "partial", "blocked", "not_tested")
            if totals[name]))
