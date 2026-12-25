"""Compares this scan with the previous completed scan of the same folder. It reports changes and never adds findings."""

from __future__ import annotations

from shrike.catalog import STEPS
from shrike.context import StepContext
from shrike.contracts import CaseStatus, Evidence, StepResult, StepStatus, TestCase
from shrike.paths import same_folder
from shrike_quality.comparison import SELF, Comparison, as_text, compare, previous

SHOWN = 10


def run(ctx: StepContext) -> StepResult:
    old = previous(ctx.store, ctx.scan_id)
    if old is None:
        others = sum(row["scan_id"] != ctx.scan_id and same_folder(row["target"], str(ctx.target))
                     for row in ctx.store.scans())
        reason = "This is the first scan of this folder"
        if others:
            reason = (f"This folder has {others} other scans, but none of them is an earlier one that completed. "
                      "`shrike compare OLD NEW` also accepts incomplete scans")
        return StepResult(status=StepStatus.SKIPPED, summary="Nothing to compare with", reason=reason)
    names = [step.name for step in STEPS]
    later = names[names.index(SELF) + 1:]  # these have not run yet, which says nothing about the project
    result = compare(ctx.store, old, ctx.scan_id, later)
    artifact = ctx.save("comparison", result)
    evidence = ctx.evidence("test_result", f"Comparison with scan {old}", "regression/comparison.txt", as_text(result))
    artifacts = [artifact, *filter(None, [evidence.artifact])]
    gaps = _gaps(result)
    if not result.compared:
        return StepResult(status=StepStatus.SKIPPED, summary=f"Nothing in common with scan {old}", coverage_gaps=gaps,
                          artifacts=artifacts, reason="No check ran properly in both scans")
    counts = {name: len(getattr(result, name)) for name in (
        "new_findings", "fixed", "still_open", "dismissed", "not_checked_again", "not_checked_before", "stopped_passing",
        "not_run_again")}
    worse = bool(result.new_findings or result.stopped_passing)
    return StepResult(
        status=StepStatus.FAILED if worse else StepStatus.PASSED, summary=f"Since scan {old}: {result.summary}",
        cases=_cases(result, evidence), coverage_gaps=gaps, artifacts=artifacts,
        metrics={"compared_with": old, "steps_compared": len(result.compared), **counts})


def _cases(result: Comparison, evidence: Evidence) -> list[TestCase]:
    def case(name: str, title: str, bad: list[str], good: str) -> TestCase:
        more = f" and {len(bad) - SHOWN} more" if len(bad) > SHOWN else ""
        return TestCase(case_id=f"{SELF}:{name}", title=title, category="regression", evidence=[evidence],
                        status=CaseStatus.FAILED if bad else CaseStatus.PASSED,
                        detail="; ".join(bad[:SHOWN]) + more if bad else good)

    return [
        case("findings", "No new findings since the last scan",
             [f"{item.finding_id} {item.severity.value}: {item.title}" for item in result.new_findings],
             f"{len(result.still_open)} known findings are still open, {len(result.fixed)} are fixed"),
        case("tests", "No test that passed in the last scan fails now",
             [f"{item.step}: {item.title}" for item in result.stopped_passing], "None of them fails")]


def _gaps(result: Comparison) -> list[str]:
    gaps = [f"The scans differ in {item}" for item in result.differences]
    for reason in dict.fromkeys(item.reason for item in result.not_compared):
        steps = ", ".join(item.step for item in result.not_compared if item.reason == reason)
        gaps.append(f"Not compared: {steps}. {reason}")
    if result.not_checked_again:
        gaps.append(f"{len(result.not_checked_again)} earlier findings were not checked again, so they may still be there")
    if result.not_checked_before:
        gaps.append(f"{len(result.not_checked_before)} findings were not checked before, so they may not be new")
    if result.not_run_again:
        gaps.append(f"{len(result.not_run_again)} tests that passed in the last scan gave no full result in this one")
    return gaps + result.notes
