"""Adds to the report which parts of public testing standards this scan covered. It looks only at recorded results."""

from __future__ import annotations

from shrike.context import StepContext
from shrike.contracts import StepResult, StepStatus
from shrike_standards.matrix import STEP, Result, assess, sections


def run(ctx: StepContext) -> StepResult:
    assessment = assess(ctx.store, ctx.scan_id)
    if not assessment.assessed:
        # Any other status would make a scan that checked nothing look as if it had checked something.
        return StepResult(status=StepStatus.SKIPPED, summary="Coverage of testing standards: nothing to compare",
                          reason="No step that looks at the project ran to completion, so no part of any standard was "
                                 "checked")
    artifacts = [ctx.save(f"sections/{STEP}/{number:02d}", section)
                 for number, section in enumerate(sections(assessment))]
    totals = {kind.value: sum(item.counts[kind.value] for item in assessment.standards) for kind in Result}
    return StepResult(
        status=StepStatus.COMPLETED, artifacts=artifacts,
        summary=f"{sum(totals.values())} items of {len(assessment.standards)} lists compared: "
                + "; ".join(f"{name.lower()} {count}" for name, count in totals.items()),
        metrics={"lists": {item.id: item.counts for item in assessment.standards}})
