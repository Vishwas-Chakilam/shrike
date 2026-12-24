"""Semgrep with Shrike's bundled rules only. Nothing is fetched from a registry."""

from __future__ import annotations

from pathlib import Path

from shrike.context import StepContext
from shrike.contracts import StepResult, StepStatus
from shrike_static.scanning import CODE, ToolFailure, failure, semgrep, walk

TITLE = "Semgrep static analysis"


def run(ctx: StepContext) -> StepResult:
    tree = walk(ctx.target)
    if not any(Path(name).suffix.lower() in CODE for name in tree.files):
        return StepResult(status=StepStatus.SKIPPED, summary=f"{TITLE}: nothing to check",
                          reason="No Python, JavaScript, TypeScript, Java or Go source was found",
                          coverage_gaps=tree.gaps())
    try:
        return semgrep(ctx, "sast.semgrep", "sast", "SAST", tree)
    except ToolFailure as error:
        return failure(TITLE, error, tree.gaps())
