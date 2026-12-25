"""Writes the reports from everything the scan has stored so far."""

from __future__ import annotations

from pathlib import Path

from shrike.config import ReportConfig
from shrike.context import StepContext
from shrike.contracts import StepResult, StepStatus
from shrike.paths import real
from shrike.redaction import mask_logs, redact
from shrike.reporting import RenderError, render


def run(ctx: StepContext) -> StepResult:
    def names(paths: list[Path]) -> list[str]:
        return [real(path).relative_to(real(ctx.run_dir)).as_posix() for path in paths]

    # Every other step has finished, so nothing needs the raw tool output any more.
    unmasked = mask_logs(ctx.run_dir / "logs")
    gaps = [f"Raw logs could not be masked, so treat them as sensitive: {', '.join(unmasked)}"] if unmasked else []

    # The scanned project's own shrike.yaml can set this list, so an empty one must not make the report disappear.
    formats = list(dict.fromkeys(ctx.config.report.formats or ReportConfig().formats))
    try:
        written = render(ctx.store, ctx.scan_id, formats)
    except RenderError as error:
        # The reports that could be written say how the scan ended. With this step failed, it did not complete.
        row = next((row for row in ctx.store.steps(ctx.scan_id) if row["name"] == "report"), None)
        if row and row["status"] == "running" and ctx.store.scan(ctx.scan_id)["status"] == "completed":
            ctx.store.set_scan_status(ctx.scan_id, "incomplete")
            try:
                render(ctx.store, ctx.scan_id, [name for name in formats if name not in error.failures])
            except RenderError as again:
                error = again
        return StepResult(status=StepStatus.ERROR, summary=f"{len(error.written)} of {len(formats)} reports written",
                          reason=redact(str(error)), artifacts=names(error.written), coverage_gaps=gaps)
    return StepResult(status=StepStatus.COMPLETED, summary=f"Wrote {', '.join(path.name for path in written)}",
                      artifacts=names(written), coverage_gaps=gaps)
