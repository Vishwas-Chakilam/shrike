"""Remove what this scan created in Docker, and its copy of the project. Runs after cancelled scans too."""

from __future__ import annotations

from shrike.context import StepContext
from shrike.contracts import StepResult, StepStatus
from shrike.gateway import ToolUnavailable
from shrike.paths import discard, real
from shrike.sandbox import Sandbox, built_images, cleanup


def run(ctx: StepContext) -> StepResult:
    result = _containers(ctx)
    # The copy holds whatever secrets the source holds, and nothing needs it once the containers are gone.
    folder = real(ctx.run_dir)
    try:
        discard(folder / "stage")
    except OSError:
        pass  # what is left is listed below
    if left := sorted(str(path) for path in folder.glob("stage*")):
        result.coverage_gaps.append(f"Shrike's copy of the project could not be deleted. Delete it yourself: {', '.join(left)}")
    return result


def _containers(ctx: StepContext) -> StepResult:
    sandbox = Sandbox(ctx.gateway, "environment")
    try:
        if not ctx.gateway.stopped():  # a cancelled scan may start nothing, not even this check
            sandbox.check()
        images = built_images(ctx.gateway)
        first = found = cleanup(ctx.gateway)
        for _ in range(2):  # look again: an empty listing is the proof that removal worked
            if not found:
                break
            found = cleanup(ctx.gateway)
        left = built_images(ctx.gateway)
    except ToolUnavailable as error:
        if ctx.app() is None:
            return StepResult(status=StepStatus.SKIPPED, summary="Nothing to clean up", reason=str(error))
        return StepResult(status=StepStatus.ERROR, summary="Sandbox containers may still be running",
                          reason=f"{error}. Remove containers named {ctx.gateway.network}-* once Docker is back")
    if found:
        return StepResult(status=StepStatus.ERROR, summary=f"{len(found)} sandbox containers could not be removed",
                          reason=f"Still present: {', '.join(found)}")
    # An image left behind only takes disk space, so say how to remove it rather than fail.
    gaps = [f"Images built for this scan remain. Remove them with: docker image rm {' '.join(left)}"] if left else []
    removed = len(set(images) - set(left))
    return StepResult(status=StepStatus.COMPLETED, coverage_gaps=gaps,
                      summary=f"Removed {len(first)} sandbox containers and {removed} images",
                      metrics={"containers_removed": len(first), "images_removed": removed})
