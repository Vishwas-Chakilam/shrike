"""Temporal activities: the only place where a workflow touches the outside world."""

from __future__ import annotations

import asyncio
import threading
import time
import traceback
from concurrent.futures import Future
from typing import Literal

from temporalio import activity
from temporalio.exceptions import ApplicationError

from shrike import observability
from shrike.contracts import StepResult, StepStatus
from shrike.orchestration.runner import (
    CANCEL_REASON,
    CANCELLED,
    Interrupted,
    StepOutcome,
    StepRun,
    clean,
    close_unfinished,
    coverage_problems,
    planned_order,
    saved_config,
)
from shrike.redaction import redact
from shrike.store import Store

GRACE_S = 60  # how long a stopped step may take to kill its tools and remove its containers
ScanEnd = Literal["finished", "cancelled", "error"]


def _in_thread(run: StepRun) -> asyncio.Future[StepOutcome]:
    """A daemon thread, so a step that ignores cancellation cannot keep the CLI alive."""
    future: Future[StepOutcome] = Future()

    def work() -> None:
        try:
            future.set_result(run())
        except BaseException as error:  # noqa: BLE001 - handed over to the awaiting activity
            future.set_exception(error)

    threading.Thread(target=work, name=f"step-{run.name}", daemon=True).start()
    result = asyncio.wrap_future(future)
    # An abandoned step may still end much later. Look at its error so asyncio does not print a warning.
    result.add_done_callback(lambda done: done.cancelled() or done.exception())
    return result


def _crash_file(name: str) -> str:
    return f"logs/{name}.crash.txt"


class Activities:
    def __init__(self, store: Store) -> None:
        self.store = store

    def _save_crash(self, scan_id: str, name: str, error: Exception) -> None:
        """Keep the last attempt's traceback on this computer. Temporal only ever learns the error's type."""
        try:
            self.store.save_text(scan_id, _crash_file(name), redact("".join(traceback.format_exception(error))))
        except Exception:  # noqa: BLE001, S110 - the disk may be the problem, and the first error matters more
            pass

    @activity.defn(name="run_step")
    async def run_step(self, scan_id: str, name: str) -> StepOutcome:
        """The step works on its own thread while this coroutine sends heartbeats and watches for a stop."""
        try:
            run = StepRun(self.store, scan_id, name)
            outcome = await self._supervise(run)
        except Interrupted:
            raise ApplicationError("The worker stopped before the step finished", type="Interrupted") from None
        except Exception as error:  # noqa: BLE001 - steps never raise, so this is Shrike's own storage
            self._save_crash(scan_id, name, error)
            # Only the type: messages and traces could carry project data into Temporal's history.
            raise ApplicationError(f"Could not run the step: {type(error).__name__}", type="Infrastructure") from None
        if run.why == CANCELLED and activity.is_cancelled():
            raise asyncio.CancelledError
        return outcome

    async def _supervise(self, run: StepRun) -> StepOutcome:
        thread = _in_thread(run)
        deadline = time.monotonic() + run.spec.timeout_s
        while not thread.done():
            activity.heartbeat()
            try:
                await asyncio.wait({thread}, timeout=1)
            except asyncio.CancelledError:
                details = activity.cancellation_details()
                run.stop(CANCELLED if details and details.cancel_requested else "interrupted")
            if run.why:
                if run.stopped_for() > GRACE_S:
                    return self._abandon(run)
            elif run.cancelled():
                run.stop(CANCELLED)
            elif time.monotonic() > deadline:
                run.stop("timeout")
        return thread.result()

    def _abandon(self, run: StepRun) -> StepOutcome:
        if run.why == "interrupted":
            raise Interrupted
        if run.why == CANCELLED:
            return run.abandon(StepResult(status=StepStatus.SKIPPED, summary=f"{run.spec.title} was stopped",
                                          reason=CANCEL_REASON))
        return run.timed_out()

    @activity.defn(name="record_failure")
    async def record_failure(self, scan_id: str, name: str) -> StepOutcome:
        """The step kept crashing or losing its worker until Temporal gave up."""
        run = StepRun(self.store, scan_id, name)
        reason = "Shrike could not run this step after several attempts"
        if (self.store.run_dir(scan_id) / _crash_file(name)).is_file():
            reason += f". The error is in runs/{scan_id}/{_crash_file(name)} in Shrike's home folder"
        return run.abandon(StepResult(status=StepStatus.ERROR, summary=f"{run.spec.title} failed", reason=reason))

    @activity.defn(name="order_steps")
    async def order_steps(self, scan_id: str, names: list[str]) -> list[str]:
        return planned_order(self.store, scan_id, names)

    @activity.defn(name="prepare_report")
    async def prepare_report(self, scan_id: str, end: ScanEnd) -> None:
        """The report states how the scan ended, so decide that before writing it."""
        if end != "finished":
            close_unfinished(self.store, scan_id, CANCEL_REASON if end == CANCELLED else "The scan stopped early")
        self.store.set_scan_status(scan_id, self._status(scan_id, end, ignore="report"))

    def _status(self, scan_id: str, end: ScanEnd, ignore: str | None = None) -> str:
        if end != "finished":
            return end
        return "incomplete" if coverage_problems(self.store, scan_id, ignore) else "completed"

    @activity.defn(name="finish_scan")
    async def finish_scan(self, scan_id: str, end: ScanEnd) -> str:
        status = self._status(scan_id, end)
        self.store.set_scan_status(scan_id, status)
        self.store.audit(scan_id, "coordinator", "scan.finished", {"status": status})
        return status

    @activity.defn(name="export_trace")
    async def export_trace(self, scan_id: str) -> bool:
        """Optional telemetry. A collector that is down is worth a warning, never a failed scan."""
        try:
            return await asyncio.to_thread(
                observability.export, saved_config(self.store, scan_id), self.store, scan_id)
        except Exception as error:  # noqa: BLE001
            reason = str(error) if isinstance(error, observability.ExportError) else type(error).__name__
            self.store.audit(scan_id, "reporting", "telemetry.failed", {"reason": clean(reason)})
            return False
