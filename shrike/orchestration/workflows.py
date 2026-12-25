"""Deterministic workflow code: order, parallelism, waiting and cancellation. No I/O, clock or randomness."""

from __future__ import annotations

import asyncio
from datetime import timedelta
from typing import Any

from temporalio import workflow
from temporalio.common import RetryPolicy
from temporalio.exceptions import ActivityError, FailureError, is_cancelled_exception

with workflow.unsafe.imports_passed_through():
    from shrike import catalog
    from shrike.contracts import Model
    from shrike.orchestration.runner import CANCELLED, WAITING, StepOutcome

STOP_MARGIN_S = 180  # the activity enforces the real timeout; this only catches a worker that hangs
HEARTBEAT_S = 15
PARALLEL = {"static": 4, "dynamic": 2}  # dynamic steps share under 8 GB of Docker memory
BEFORE_CLEANUP: tuple[catalog.Phase, ...] = ("discover", "static", "plan", "provision", "dynamic")

# Steps record their own failures, so an activity only fails when a worker or the disk does.
INFRASTRUCTURE_RETRY = RetryPolicy(initial_interval=timedelta(seconds=1), maximum_interval=timedelta(seconds=20),
                                   maximum_attempts=5)


class PhaseInput(Model):
    scan_id: str
    steps: list[str]
    limit: int


class ScanInput(Model):
    """Names only. Configuration and results stay in Store, so nothing sensitive enters Temporal's history."""

    scan_id: str
    phases: dict[str, list[str]]


async def _store_activity(name: str, *args: Any, result: Any = None) -> Any:
    return await workflow.execute_activity(name, args=args, result_type=result, retry_policy=INFRASTRUCTURE_RETRY,
                                           start_to_close_timeout=timedelta(seconds=60))


class StepLoop:
    """What the scan and its child workflows share: running a step and waiting for approvals."""

    def __init__(self) -> None:
        self.answers: dict[str, int] = {}  # approval digest -> number of signals seen
        self.stopped = False
        self.steps: dict[str, str] = {}

    @workflow.signal
    async def approval_answered(self, digest: str, approved: bool) -> None:
        """Only a wake-up. The step asks Store for the actual answer, so a forged signal grants nothing."""
        self.answers[digest] = self.answers.get(digest, 0) + 1
        await self._forward(digest, approved)

    async def _forward(self, digest: str, approved: bool) -> None:
        pass

    async def _report(self, name: str, status: str) -> None:
        self.steps[name] = status

    async def _step(self, scan_id: str, name: str, slots: asyncio.Semaphore, always: bool) -> None:
        seen: dict[str, int] = {}
        spec = catalog.BY_NAME.get(name)
        timeout = timedelta(seconds=(spec.timeout_s if spec else 1800) + STOP_MARGIN_S)
        while always or not self.stopped:
            async with slots:  # released while waiting for a person, so other steps can go on
                if self.stopped and not always:
                    return
                await self._report(name, "running")
                try:
                    outcome = await workflow.execute_activity(
                        "run_step", args=[scan_id, name], result_type=StepOutcome,
                        start_to_close_timeout=timeout, heartbeat_timeout=timedelta(seconds=HEARTBEAT_S),
                        retry_policy=INFRASTRUCTURE_RETRY,
                        # Clean-up must not start while a cancelled step is still killing its tools.
                        cancellation_type=workflow.ActivityCancellationType.WAIT_CANCELLATION_COMPLETED)
                except ActivityError as error:
                    if is_cancelled_exception(error):
                        raise
                    outcome = await _store_activity("record_failure", scan_id, name, result=StepOutcome)
            await self._report(name, outcome.status)
            if outcome.status == CANCELLED:
                self.stopped = True
            digest = outcome.digest
            if outcome.status != WAITING or digest is None:
                return
            await self._answer(digest, seen)
            if self.stopped:
                return

    async def _answer(self, digest: str, seen: dict[str, int]) -> None:
        """Wait for a signal this step has not used yet, so one that came early counts and none counts twice."""
        await workflow.wait_condition(lambda: self.stopped or self.answers.get(digest, 0) > seen.get(digest, 0))
        seen[digest] = self.answers.get(digest, 0)

    async def _run_steps(self, scan_id: str, names: list[str], limit: int = 1, always: bool = False) -> None:
        slots = asyncio.Semaphore(limit)
        # Let every step wind down before reporting a cancellation or an error.
        results = await asyncio.gather(*(self._step(scan_id, name, slots, always) for name in names),
                                       return_exceptions=True)
        for result in results:
            if isinstance(result, BaseException):
                raise result


@workflow.defn(name="ShrikePhase")
class PhaseWorkflow(StepLoop):
    """Steps that run in parallel. A child of the scan, so each phase has its own history."""

    @workflow.run
    async def run(self, job: PhaseInput) -> bool:
        alone = [name for name in job.steps if name in catalog.BY_NAME and catalog.BY_NAME[name].alone]
        await self._run_steps(job.scan_id, [name for name in job.steps if name not in alone], job.limit)
        await self._run_steps(job.scan_id, alone)
        return self.stopped

    async def _report(self, name: str, status: str) -> None:
        self.steps[name] = status
        if parent := workflow.info().parent:
            try:
                await workflow.get_external_workflow_handle(parent.workflow_id).signal(
                    "step_changed", args=[name, status])
            except FailureError:
                pass  # progress is informational

    @workflow.query
    def progress(self) -> dict[str, str]:
        return self.steps


@workflow.defn(name="ShrikeScan")
class ScanWorkflow(StepLoop):
    def __init__(self) -> None:
        super().__init__()
        self.phase = "starting"
        self.child: workflow.ChildWorkflowHandle[Any, bool] | None = None

    @workflow.run
    async def run(self, job: ScanInput) -> str:
        failure: BaseException | None = None
        try:
            for phase in BEFORE_CLEANUP:
                await self._phase(job, phase)
        except (asyncio.CancelledError, Exception) as error:  # noqa: BLE001 - clean-up and report still run
            failure = self._note_failure(error)
        await self._protected(self._always(job, "cleanup"))
        if not self.stopped and failure is None:
            try:
                await self._phase(job, "verify")
            except (asyncio.CancelledError, Exception) as error:  # noqa: BLE001
                failure = self._note_failure(error)
        await self._protected(_store_activity("prepare_report", job.scan_id, self._end(failure)))
        await self._protected(self._always(job, "report"))
        self.phase = "finished"
        status = await self._protected(
            _store_activity("finish_scan", job.scan_id, self._end(failure), result=str))
        try:
            await self._protected(_store_activity("export_trace", job.scan_id, result=bool))
        except ActivityError:
            pass  # the scan has already ended properly
        await workflow.wait_condition(workflow.all_handlers_finished)
        return status

    def _note_failure(self, error: BaseException) -> BaseException | None:
        if is_cancelled_exception(error):
            self.stopped = True
            return None
        workflow.logger.error("Scan phase %s failed: %s", self.phase, type(error).__name__)
        return error

    def _end(self, failure: BaseException | None) -> str:
        return "error" if failure is not None else "cancelled" if self.stopped else "finished"

    async def _protected(self, work: Any) -> Any:
        """Finish `work` even if the scan is cancelled meanwhile."""
        task = asyncio.ensure_future(work)
        while not task.done():
            try:
                await asyncio.shield(task)
            except asyncio.CancelledError:
                self.stopped = True
        return task.result()

    async def _always(self, job: ScanInput, phase: str) -> None:
        self.phase = phase
        await self._run_steps(job.scan_id, job.phases.get(phase, []), always=True)

    async def _phase(self, job: ScanInput, phase: str) -> None:
        names = job.phases.get(phase, [])
        if self.stopped or not names:
            return
        self.phase = phase
        if phase not in PARALLEL:
            await self._run_steps(job.scan_id, names)
            return
        if phase == "dynamic":
            names = await self._by_priority(job.scan_id, names)
        self.child = await workflow.start_child_workflow(
            PhaseWorkflow.run, PhaseInput(scan_id=job.scan_id, steps=names, limit=PARALLEL[phase]),
            id=f"{workflow.info().workflow_id}-{phase}")
        try:
            for digest in list(self.answers):  # answered in the moment before the child existed
                await self._forward(digest, True)
            self.stopped = await self.child or self.stopped
        finally:
            self.child = None

    async def _by_priority(self, scan_id: str, names: list[str]) -> list[str]:
        """Only a few steps run at once, and they start in this order."""
        try:
            return await _store_activity("order_steps", scan_id, names, result=list[str])
        except ActivityError as error:
            if is_cancelled_exception(error):
                raise
            return names  # a lost preference must not cost coverage

    async def _forward(self, digest: str, approved: bool) -> None:
        if self.child is not None:
            try:
                await self.child.signal(PhaseWorkflow.approval_answered, args=[digest, approved])
            except FailureError:
                pass  # the phase has just ended

    @workflow.signal
    def step_changed(self, name: str, status: str) -> None:
        self.steps[name] = status

    @workflow.query
    def progress(self) -> dict[str, Any]:
        return {"phase": self.phase, "steps": self.steps}
