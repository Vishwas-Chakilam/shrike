"""Drives a scan from the CLI process: Temporal client, worker, and the link between Store and workflow."""

from __future__ import annotations

import asyncio
import hashlib
import os
import time
from collections.abc import Callable
from datetime import timedelta
from pathlib import Path

from temporalio.client import Client, WorkflowFailureError, WorkflowHandle
from temporalio.common import WorkflowIDConflictPolicy
from temporalio.service import RPCError, RPCStatusCode
from temporalio.worker import Worker
from temporalio.worker.workflow_sandbox import SandboxedWorkflowRunner, SandboxRestrictions

from shrike import catalog
from shrike.orchestration import server
from shrike.orchestration.activities import Activities
from shrike.orchestration.runner import cancel_requested, is_finished, saved_config
from shrike.orchestration.server import ServerError
from shrike.orchestration.workflows import PhaseWorkflow, ScanInput, ScanWorkflow
from shrike.packages import FEATURES
from shrike.store import Store

POLL_S = 0.5
NAMESPACE_S = 20
STALE_S = 10  # a worker that has not touched its marker for this long is gone


class ConnectionLost(Exception):
    pass


def workflow_id(scan_id: str) -> str:
    return f"shrike-{scan_id}"


def task_queue(store: Store, scan_id: str, prefix: str) -> str:
    """One queue per scan and home. On a shared queue, another terminal could take a step and then exit."""
    home = hashlib.sha256(os.path.normcase(store.root).encode()).hexdigest()[:8]
    return f"{prefix}-{home}-{scan_id}"


def scan_input(scan_id: str) -> ScanInput:
    return ScanInput(scan_id=scan_id, phases={
        phase: [spec.name for spec in catalog.STEPS if spec.phase == phase] for phase in catalog.PHASES})


def _marker(store: Store, scan_id: str) -> Path:
    return store.run_dir(scan_id) / "worker.alive"


def worker_alive(store: Store, scan_id: str) -> bool:
    try:
        return time.time() - _marker(store, scan_id).stat().st_mtime < STALE_S
    except OSError:
        return False


def request_cancel(store: Store, scan_id: str) -> None:
    """Every gateway polls this file, so tools stop even if Temporal is unreachable."""
    folder = store.run_dir(scan_id)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "CANCEL").touch()


async def _connect(store: Store, scan_id: str, start: bool) -> Client:
    config = saved_config(store, scan_id).temporal
    return await server.connect(config, store.root, Path(store.scan(scan_id)["target"]), start)


async def drive(store: Store, scan_id: str, tick: Callable[[], None] = lambda: None) -> str:
    """Run or continue a scan until it ends and return its status. `tick` is called about twice a second."""
    config = saved_config(store, scan_id)
    client = await _connect(store, scan_id, start=True)
    queue = task_queue(store, scan_id, config.temporal.task_queue)
    activities = Activities(store)
    marker = _marker(store, scan_id)
    worker = Worker(
        client, task_queue=queue, workflows=[ScanWorkflow, PhaseWorkflow],
        activities=[activities.run_step, activities.record_failure, activities.order_steps,
                    activities.prepare_report, activities.finish_scan, activities.export_trace],
        workflow_runner=SandboxedWorkflowRunner(restrictions=SandboxRestrictions.default.with_passthrough_modules(
            "shrike", *(feature.module for feature in FEATURES), "pydantic", "pydantic_core", "annotated_types", "typing_extensions")),
        # Heartbeats also carry cancellation back, so do not batch them for long.
        max_heartbeat_throttle_interval=timedelta(seconds=2),
        # Fail visibly. By default a bug in workflow code is retried forever and the scan just hangs.
        workflow_failure_exception_types=[Exception])
    try:
        async with worker:
            # An unfinished workflow is joined. If its history is gone, a new one skips what Store has finished.
            handle = await _start(client, scan_id, queue)
            result = asyncio.ensure_future(handle.result())
            bridge = _Bridge(store, scan_id, handle)
            screen = _Screen(tick)
            while not result.done():
                marker.touch()
                await bridge.sync()
                screen.refresh()
                await asyncio.wait({result}, timeout=POLL_S)
            await screen.settle()
            try:
                return await result
            except WorkflowFailureError:
                store.set_scan_status(scan_id, "error")
                return "error"
    except RPCError as error:
        raise ConnectionLost(f"Lost the connection to Temporal ({error.status.name.lower()})") from error
    finally:
        marker.unlink(missing_ok=True)


async def _start(client: Client, scan_id: str, queue: str) -> WorkflowHandle[ScanWorkflow, str]:
    deadline = time.monotonic() + NAMESPACE_S
    while True:
        try:
            return await client.start_workflow(
                ScanWorkflow.run, scan_input(scan_id), id=workflow_id(scan_id), task_queue=queue,
                id_conflict_policy=WorkflowIDConflictPolicy.USE_EXISTING)
        except RPCError as error:
            # A new server can describe its namespace a moment before it accepts workflows there.
            if error.status is not RPCStatusCode.NOT_FOUND or time.monotonic() > deadline:
                raise
            await asyncio.sleep(POLL_S)


class _Screen:
    """Draws on another thread. A paused terminal blocks writes, which must not hold up heartbeats or a cancel."""

    def __init__(self, tick: Callable[[], None]) -> None:
        self.tick = tick
        self.drawing: asyncio.Future[None] | None = None

    def refresh(self) -> None:
        if self.drawing is not None:
            if not self.drawing.done():
                return
            self.drawing.result()  # raises if the output is gone
        self.drawing = asyncio.ensure_future(asyncio.to_thread(self.tick))

    async def settle(self) -> None:
        if self.drawing is not None:
            await self.drawing


class _Bridge:
    """Store is the truth. This repeats to the workflow whatever another terminal wrote there."""

    def __init__(self, store: Store, scan_id: str, handle: WorkflowHandle[ScanWorkflow, str]) -> None:
        self.store, self.scan_id, self.handle = store, scan_id, handle
        self.told: set[str] = set()
        self.cancelled = False

    async def sync(self) -> None:
        for row in self.store.approvals(self.scan_id):
            if row["status"] != "pending" and row["digest"] not in self.told:
                await _signal(self.handle, row["digest"], row["status"] == "approved")
                self.told.add(row["digest"])
        if not self.cancelled and cancel_requested(self.store, self.scan_id):
            await _ignore_closed(self.handle.cancel())
            self.cancelled = True


async def _signal(handle: WorkflowHandle[ScanWorkflow, str], digest: str, approved: bool) -> None:
    await _ignore_closed(handle.signal(ScanWorkflow.approval_answered, args=[digest, approved]))


async def _ignore_closed(call: object) -> None:
    try:
        await call  # type: ignore[misc]
    except RPCError as error:
        if error.status is not RPCStatusCode.NOT_FOUND:
            raise


async def notify_answer(store: Store, scan_id: str, digest: str, approved: bool) -> bool:
    """Wake the workflow. False means nobody is listening; the answer is saved and `resume` will use it."""
    try:
        client = await _connect(store, scan_id, start=False)
        await _signal(client.get_workflow_handle_for(ScanWorkflow.run, workflow_id(scan_id)), digest, approved)
    except (ServerError, RPCError):
        return False
    return worker_alive(store, scan_id)


async def cancel(store: Store, scan_id: str, tick: Callable[[], None] = lambda: None, wait_s: float = 120) -> str:
    """Stop a scan, then make sure clean-up and the report have run, here if no other process does it."""
    request_cancel(store, scan_id)
    deadline = time.monotonic() + wait_s
    screen = _Screen(tick)
    while worker_alive(store, scan_id) and time.monotonic() < deadline:
        if is_finished(store, scan_id):
            break
        screen.refresh()
        await asyncio.sleep(POLL_S)
    await screen.settle()
    return store.scan(scan_id)["status"] if is_finished(store, scan_id) else await drive(store, scan_id, tick)
