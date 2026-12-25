"""Scans that an assistant starts: only of folders a person named, one at a time, and never with an approval."""

from __future__ import annotations

import asyncio
import json
import os
import threading
from pathlib import Path

from shrike.config import Config, ConfigError, load
from shrike.orchestration import service
from shrike.orchestration.runner import clean, is_finished
from shrike.paths import is_remote, real
from shrike.store import SCAN_ID, Store
from shrike_assist.protocol import ToolProblem
from shrike_assist.results import fenced

STARTED_BY = "assistant"
CLOSE_S = 5


def same(one: str | Path, other: str | Path) -> bool:
    """Compare spellings only. This must not touch the disk, because the path may name another computer."""
    return os.path.normcase(os.path.normpath(one)) == os.path.normcase(os.path.normpath(other))


def allowed_folder(raw: str) -> Path:
    """Check a folder that a person gave on the command line."""
    path = Path(raw)
    if is_remote(raw) or "://" in raw or not path.is_dir() or path.is_symlink() or path.is_junction():
        raise ValueError("must be a local directory, not a link, share or URL")
    return real(path)


class Scans:
    def __init__(self, store: Store, folders: list[Path], max_cost: float | None = None) -> None:
        self.store, self.folders, self.max_cost = store, folders, max_cost
        self._thread: threading.Thread | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._task: asyncio.Task[str] | None = None
        self._lock = threading.Lock()
        self._closing = False

    # which scans and folders the assistant may touch
    def folder(self, raw: str | None) -> Path:
        if raw is None and len(self.folders) == 1:
            chosen = self.folders[0]
        else:
            match = None if raw is None else next((item for item in self.folders if same(raw, item)), None)
            if match is None:
                raise ToolProblem("Choose one of the folders a person has allowed: "
                                  + ", ".join(f'"{item}"' for item in self.folders))
            chosen = match
        if not chosen.is_dir() or not same(real(chosen), chosen):  # replaced by a link since the server started
            raise ToolProblem("The folder is gone or has become a link, so it was not scanned")
        return chosen

    def visible(self, scan_id: str) -> bool:
        if not SCAN_ID.fullmatch(scan_id):
            return False
        try:
            target = self.store.scan(scan_id)["target"]
        except KeyError:
            return False
        return any(same(target, item) for item in self.folders)

    def check(self, scan_id: str) -> str:
        if not self.visible(scan_id):
            raise ToolProblem("No scan of an allowed folder has this id")
        return scan_id

    # running
    def running(self) -> str | None:
        """An assistant's scan that is being worked on now, here or in another server."""
        for row in self.store.scans():
            if json.loads(row["options"]).get("started_by") == STARTED_BY and not is_finished(self.store, row["scan_id"]) \
                    and self.alive(row["scan_id"]):
                return str(row["scan_id"])
        return None

    def alive(self, scan_id: str) -> bool:
        mine = self._thread is not None and self._thread.is_alive() and self._thread.name == scan_id
        return mine or service.worker_alive(self.store, scan_id)

    def previous(self, folder: Path, mode: str) -> str | None:
        """The last ended scan of the same kind, to compare with."""
        return next((str(row["scan_id"]) for row in self.store.scans() if same(row["target"], folder)
                     and row["mode"] == mode and is_finished(self.store, row["scan_id"])), None)

    def start(self, folder: Path, mode: str) -> str:
        store = self.store
        if (store.root / "KILL").exists():
            raise ToolProblem("A person has switched Shrike off with its kill switch. Only a person may turn it on again")
        if self.running():
            raise ToolProblem("Another scan is still running. Wait until it has ended, then try again")
        try:
            settings, warnings = load(folder)
        except ConfigError as error:
            raise ToolProblem(fenced(["The configuration is not valid, so no scan was started. Show this to the person."],
                                     {"problem": clean(error)})) from None
        settings.scan.mode = mode  # type: ignore[assignment]
        settings.scan.interactive = False
        settings.security.pre_approved = []  # what a person approved for their own scans is not for an assistant to use
        if self.max_cost is not None:
            own = settings.llm.max_cost_usd
            settings.llm.max_cost_usd = self.max_cost if own is None else min(self.max_cost, own)
        settings = Config.model_validate(settings.model_dump())
        options = {"brd": None, "target_url": None, "output": None, "fail_on": "high", "started_by": STARTED_BY}
        scan_id = store.create_scan(folder, mode, settings.model_dump_json(), options)
        store.audit(scan_id, STARTED_BY, "scan.created", {"mode": mode, "warnings": warnings, "pre_approved": []})
        self._thread = threading.Thread(target=self._drive, args=(scan_id,), name=scan_id, daemon=True)
        self._thread.start()
        return scan_id

    def _drive(self, scan_id: str) -> None:
        try:
            asyncio.run(self._work(scan_id))
        except asyncio.CancelledError:
            pass  # the assistant has closed the server
        except Exception as error:  # noqa: BLE001 - kept for `shrike_status`, since nobody waits for this thread
            self.store.audit(scan_id, STARTED_BY, "scan.interrupted", {"reason": clean(error)})

    async def _work(self, scan_id: str) -> str:
        with self._lock:
            if self._closing:
                raise asyncio.CancelledError
            self._loop = asyncio.get_running_loop()
            self._task = asyncio.ensure_future(service.drive(self.store, scan_id))
        try:
            return await self._task
        finally:
            with self._lock:
                self._loop = self._task = None

    def close(self) -> None:
        """Pause a running scan. A person can continue it with `shrike resume`."""
        with self._lock:
            self._closing = True
            if self._loop and self._task:
                self._loop.call_soon_threadsafe(self._task.cancel)
        if self._thread:
            self._thread.join(CLOSE_S)
