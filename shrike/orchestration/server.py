"""Connect to Temporal, starting a private local server when none is running.

The server is Shrike's own infrastructure with a fixed command line, so it is not a gateway request.
"""

from __future__ import annotations

import asyncio
import os
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from temporalio.api.workflowservice.v1 import DescribeNamespaceRequest
from temporalio.client import Client
from temporalio.contrib.pydantic import pydantic_data_converter
from temporalio.service import RPCError

from shrike.config import TemporalConfig

START_TIMEOUT_S = 45
INSTALL = "https://docs.temporal.io/cli#install"
# The server needs none of the user's keys, so it does not inherit them.
ENVIRONMENT = {"PATH", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "TEMP", "TMP", "TMPDIR", "HOME", "USERPROFILE",
               "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "LANG", "LC_ALL"}


class ServerError(Exception):
    """Temporal cannot be reached or started. The message says what to do."""


def split_address(address: str) -> tuple[str, int]:
    host, _, port = address.rpartition(":")
    if not host or not port.isdigit() or not 0 < int(port) < 65536:
        raise ServerError(f"temporal.address must look like host:port, not {address!r}")
    host = host.strip("[]")
    return ("127.0.0.1" if host.lower() == "localhost" else host), int(port)


def is_loopback(host: str) -> bool:
    return host == "::1" or host.startswith("127.")


def listening(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=2):
            return True
    except OSError:
        return False


def find_program(name: str, avoid: Path | None = None) -> str | None:
    """Search absolute PATH entries only. `shutil.which` would also look in the current directory on Windows."""
    filename = f"{name}.exe" if sys.platform == "win32" else name
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        folder = Path(entry)
        if not entry or not folder.is_absolute() or (avoid and folder.resolve().is_relative_to(avoid)):
            continue
        if (folder / filename).is_file() and os.access(folder / filename, os.X_OK):
            return str(folder / filename)
    return None


def _spawn(command: list[str], root: Path) -> subprocess.Popen[bytes]:
    """Detached, so that history and pending approvals outlive this command."""
    options: dict[str, Any] = {"cwd": root, "stdin": subprocess.DEVNULL, "close_fds": True,
                               "env": {k: v for k, v in os.environ.items() if k.upper() in ENVIRONMENT}}
    with (root / "temporal.log").open("wb") as log:
        options |= {"stdout": log, "stderr": log}
        if sys.platform != "win32":
            return subprocess.Popen(command, start_new_session=True, **options)
        flags = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
        try:
            return subprocess.Popen(command, creationflags=flags | subprocess.CREATE_BREAKAWAY_FROM_JOB, **options)
        except OSError:  # some terminals and CI runners do not let a process leave their job
            return subprocess.Popen(command, creationflags=flags, **options)


def start_command(executable: str, config: TemporalConfig, root: Path) -> list[str]:
    host, port = split_address(config.address)
    command = [executable, "server", "start-dev", "--headless", "--ip", host, "--port", str(port),
               "--db-filename", str(root / "temporal.db"), "--log-level", "error"]
    return command if config.namespace == "default" else [*command, "--namespace", config.namespace]


async def connect(config: TemporalConfig, root: Path, avoid: Path | None = None, start: bool = True) -> Client:
    """`avoid` is the scanned project: a program planted there must never be started."""
    host, port = split_address(config.address)
    process: subprocess.Popen[bytes] | None = None
    if not await asyncio.to_thread(listening, host, port):
        if not is_loopback(host):
            raise ServerError(f"Temporal at {config.address} is not reachable")
        if not start or not config.auto_start:
            raise ServerError(f"Temporal is not running at {config.address}")
        executable = find_program("temporal", avoid)
        if executable is None:
            raise ServerError(f"The Temporal CLI is not installed. Shrike needs it to run scans: {INSTALL}")
        process = _spawn(start_command(executable, config, root), root)
        (root / "temporal.pid").write_text(str(process.pid), encoding="utf-8")
    address = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    deadline = time.monotonic() + (START_TIMEOUT_S if process else 15)
    while True:
        try:
            client = await asyncio.wait_for(Client.connect(
                address, namespace=config.namespace, data_converter=pydantic_data_converter), 10)
            # The port opens before the namespace exists, and another program could own the port.
            await asyncio.wait_for(client.workflow_service.describe_namespace(
                DescribeNamespaceRequest(namespace=config.namespace)), 10)
            return client
        except (RuntimeError, RPCError, TimeoutError) as error:
            # Losing a race to start the server is fine as long as somebody's server answers.
            died = process is not None and process.poll() is not None and not listening(host, port)
            if died or time.monotonic() > deadline:
                raise ServerError(_failure(config, root, process is not None)) from error
            await asyncio.sleep(0.3)


def _failure(config: TemporalConfig, root: Path, started: bool) -> str:
    if not started:
        return (f"Something is listening at {config.address}, but it is not a Temporal server with a "
                f"{config.namespace!r} namespace. Change temporal.address in {root / 'shrike.yaml'}")
    log = root / "temporal.log"
    lines = log.read_text(encoding="utf-8", errors="replace").strip().splitlines() if log.is_file() else []
    return f"The local Temporal server did not start. {lines[-1][:300] if lines else ''} Log: {log}"
