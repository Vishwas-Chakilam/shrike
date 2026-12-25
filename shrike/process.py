"""Host processes that cannot outlive Shrike, even if Shrike itself is killed."""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
from pathlib import Path
from typing import IO, Any

if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    KILL_ON_JOB_CLOSE = 0x2000
    EXTENDED_LIMITS = 9
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    kernel32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

    class BasicLimits(ctypes.Structure):
        _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
                    ("LimitFlags", wintypes.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                    ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wintypes.DWORD),
                    ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD),
                    ("SchedulingClass", wintypes.DWORD)]

    class ExtendedLimits(ctypes.Structure):
        _fields_ = [("Basic", BasicLimits), ("IoCounters", ctypes.c_uint64 * 6),
                    ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                    ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]


class HostProcess:
    """A program and everything it starts. `stop()` or closing this object ends all of it."""

    def __init__(self, argv: list[str], *, stdin: int, stdout: IO[bytes], stderr: IO[bytes], cwd: Path,
                 env: dict[str, str]) -> None:
        self._job: Any = None
        options: dict[str, Any] = {}
        if sys.platform == "win32":
            options["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW
        else:
            options["start_new_session"] = True
            # The kernel ends the program when the thread that started it, which waits for it, goes away.
            if sys.platform == "linux" and (setpriv := shutil.which("setpriv", path="/usr/bin:/bin")):
                argv = [setpriv, "--pdeathsig", "KILL", "--", *argv]
        self.popen = subprocess.Popen(argv, stdin=stdin, stdout=stdout, stderr=stderr, cwd=cwd, env=env, **options)
        if sys.platform == "win32":
            self._join_job()

    def _join_job(self) -> None:
        """Windows closes our job handle when Shrike dies for any reason, which ends every process in the job."""
        if sys.platform == "win32":
            job = kernel32.CreateJobObjectW(None, None)
            limits = ExtendedLimits()
            limits.Basic.LimitFlags = KILL_ON_JOB_CLOSE
            handle = int(self.popen._handle)  # type: ignore[attr-defined]
            if job and kernel32.SetInformationJobObject(job, EXTENDED_LIMITS, ctypes.byref(limits),
                                                        ctypes.sizeof(limits)) \
                    and kernel32.AssignProcessToJobObject(job, handle):
                self._job = job
            elif job:  # it may already have exited; kill_tree still covers the ordinary case
                kernel32.CloseHandle(job)

    def poll(self) -> int | None:
        return self.popen.poll()

    def stop(self) -> None:
        if sys.platform == "win32" and self._job:
            kernel32.TerminateJobObject(self._job, 1)  # every process the tool started, whatever its parent
            try:
                self.popen.wait(timeout=5)
                return
            except subprocess.TimeoutExpired:
                pass
        kill_tree(self.popen)

    def close(self) -> None:
        """Also ends any background process the program left behind."""
        self._end_group()
        # Last, because closing waits for a write that only ends once nothing holds the other end.
        if self.popen.stdin and not self.popen.stdin.closed:
            try:
                self.popen.stdin.close()
            except (OSError, ValueError):
                pass

    def _end_group(self) -> None:
        if sys.platform == "win32":
            if self._job:
                kernel32.CloseHandle(self._job)
                self._job = None
        else:
            try:
                os.killpg(self.popen.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass


def kill_tree(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is not None:
        return
    if sys.platform == "win32":
        system = os.environ.get("SYSTEMROOT", r"C:\Windows")
        try:
            subprocess.run([rf"{system}\System32\taskkill.exe", "/PID", str(process.pid), "/T", "/F"],
                           capture_output=True, check=True, timeout=5)
        except (OSError, subprocess.SubprocessError):
            process.kill()  # at least the tool itself; what it started is in the job, which `close` ends
    else:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:  # not a group leader
            process.kill()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=15)
