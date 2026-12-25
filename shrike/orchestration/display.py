"""Terminal output: escaping, tables, live progress and approval prompts."""

from __future__ import annotations

import queue
import re
import shutil
import sys
import threading
import time
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any, Self

from rich.console import Console, Group
from rich.live import Live
from rich.markup import escape
from rich.table import Table
from rich.text import Text

from shrike.orchestration.runner import cancel_requested, is_finished
from shrike.store import Store

# Control characters, plus invisible and direction-changing ones that could disguise a command.
UNSAFE = re.compile("[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ud800-\udfff]")
COLOURS = {"passed": "green", "completed": "green", "failed": "yellow", "error": "red", "blocked": "red",
           "waiting": "magenta", "running": "cyan", "incomplete": "yellow", "cancelled": "yellow",
           "critical": "bold red", "high": "red", "medium": "yellow"}
# What the user chose to leave out is summed up in one line, not listed step by step.
CHOSEN = ("Not part of ", "Not selected by ", "No selected step ", "The scan stops after ")
SETTLE_S = 0.5  # ignore input typed before a person could have read the question


def safe(value: object) -> str:
    """Untrusted text for a terminal: hidden characters become visible escapes."""
    return UNSAFE.sub(lambda match: match[0].encode("unicode_escape").decode(), str(value))


def markup(value: object) -> str:
    return escape(safe(value))


def console(error: bool = False) -> Console:
    """Made on demand because tests and callers may swap sys.stdout."""
    return Console(file=sys.stderr if error else sys.stdout, highlight=False)


def say(text: str, error: bool = False) -> None:
    """`text` may contain markup, so untrusted parts must go through `markup` first."""
    console(error).print(text, soft_wrap=True)


def show_table(headers: Sequence[str], rows: Sequence[Sequence[object]]) -> None:
    out = console()
    if not out.is_terminal:
        for row in [headers, *rows]:
            out.print("  ".join(safe(cell) for cell in row), markup=False, soft_wrap=True)
        return
    table = Table(*headers)
    for row in rows:
        table.add_row(*(Text(safe(cell), style=COLOURS.get(str(cell), "")) for cell in row))
    out.print(table)


def seconds_since(started: str, finished: str | None = None) -> float:
    end = datetime.fromisoformat(finished) if finished else datetime.now(UTC)
    return max(0.0, (end - datetime.fromisoformat(started)).total_seconds())


def duration(seconds: float) -> str:
    minutes, rest = divmod(int(seconds), 60)
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h{minutes:02d}m" if hours else f"{minutes}m{rest:02d}s" if minutes else f"{rest}s"


def usage(store: Store, scan_id: str) -> str:
    rows = store.llm_usage(scan_id)
    tokens = sum(row["input_tokens"] + row["output_tokens"] for row in rows)
    unknown = any(row["cost_usd"] is None for row in rows)
    cost = sum(row["cost_usd"] or 0 for row in rows)
    return f"{tokens:,} tokens, ${cost:.4f}" + (" plus calls without a known price" if unknown else "")


def describe_approval(row: dict[str, Any]) -> list[str]:
    """Never shortened: people must see all of what they approve."""
    purpose, _, command = row["summary"].partition(" — ")
    lines = [f"Action:   {row['action']}", f"Agent:    {row['agent']}", f"Purpose:  {purpose}"]
    return [safe(line) for line in ([*lines, f"Command:  {command}"] if command else lines)]


def answer(store: Store, scan_id: str, digest: str, approved: bool, note: str = "") -> bool:
    """False if someone else answered first. An answer is final."""
    saved = store.answer_approval(scan_id, digest, approved, note)
    if saved:
        store.audit(scan_id, "user", "approval.answered", {"digest": digest, "approved": approved, "note": note})
    return saved


class Prompter:
    """Asks in the terminal without blocking the worker, which shares this process."""

    def __init__(self, store: Store, scan_id: str, out: Console) -> None:
        self.store, self.scan_id, self.out = store, scan_id, out
        self.asking: str | None = None
        self.asked_at = 0.0
        self.lines: queue.Queue[tuple[float, str | None]] = queue.Queue()
        self.reading = False

    def _read(self) -> None:
        try:
            line: str | None = input()
        except (EOFError, KeyboardInterrupt, OSError):
            line = None
        self.reading = False
        self.lines.put((time.monotonic(), line))

    def _ask(self, row: dict[str, Any]) -> None:
        self.asking = row["digest"]
        self.out.print("\nApproval needed", style="bold magenta")
        self._question(row)

    def _question(self, row: dict[str, Any]) -> None:
        for line in describe_approval(row):
            self.out.print(line, markup=False, soft_wrap=True)
        self.out.print("Allow this? [y/N] ", markup=False, end="")
        self.asked_at = time.monotonic()
        if not self.reading:  # an earlier read may still be open if that question was answered elsewhere
            self.reading = True
            threading.Thread(target=self._read, name="approval-prompt", daemon=True).start()

    def step(self, pending: list[dict[str, Any]]) -> bool:
        """Advance the conversation. True while a question is on screen."""
        current = next((row for row in pending if row["digest"] == self.asking), None)
        if self.asking and current is None:
            self.out.print("\nAnswered in another terminal.")
            self.asking = None
        if self.asking is None:
            if pending:
                self._ask(pending[0])
            return self.asking is not None
        try:
            at, line = self.lines.get_nowait()
        except queue.Empty:
            return True
        assert current is not None
        if line is None:  # no usable terminal input: leave the question to `shrike answer`
            raise EOFError
        if at - self.asked_at < SETTLE_S:
            self.out.print("Ignored input typed before the question appeared.")
            self._question(current)
            return True
        approved = line.strip().lower() in {"y", "yes"}
        if answer(self.store, self.scan_id, current["digest"], approved):
            self.out.print("Approved." if approved else "Denied.")
        self.asking = None
        return False


class Progress:
    """Shows changes since the last tick. Finished steps are plain lines; a terminal also gets a live footer."""

    def __init__(self, store: Store, scan_id: str, out: Console | None = None, ask: bool | None = None) -> None:
        self.store, self.scan_id = store, scan_id
        self.out = out or console()
        self.started = time.monotonic()
        self.shown: dict[str, str] = {}
        self.announced: set[str] = set()
        self.live: Live | None = None
        ask = (self.out.is_terminal and sys.stdin.isatty()) if ask is None else ask
        self.prompter = Prompter(store, scan_id, self.out) if ask else None

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        if self.live:
            self.live.stop()
            self.live = None

    def tick(self) -> None:
        steps = self.store.steps(self.scan_id)
        for row in steps:
            if self.shown.get(row["name"]) != row["status"]:
                self.shown[row["name"]] = row["status"]
                self._line(row)
        finished = is_finished(self.store, self.scan_id)
        pending = [] if finished else self._questions(steps)
        if self.prompter:
            if pending or self.prompter.asking:
                self.close()
            try:
                if self.prompter.step(pending):
                    return
            except EOFError:
                self.prompter = None
        if not self.prompter:
            self._announce(pending)
        if self.out.is_terminal and not finished:
            self._footer(steps)

    def _questions(self, steps: list[dict[str, Any]]) -> list[dict[str, Any]]:
        waiting = any(row["status"] == "waiting" for row in steps) and not cancel_requested(self.store, self.scan_id)
        return self.store.approvals(self.scan_id, pending_only=True) if waiting else []

    def _line(self, row: dict[str, Any]) -> None:
        status, result = row["status"], row["result"]
        if status == "running" and self.out.is_terminal:
            return  # the footer shows it
        if status == "skipped" and result and result.reason.startswith(CHOSEN):
            return
        text = f"{status:<12} {row['name']:<18}"
        if row["finished"] and result:
            text += f" {duration(seconds_since(row['started'], row['finished'])):>6}  {result.summary}"
            text += f" ({result.reason})" if result.reason else ""
        self.out.print(Text(safe(text), style=COLOURS.get(status, "")), soft_wrap=True)

    def _announce(self, pending: list[dict[str, Any]]) -> None:
        for row in pending:
            if row["digest"] not in self.announced:
                self.announced.add(row["digest"])
                for line in ["Approval needed", *describe_approval(row),
                             f"Answer with: shrike answer approve {row['digest'][:12]}  (or deny)"]:
                    self.out.print(line, markup=False, soft_wrap=True)

    def _footer(self, steps: list[dict[str, Any]]) -> None:
        active = [row for row in steps if row["status"] in {"running", "waiting"}]
        lines = [Text(safe(f"  {row['status']} {row['name']} ({row['agent']} agent) "
                           f"{duration(seconds_since(row['started']))}"), style="cyan") for row in active]
        lines.append(Text(f"  Elapsed {duration(time.monotonic() - self.started)} · {usage(self.store, self.scan_id)}",
                          style="dim"))
        height = max(3, shutil.get_terminal_size().lines - 2)
        if self.live is None:
            self.live = Live(console=self.out, refresh_per_second=4, transient=True)
            self.live.start()
        self.live.update(Group(*lines[-height:]))
