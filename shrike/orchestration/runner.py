"""Runs one step and records what happened. Knows nothing about Temporal, so it is easy to test."""

from __future__ import annotations

import os
import re
import threading
import time
import traceback
from pathlib import Path
from typing import Any

from shrike import catalog
from shrike.catalog import limits, phases_left_out
from shrike.config import Config, ConfigError, is_reference, resolve
from shrike.context import LLMError, LLMUnavailable, StepContext
from shrike.contracts import FindingStatus, Model, ScanPlan, Severity, StepResult, StepStatus
from shrike.gateway import ApprovalRequired, Cancelled, Denied, Gateway, ToolUnavailable
from shrike.llm import build_llm
from shrike.redaction import redact, register_secret
from shrike.store import Store

__all__ = ["limits", "phases_left_out"]  # also used from here by the command line and the feature packages
FINISHED_SCAN = {"completed", "incomplete", "cancelled", "error"}
ALWAYS = {"cleanup", "report"}  # phases that still run after a cancellation
INCOMPLETE = {StepStatus.ERROR.value, StepStatus.BLOCKED.value}
RAN = {StepStatus.PASSED.value, StepStatus.FAILED.value, StepStatus.COMPLETED.value}
LIMITED = 3  # exit code: what ran is fine, but part of what a full answer needs was left out on purpose
WAITING, CANCELLED = "waiting", "cancelled"
CANCEL_REASON = "The scan was cancelled"
HARMLESS = re.compile(r"[a-z]{1,16}|\d{1,6}")  # masking every "production" would only spoil the report
INSTALL_HINTS = {
    "semgrep": "pip install semgrep",
    "gitleaks": "see https://github.com/gitleaks/gitleaks#installing",
    "trivy": "see https://trivy.dev/latest/getting-started/installation/",
    "osv-scanner": "see https://google.github.io/osv-scanner/installation/",
    "docker": "install and start Docker, see https://docs.docker.com/get-docker/",
}


class StepOutcome(Model):
    """All that Temporal ever stores about a step. Details stay in Store."""

    step: str
    status: str  # a StepStatus value, "waiting" or "cancelled"
    digest: str | None = None


class Interrupted(Exception):
    """The worker is going away. Nothing was recorded, so the step runs again on resume."""


def clean(error: BaseException | str, limit: int = 1000) -> str:
    text = error if isinstance(error, str) else f"{type(error).__name__}: {error}"
    return redact(text)[:limit]


def saved_config(store: Store, scan_id: str) -> Config:
    return Config.model_validate_json(store.scan(scan_id)["config"])


def _mask_supplied(store: Store, scan_id: str, config: Config) -> None:
    """Mask what the user supplied from the first step on, also in a new process after a resume.

    A name such as DEMO_LOGIN does not say that its value is a secret, so masking by name would miss it.
    """
    for account in config.accounts:
        if account.password.startswith("${"):
            register_secret(resolve(account.password) or "")
    given = {name: value for name, value in os.environ.items() if name.startswith("SHRIKE_APP_")}
    used = (store.run_dir(scan_id) / "state" / "app_settings.json").is_file()  # before that nothing can contain them
    for name, value in given.items():
        if is_reference(value) and not used:
            continue
        try:
            value = resolve(value) or ""
        except ConfigError:
            continue  # it cannot be read, so the application cannot get it now either
        if not HARMLESS.fullmatch(value) or re.search(r"(?i)pass|pwd|secret|token|key", name):
            register_secret(value)
            for line in value.splitlines():
                register_secret(line)


def build_context(store: Store, scan_id: str, cancel: threading.Event | None = None) -> StepContext:
    scan = store.scan(scan_id)
    target = Path(scan["target"])
    if not target.is_dir():
        raise FileNotFoundError("The scanned project no longer exists")
    config = Config.model_validate_json(scan["config"])
    _mask_supplied(store, scan_id, config)
    gateway = Gateway(scan_id, target, config, store, cancel)
    return StepContext(scan_id=scan_id, target=target, config=config, gateway=gateway, store=store,
                       llm=build_llm(config, gateway, store, scan_id), options=scan["options"], cancel=gateway.cancel)


def step_rows(store: Store, scan_id: str) -> dict[str, dict[str, Any]]:
    return {row["name"]: row for row in store.steps(scan_id)}


def cancel_requested(store: Store, scan_id: str) -> bool:
    return (store.root / "KILL").exists() or (store.run_dir(scan_id) / "CANCEL").exists()


def _saved_plan(store: Store, scan_id: str) -> ScanPlan | None:
    try:
        return store.load_model(scan_id, "plan", ScanPlan)
    except ValueError:
        return None  # an unreadable plan must not reduce coverage


def planned_order(store: Store, scan_id: str, names: list[str]) -> list[str]:
    """`names` in the plan's order. The plan may come from an LLM, so it can neither add a step nor lose one."""
    plan = _saved_plan(store, scan_id)
    wanted = dict.fromkeys(item.name for item in plan.steps) if plan else {}
    return [name for name in wanted if name in names] + [name for name in names if name not in wanted]


def _skip_reason(store: Store, scan_id: str, spec: catalog.StepSpec, config: Config) -> str | None:
    if reason := catalog.exclusion(spec, config.scan):
        return reason
    if not spec.optional:
        return None  # a plan may come from an LLM, so it cannot switch off a mandatory step
    if spec.phase == "provision" and config.scan.stop_after == "provision":
        return None  # the plan sees no later step that needs the application, but starting it is what was asked for
    plan = _saved_plan(store, scan_id)
    for item in plan.steps if plan else []:
        if item.name == spec.name and not item.enabled:
            return item.reason or "Disabled by the assessment plan"
    return None


class StepRun:
    """One attempt at one step. Call it on its own thread; `stop` and `abandon` come from the supervisor."""

    def __init__(self, store: Store, scan_id: str, name: str) -> None:
        self.store, self.scan_id, self.name = store, scan_id, name
        self.spec = catalog.BY_NAME[name]
        self.always = self.spec.phase in ALWAYS
        self.cancel = threading.Event()
        self.why = ""
        self._closed = False
        self._lock = threading.Lock()
        self._started = time.monotonic()
        self._stopped = 0.0

    def stop(self, why: str) -> None:
        """`why` is cancelled, interrupted or timeout. The first reason wins."""
        if not self.why:
            self.why, self._stopped = why, time.monotonic()
        self.cancel.set()

    def stopped_for(self) -> float:
        return time.monotonic() - self._stopped if self.why else 0.0

    def cancelled(self) -> bool:
        return not self.always and (self.why == CANCELLED or cancel_requested(self.store, self.scan_id))

    def abandon(self, result: StepResult) -> StepOutcome:
        """Record a result for a step whose thread will not stop, and ignore anything it returns later."""
        return self._finish(result)

    def _update_scan(self) -> None:
        if self.spec.phase != "report":  # by then the scan already has its final status
            update_status(self.store, self.scan_id)

    def _finish(self, result: StepResult) -> StepOutcome:
        if not result.reason and result.status not in {StepStatus.PASSED, StepStatus.FAILED, StepStatus.COMPLETED}:
            result.reason = "No reason was given"
        with self._lock:
            if self._closed:
                raise Interrupted
            self.store.step_finished(self.scan_id, self.name, self.spec.agent, result)
            self._closed = True
        self.store.audit(self.scan_id, self.spec.agent, "step.finished", {
            "step": self.name, "status": result.status.value, "reason": result.reason,
            "duration_s": round(time.monotonic() - self._started, 1)})
        self._update_scan()
        return StepOutcome(step=self.name, status=result.status.value)

    def _stop_with(self, status: StepStatus, summary: str, reason: str) -> StepOutcome:
        return self._finish(StepResult(status=status, summary=summary, reason=clean(reason)))

    def __call__(self) -> StepOutcome:
        store, spec = self.store, self.spec
        row = step_rows(store, self.scan_id).get(self.name)
        if row and row["finished"]:  # finished before a crash or resume: never repeat the work
            return StepOutcome(step=self.name, status=row["status"])
        if self.cancelled():
            return StepOutcome(step=self.name, status=CANCELLED)
        if reason := _skip_reason(store, self.scan_id, spec, saved_config(store, self.scan_id)):
            return self._stop_with(StepStatus.SKIPPED, f"{spec.title} was not run", reason)

        attempt = row["attempt"] + 1 if row else 1
        store.step_started(self.scan_id, self.name, spec.agent, attempt)
        store.audit(self.scan_id, spec.agent, "step.started", {"step": self.name, "attempt": attempt})
        self._update_scan()
        result: StepResult | None = None
        failure: BaseException | None = None
        try:
            result = spec.execute(build_context(store, self.scan_id, self.cancel))
        except BaseException as error:  # noqa: BLE001 - a step must never take the scan down with it
            failure = error

        # Once told to stop, whatever the step returned may rest on tools that were killed, so discard it.
        if self.why == "interrupted":
            raise Interrupted
        if self.cancelled():
            self._stop_with(StepStatus.SKIPPED, f"{spec.title} was stopped", CANCEL_REASON)
            return StepOutcome(step=self.name, status=CANCELLED)
        if self.why == "timeout":
            return self.timed_out()
        if failure is not None:
            return self._failed(failure)
        if not isinstance(result, StepResult):
            return self._stop_with(StepStatus.ERROR, f"{spec.title} failed", "The step returned no result")
        return self._finish(result)

    def timed_out(self) -> StepOutcome:
        return self._stop_with(StepStatus.ERROR, f"{self.spec.title} timed out",
                               f"Did not finish within {self.spec.timeout_s} seconds")

    def _failed(self, error: BaseException) -> StepOutcome:
        title = self.spec.title
        if isinstance(error, ApprovalRequired):
            action = error.decision.action.value
            if saved_config(self.store, self.scan_id).scan.interactive:
                self.store.step_waiting(self.scan_id, self.name)
                self._update_scan()
                return StepOutcome(step=self.name, status=WAITING, digest=error.decision.request_digest)
            return self._stop_with(StepStatus.BLOCKED, f"{title} needs approval",
                                   f"Needs approval for {action}. Allow it in advance with --approve {action}")
        if isinstance(error, Denied):
            return self._stop_with(StepStatus.BLOCKED, f"{title} was not permitted", str(error))
        if isinstance(error, ToolUnavailable):
            hint = next((text for tool, text in INSTALL_HINTS.items() if tool in str(error).lower()), "")
            return self._stop_with(StepStatus.BLOCKED, f"{title} could not run",
                                   f"{error}. To fix: {hint}" if hint else str(error))
        if isinstance(error, LLMUnavailable):
            return self._stop_with(StepStatus.SKIPPED, f"{title} needs an LLM", str(error))
        if isinstance(error, LLMError):
            return self._stop_with(StepStatus.ERROR, f"{title} got no usable LLM answer", str(error))
        if isinstance(error, Cancelled):
            return self._stop_with(StepStatus.ERROR, f"{title} could not finish", CANCEL_REASON)
        trace = "".join(traceback.format_exception(error))
        self.store.save_text(self.scan_id, f"logs/{self.name}.error.txt", redact(trace))
        return self._stop_with(StepStatus.ERROR, f"{title} failed", clean(error))


# --- whole-scan status ---------------------------------------------------------------------------


def is_finished(store: Store, scan_id: str) -> bool:
    """The final status is set just before the report, which prints it, so the report must exist too."""
    row = step_rows(store, scan_id).get("report")
    return store.scan(scan_id)["status"] in FINISHED_SCAN and bool(row and row["finished"])


_STATUS_LOCK = threading.Lock()


def update_status(store: Store, scan_id: str) -> None:
    with _STATUS_LOCK:  # parallel steps must not overwrite each other with an older view
        waiting = any(row["status"] == WAITING for row in store.steps(scan_id))
        store.set_scan_status(scan_id, WAITING if waiting else "running")


def close_unfinished(store: Store, scan_id: str, reason: str) -> None:
    """After a cancellation the report must say which steps never ran."""
    rows = step_rows(store, scan_id)
    config = saved_config(store, scan_id)
    for spec in catalog.STEPS:
        row = rows.get(spec.name)
        if spec.phase in ALWAYS or (row and row["finished"]):
            continue
        store.step_finished(scan_id, spec.name, spec.agent, StepResult(
            status=StepStatus.SKIPPED, summary=f"{spec.title} was not run",
            reason=catalog.exclusion(spec, config.scan) or reason))


def examines(spec: catalog.StepSpec) -> bool:
    """Whether a step looks at the project itself. Steps after clean-up only work on the results of others."""
    return spec.section != "core" and spec.phase != "verify"


def coverage_problems(store: Store, scan_id: str, ignore: str | None = None) -> list[tuple[str, str]]:
    """(step, reason) for everything in scope that did not run properly. Empty means coverage is complete."""
    rows = step_rows(store, scan_id)
    config = saved_config(store, scan_id)
    problems, assessed = [], False
    ended = store.scan(scan_id)["status"] == "completed"
    for spec in catalog.STEPS:
        if spec.name == ignore or catalog.exclusion(spec, config.scan):
            continue
        row = rows.get(spec.name)
        if row is None and ended:
            continue  # "completed" was only stored because no step was missing then, so this one was added to Shrike later
        if row is None or not row["finished"]:
            problems.append((spec.name, "Did not run"))
        elif row["status"] in INCOMPLETE:
            problems.append((spec.name, row["result"].reason if row["result"] else row["status"]))
        elif examines(spec) and row["status"] in RAN:
            assessed = True
    if not assessed and not problems:
        problems.append(("scan", "No assessment step ran to completion, so nothing was checked"))
    return problems


def unchecked_types(store: Store, scan_id: str) -> list[str]:
    """Types the user asked for although nothing of the kind could be checked, such as desktop for a web server."""
    rows = step_rows(store, scan_id)
    checked = {kind for spec in catalog.STEPS if spec.name in rows and rows[spec.name]["status"] in RAN
               for kind in spec.types}
    return [kind for kind in saved_config(store, scan_id).scan.types if kind not in checked]


def exit_code(store: Store, scan_id: str, fail_on: Severity) -> int:
    status = store.scan(scan_id)["status"]
    if status == "cancelled":
        return 130
    if status != "completed" or coverage_problems(store, scan_id):
        return 1
    if any(finding.severity.rank >= fail_on.rank and finding.status is not FindingStatus.FALSE_POSITIVE
           for finding in store.findings(scan_id)):
        return 2
    left_out = phases_left_out(saved_config(store, scan_id).scan) or unchecked_types(store, scan_id)
    return LIMITED if left_out else 0

