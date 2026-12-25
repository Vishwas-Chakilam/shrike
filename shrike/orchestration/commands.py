"""The commands behind `shrike`. Entry point and exit codes are in `shrike/cli.py`."""

from __future__ import annotations

import asyncio
import errno
import json
import os
import re
import shutil
import sys
from collections.abc import Callable, Coroutine
from datetime import UTC, datetime, timedelta
from difflib import get_close_matches
from enum import StrEnum
from importlib import import_module
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import urlsplit

import typer
import yaml

from shrike import catalog
from shrike.config import Config, ConfigError, ScanConfig, home, load
from shrike.contracts import Action, Decision, FindingStatus, Severity, StepResult, StepStatus
from shrike.gateway import DEFAULT_POLICY, Cancelled, Gateway, GatewayError
from shrike.llm import check_connection
from shrike.orchestration import server, service
from shrike.orchestration.display import (
    Progress,
    answer,
    describe_approval,
    duration,
    markup,
    safe,
    say,
    seconds_since,
    show_table,
    usage,
)
from shrike.orchestration.runner import (
    LIMITED,
    build_context,
    clean,
    coverage_problems,
    examines,
    exit_code,
    is_finished,
    limits,
    phases_left_out,
    saved_config,
    step_rows,
    unchecked_types,
)
from shrike.packages import FEATURES
from shrike.paths import real
from shrike.redaction import redact
from shrike.sandbox import Sandbox
from shrike.spec import TYPES, StepSpec
from shrike.store import Store
from shrike.toolspecs import TOOLS

app = typer.Typer(help="Defensive security and QA assessment for your own projects.", no_args_is_help=True,
                  rich_markup_mode=None, pretty_exceptions_enable=False)
config_app = typer.Typer(help="Change Shrike's own configuration.", no_args_is_help=True, rich_markup_mode=None)
llm_app = typer.Typer(help="Choose the LLM provider, or test it.", rich_markup_mode=None)
app.add_typer(config_app, name="config")
config_app.add_typer(llm_app, name="llm")
for _feature in FEATURES:
    for _name, _place in getattr(_feature.load(), "COMMANDS", {}).items():
        _module, _, _attribute = _place.partition(":")
        app.add_typer(getattr(import_module(_module), _attribute), name=_name)

DOCTOR_SCAN = "0" * 12  # doctor uses the gateway too, under an id no real scan has
DOCKER_BEFORE_PROVISION = {"secrets.history", "ext.mcp"}  # every dynamic step needs Docker too
PHASES = {
    "discover": "Reads the project's files to learn its languages, framework, endpoints and dependencies.",
    "static": "Checks the files without running the project.",
    "plan": "Decides which of the later steps suit this project, and in what order they run.",
    "provision": "Builds the application and starts it in isolated containers. Building needs your approval.",
    "dynamic": "Tests the running application, its programs and its own test suites.",
    "cleanup": "Removes the containers and images this scan made.",
    "verify": "Looks for evidence that confirms or refutes each finding, and compares results.",
    "report": "Writes the reports, including what was not checked.",
}
ENV_NAME = re.compile(r"^[A-Z_][A-Z0-9_]{0,63}$")  # upper case only, so a pasted key is refused


class Mode(StrEnum):
    QUICK = "quick"
    STANDARD = "standard"
    DEEP = "deep"


class LastPhase(StrEnum):
    DISCOVER = "discover"
    STATIC = "static"
    PLAN = "plan"
    PROVISION = "provision"
    DYNAMIC = "dynamic"


class Format(StrEnum):
    PDF = "pdf"
    JSON = "json"
    HTML = "html"
    SARIF = "sarif"
    CSV = "csv"


class Verdict(StrEnum):
    APPROVE = "approve"
    DENY = "deny"


ScanId = Annotated[str | None, typer.Argument(metavar="[SCAN_ID]", help="Scan id or unique prefix. Default: latest")]
AsJson = Annotated[bool, typer.Option("--json", help="Print JSON")]
Output = Annotated[Path | None, typer.Option("--output", help="Also copy the reports to this directory")]
Formats = Annotated[list[Format] | None, typer.Option("--format", help="Report format. Repeatable")]


# --- helpers -------------------------------------------------------------------------------------


def _fail(message: str, code: int = 1) -> typer.Exit:
    lines = [markup(line) for line in redact(message).splitlines()]
    say("[red]Error:[/red] " + "\n".join(lines), error=True)
    return typer.Exit(code)


def pick_scan(store: Store, prefix: str | None, active: bool = False) -> str:
    """Resolve an id prefix, or take the latest scan (the latest unfinished one if `active`)."""
    scans = [row["scan_id"] for row in store.scans()]
    if prefix is None:
        scans = [scan_id for scan_id in scans if not active or not is_finished(store, scan_id)]
        if not scans:
            raise _fail("No unfinished scan" if active else "No scans yet. Start one with: shrike scan PATH")
        return scans[0]
    matches = [scan_id for scan_id in scans if scan_id.startswith(prefix.lower())] if prefix else []
    if len(matches) != 1:
        raise typer.BadParameter("More than one scan matches, use more characters" if matches
                                 else "No scan has that id", param_hint="SCAN_ID")
    return matches[0]


def print_json(value: object) -> None:
    print(json.dumps(value, indent=2, default=str))  # ASCII output, so control characters are escaped


_pick, _print_json = pick_scan, print_json  # old names, until every feature package uses the public ones


def _is_link(path: Path) -> bool:
    return path.is_symlink() or path.is_junction()


def _check_target(raw: str) -> Path:
    target = Path(raw)
    if raw.startswith(("//", "\\\\")) or "://" in raw or not target.is_dir() or _is_link(target):
        raise typer.BadParameter("must be a local directory, not a link, share or URL", param_hint="TARGET")
    return target.resolve()


def _check_output(output: Path | None) -> Path | None:
    if output is None:
        return None
    if _is_link(output) or (output.exists() and not output.is_dir()):
        raise typer.BadParameter("must be a real directory, not a link or file", param_hint="--output")
    return output.absolute()


def _check_url(url: str | None) -> str | None:
    if url is None:
        return None
    try:
        parts = urlsplit(url)
        valid = parts.scheme in {"http", "https"} and bool(parts.hostname) and not parts.username
        _ = parts.port
    except ValueError:
        valid = False
    if not valid:
        raise typer.BadParameter("must be an http or https URL without credentials", param_hint="--target-url")
    return url


def _check_only(items: list[str]) -> list[str]:
    for item in items:
        # A typo would otherwise select nothing, and an empty scan looks like a clean one.
        if not any(spec.section != "core" and (spec.name == item or spec.name.startswith(f"{item}."))
                   for spec in catalog.STEPS):
            names = ", ".join(spec.name for spec in catalog.STEPS if spec.section != "core")
            raise typer.BadParameter(f"{safe(item)!r} is not a check. Choose from: {names}", param_hint="--only")
    return items


def _check_types(items: list[str]) -> list[str]:
    for item in items:
        if item not in TYPES:
            close = get_close_matches(item, TYPES, 1)
            hint = f" Did you mean {close[0]}?" if close else ""
            raise typer.BadParameter(f"{safe(item)!r} is not a scan type.{hint} Choose from: {', '.join(TYPES)}. "
                                     "Explained by: shrike types", param_hint="--type")
        if not any(item in spec.types for spec in catalog.STEPS):
            raise typer.BadParameter(f"no installed check has the type {item!r}. See: shrike types", param_hint="--type")
    return items


def _check_selection(scan: ScanConfig) -> None:
    """Refuse options that leave nothing of something the user asked for. The result would look clean."""
    _check_only(scan.only)
    _check_types(scan.types)
    running = [spec for spec in catalog.STEPS if not catalog.exclusion(spec, scan)]
    idle = [f"--type {item}" for item in scan.types if not any(item in spec.types for spec in running)]
    idle += [f"--only {item}" for item in scan.only
             if not any(spec.name == item or spec.name.startswith(f"{item}.") for spec in running)]
    if idle:
        given = [*(f"--type {item}" for item in scan.types), *(f"--only {item}" for item in scan.only),
                 *([f"--stop-after {scan.stop_after}"] if scan.stop_after else [])]
        raise typer.BadParameter(f"these settings together leave no check for {', '.join(idle)}. "
                                 f"In effect, from the command line or a configuration file: {' '.join(given)}",
                                 param_hint="--type, --only or --stop-after")
    # Reading requirements counts only if asked for: --only never leaves that step out.
    checks = [spec for spec in running if spec.phase in {"static", "dynamic"} and (scan.types or spec.section != "core")]
    if (scan.types or scan.only) and not checks:
        raise typer.BadParameter(f"{', '.join([*scan.types, *scan.only])} only works on the results of other checks. "
                                 "Add at least one of those, such as --type sast", param_hint="--type or --only")


def _check_approve(actions: list[Action]) -> list[Action]:
    for action in actions:
        if DEFAULT_POLICY.get(action) is not Decision.ASK:
            choices = ", ".join(item.value for item, rule in DEFAULT_POLICY.items() if rule is Decision.ASK)
            raise typer.BadParameter(f"{action.value} cannot be approved in advance. Choose from: {choices}",
                                     param_hint="--approve")
    return actions


def _check_kill_switch(store: Store) -> None:
    if (store.root / "KILL").exists():
        raise _fail("The kill switch is on, so nothing may run. Turn it off with: shrike cancel --clear")


def _copy_reports(store: Store, scan_id: str, result: StepResult | None, output: Path) -> list[Path]:
    """Copy what the report step wrote, dropping its top folder. Links are never followed out of the run."""
    base = real(store.run_dir(scan_id))
    if _is_link(output):
        raise OSError("The report directory cannot be a link")
    copied = []
    for name in result.artifacts if result else []:
        source = real(base / name)
        if not source.is_relative_to(base) or not source.is_file():
            continue
        parts = source.relative_to(base).parts
        destination = output.joinpath(*(parts[1:] or parts))
        destination.parent.mkdir(parents=True, exist_ok=True)
        if _is_link(destination):
            raise OSError(f"{destination} is a link")
        shutil.copyfile(source, destination)
        copied.append(destination)
    return copied


# --- running a scan ------------------------------------------------------------------------------


def _run(store: Store, scan_id: str, work: Callable[[Callable[[], None]], Coroutine[Any, Any, str]],
         again: str = "resume") -> None:
    """Drive a scan with live output. Ctrl+C pauses it: Temporal and Store keep everything needed to go on."""
    try:
        with Progress(store, scan_id) as progress:

            async def guarded() -> str:
                try:
                    return await work(progress.tick)
                except asyncio.CancelledError:
                    progress.close()
                    say(f"\nStopping tools. The scan is paused, not cancelled.\n"
                        f"  Continue it: shrike resume {scan_id}\n  Discard it:  shrike cancel {scan_id}")
                    raise

            asyncio.run(guarded())
            progress.tick()
    except KeyboardInterrupt:
        raise typer.Exit(130) from None
    except (server.ServerError, service.ConnectionLost) as error:
        raise _fail(f"{error}\nNothing is lost. Continue with: shrike {again} {scan_id}") from None


def _finish(store: Store, scan_id: str) -> typer.Exit:
    options = store.scan(scan_id)["options"]
    fail_on = Severity(options.get("fail_on") or "high")
    code = _summary(store, scan_id, fail_on)
    if output := options.get("output"):
        row = step_rows(store, scan_id).get("report")
        try:
            copied = _copy_reports(store, scan_id, row["result"] if row else None, Path(output))
        except OSError as error:
            raise _fail(f"Could not copy the reports: {error}") from None
        say(f"Copied {len(copied)} report files to {markup(output)}")
    return typer.Exit(code)


def _summary(store: Store, scan_id: str, fail_on: Severity) -> int:
    scan = store.scan(scan_id)
    findings = [item for item in store.findings(scan_id) if item.status is not FindingStatus.FALSE_POSITIVE]
    counts = ", ".join(f"{sum(item.severity is level for item in findings)} {level.value}" for level in Severity)
    say(f"\nScan {scan_id} {scan['status']}. Findings: {counts}. LLM: {usage(store, scan_id)}")
    config = saved_config(store, scan_id)
    _say_limits(limits(config.scan))
    if scan["status"] != "cancelled":
        for name, reason in coverage_problems(store, scan_id):
            say(f"  Not covered: {markup(name)}. {markup(reason)}")
        for kind in unchecked_types(store, scan_id):
            say(f"  Not checked: {kind}. You asked for this type, but none of its checks ran to completion")
    for row in store.steps(scan_id):
        spec, result = catalog.BY_NAME.get(row["name"]), row["result"]
        if spec is None or result is None or catalog.exclusion(spec, config.scan):
            continue
        if row["status"] in {"skipped", "unsupported"}:
            say(f"  Note: {markup(row['name'])} {row['status']}. {markup(result.reason)}")
        elif count := len(result.coverage_gaps):
            say(f"  Note: {markup(row['name'])} left {count} coverage gap{'s' * (count != 1)}, listed in the report")
    report = step_rows(store, scan_id).get("report")
    if report and report["result"] and report["result"].artifacts:
        say("Reports:")
        for name in report["result"].artifacts:
            say(f"  {markup(store.run_dir(scan_id) / name)}")
    for item in store.audit_log(scan_id):
        if item["event"] == "telemetry.failed":
            say(f"[yellow]Warning:[/yellow] The trace was not exported. "
                f"{markup(json.loads(item['detail'])['reason'])}", error=True)
    code = exit_code(store, scan_id, fail_on)
    if code == 2:
        say(f"At least one finding is {fail_on.value} or above.")
    if code == LIMITED:
        say(f"Nothing that ran found a problem of {fail_on.value} or above, but this is not a full pass, because part of "
            f"what you could expect was not run (exit code {LIMITED}).")
    if phases_left_out(config.scan):
        say("To run every phase, start a new scan with --stop-after dynamic.")
    return code


def _say_limits(lines: list[str]) -> None:
    if lines:
        say(f"[yellow]Limited scan.[/yellow] {markup('. '.join(lines))}. The rest is not checked.")


@app.command()
def scan(
    target: Annotated[str, typer.Argument(help="Local project directory")],
    mode: Annotated[Mode | None, typer.Option(help="How deep to go. Default: standard")] = None,
    brd: Annotated[Path | None, typer.Option(help="Business requirements document to test against")] = None,
    non_interactive: Annotated[bool, typer.Option("--non-interactive", help="Never ask. Whatever needs approval "
                                                  "is reported as blocked. Automatic when CI is set")] = False,
    max_cost: Annotated[float | None, typer.Option(min=0, help="LLM budget in US dollars")] = None,
    only: Annotated[list[str] | None, typer.Option(help="Run only this check or group, such as sast or sca.osv. "
                                                   "Repeatable")] = None,
    types: Annotated[list[str] | None, typer.Option("--type", metavar="TYPE", help="Run only this kind of check, in any "
                                                    "mode, such as sast, sca or dast. Repeatable. With --only, a check "
                                                    "must match both. See: shrike types")] = None,
    stop_after: Annotated[LastPhase | None, typer.Option(help="Last phase to run. Clean-up, verification and the report "
                                                         "always follow. See: shrike phases")] = None,
    approve: Annotated[list[Action] | None, typer.Option(help="Approve an action in advance. Repeatable")] = None,
    offline: Annotated[bool, typer.Option("--offline", help="Scanners, models and telemetry may not leave this computer")] = False,
    target_url: Annotated[str | None, typer.Option(help="Also test this running application. Needs approval")] = None,
    config: Annotated[Path | None, typer.Option(help="Trusted config file, applied last")] = None,
    output: Output = None,
    fail_on: Annotated[Severity, typer.Option(help="Exit with 2 for findings of at least this severity")]
        = Severity.HIGH,
    formats: Formats = None,
) -> None:
    """Assess a project."""
    root = _check_target(target)
    destination = _check_output(output)
    if brd and not brd.is_file():
        raise typer.BadParameter("is not a file", param_hint="--brd")
    if config and not config.is_file():
        raise typer.BadParameter("is not a file", param_hint="--config")
    options = {"brd": str(brd.resolve()) if brd else None, "target_url": _check_url(target_url),
               "output": str(destination) if destination else None, "fail_on": fail_on.value}
    settings, warnings = load(root, config)
    if mode:
        settings.scan.mode = mode.value  # type: ignore[assignment]
    if only or types:  # what is asked for here replaces a selection from a configuration file
        settings.scan.only, settings.scan.types = only or [], list(dict.fromkeys(types or []))
    if stop_after:
        settings.scan.stop_after = stop_after.value  # type: ignore[assignment]
    _check_selection(settings.scan)
    settings.scan.offline = settings.scan.offline or offline
    if non_interactive or os.environ.get("CI", "").lower() in {"1", "true"}:
        settings.scan.interactive = False
    if max_cost is not None:
        settings.llm.max_cost_usd = max_cost
    if formats:
        settings.report.formats = [item.value for item in formats]  # type: ignore[misc]
    settings.security.pre_approved = [*settings.security.pre_approved, *_check_approve(approve or [])]
    settings = Config.model_validate(settings.model_dump())

    store = Store()
    _check_kill_switch(store)
    if brd:
        extract = catalog.BY_NAME.get("brd.extract")  # from a package that may not be installed
        if reason := catalog.exclusion(extract, settings.scan) if extract else "The package for it is not installed":
            warnings.append(f"This scan does not test requirements, so --brd has no effect. Reason: {reason}")
    disabled = [name for name in ("security", "functional", "ui", "nonfunctional") if not getattr(settings.scan, name)]
    if disabled:  # a project's own shrike.yaml can do this, so say it out loud
        warnings.append(f"Configuration turns off these sections: {', '.join(disabled)}")
    for warning in warnings:
        say(f"[yellow]Warning:[/yellow] {markup(warning)}", error=True)
    scan_id = store.create_scan(root, settings.scan.mode, settings.model_dump_json(), options)
    store.audit(scan_id, "user", "scan.created", {"mode": settings.scan.mode, "warnings": warnings, "limits": limits(settings.scan),
                                                  "pre_approved": settings.security.pre_approved})
    say(f"Scan {scan_id}: {markup(root)} ({settings.scan.mode})")
    _say_limits(limits(settings.scan))
    _drive(store, scan_id)


def _drive(store: Store, scan_id: str) -> None:
    _run(store, scan_id, lambda tick: service.drive(store, scan_id, tick))
    raise _finish(store, scan_id)


@app.command()
def resume(scan_id: ScanId = None) -> None:
    """Continue an interrupted scan. Finished steps are not repeated."""
    store = Store()
    chosen = pick_scan(store, scan_id, active=True)
    if is_finished(store, chosen):
        say(f"Scan {chosen} already ended. Start a new one to check the project again.")
        raise _finish(store, chosen)
    _check_kill_switch(store)
    _check_target(store.scan(chosen)["target"])
    if service.worker_alive(store, chosen):
        say("Another terminal is already running this scan. This one will help and show progress.")
    say(f"Resuming scan {chosen}")
    _drive(store, chosen)


@app.command()
def cancel(
    scan_id: ScanId = None,
    everything: Annotated[bool, typer.Option("--all", help="Kill switch: stop every scan and block new ones")] = False,
    clear: Annotated[bool, typer.Option("--clear", help="Turn the kill switch off again")] = False,
) -> None:
    """Stop a scan safely: kill its tools, remove its containers and still write the report."""
    store = Store()
    switch = store.root / "KILL"
    if clear:
        if everything or scan_id:
            raise typer.BadParameter("cannot be combined with other arguments", param_hint="--clear")
        switch.unlink(missing_ok=True)
        say("The kill switch is off.")
        return
    if everything:
        if scan_id:
            raise typer.BadParameter("cannot be combined with SCAN_ID", param_hint="--all")
        switch.touch()  # first, because running tools watch this file
        say("The kill switch is on. New scans are refused until: shrike cancel --clear")
        chosen = [row["scan_id"] for row in store.scans() if not is_finished(store, row["scan_id"])]
        for item in chosen:  # so that clearing the switch cannot bring a stopped scan back to life
            service.request_cancel(store, item)
    else:
        chosen = [pick_scan(store, scan_id, active=True)]
    failed = False
    for item in chosen:
        if is_finished(store, item):
            say(f"Scan {item} already ended.")
            continue
        say(f"Cancelling scan {item}")
        store.audit(item, "user", "scan.cancel_requested", {})
        try:
            _run(store, item, lambda tick, item=item: service.cancel(store, item, tick),  # type: ignore[misc]
                 again="cancel")
            say(f"Scan {item} {store.scan(item)['status']}.")
        except typer.Exit as stopped:
            if stopped.exit_code == 130:
                raise
            failed = True  # its tools have been told to stop; keep going with the other scans
    if failed:
        raise typer.Exit(1)


# --- questions -----------------------------------------------------------------------------------


def _questions(store: Store, scan_id: str | None = None) -> list[dict[str, Any]]:
    chosen = [scan_id] if scan_id else [row["scan_id"] for row in store.scans()]
    return [row for item in chosen if not is_finished(store, item) for row in store.approvals(item, pending_only=True)]


@app.command()
def questions(scan_id: ScanId = None, as_json: AsJson = False) -> None:
    """Show approvals that scans are waiting for."""
    store = Store()
    rows = _questions(store, pick_scan(store, scan_id) if scan_id else None)
    if as_json:
        print_json(rows)
        return
    for row in rows:
        say(f"{row['digest'][:12]}  scan {row['scan_id']}, asked {row['created']}")
        for line in describe_approval(row):
            say(f"  {markup(line)}")
    say("Answer with: shrike answer approve ID, or shrike answer deny ID" if rows else "No pending questions.")


@app.command(name="answer")
def answer_command(
    verdict: Annotated[Verdict, typer.Argument(help="approve or deny")],
    question: Annotated[str | None, typer.Argument(help="Question id or unique prefix. Optional if there is "
                                                   "only one")] = None,
    scan_id: Annotated[str | None, typer.Option("--scan", help="Look only in this scan")] = None,
    note: Annotated[str, typer.Option(help="Reason, kept in the audit log")] = "",
) -> None:
    """Approve or deny one pending request. The answer is final and covers only that exact request."""
    store = Store()
    rows = [row for row in _questions(store, pick_scan(store, scan_id) if scan_id else None)
            if row["digest"].startswith((question or "").lower())]
    if not rows:
        raise _fail("No pending question matches. See: shrike questions")
    if len(rows) > 1:
        raise _fail("More than one question matches. See: shrike questions", 2)
    row, approved = rows[0], verdict is Verdict.APPROVE
    if not answer(store, row["scan_id"], row["digest"], approved, note):
        raise _fail("Someone else has just answered this question")
    for line in describe_approval(row):
        say(markup(line))
    say("Approved." if approved else "Denied.")
    if not asyncio.run(service.notify_answer(store, row["scan_id"], row["digest"], approved)):
        say(f"The answer is saved, but no process is running this scan. Continue it with: "
            f"shrike resume {row['scan_id']}")


# --- inspection ----------------------------------------------------------------------------------


@app.command()
def status(scan_id: ScanId = None, as_json: AsJson = False) -> None:
    """Show a scan's progress."""
    store = Store()
    chosen = pick_scan(store, scan_id)
    row = store.scan(chosen)
    steps = store.steps(chosen)
    ended = is_finished(store, chosen)
    running = service.worker_alive(store, chosen)
    log = store.audit_log(chosen)
    counters = {
        "tool_calls_failed": sum(_tool_failed(item) for item in log if item["event"] == "tool.finished"),
        "policy_violations": sum(item["event"] == "policy.deny" for item in log),
        "step_retries": sum(max(0, step["attempt"] - 1) for step in steps),
        "pending_approvals": 0 if ended else len(store.approvals(chosen, pending_only=True)),
    }
    if as_json:
        print_json({"scan_id": chosen, "target": row["target"], "mode": row["mode"], "status": row["status"],
                     "limits": _saved_limits(row), "worker_running": running, "created": row["created"], "updated": row["updated"],
                     "counters": counters, "steps": [
                         {key: step[key] for key in ("name", "agent", "status", "attempt", "started", "finished")}
                         | {"summary": step["result"].summary if step["result"] else "",
                            "reason": step["result"].reason if step["result"] else ""} for step in steps]})
        return
    elapsed = duration(seconds_since(row["created"], row["updated"] if ended else None))
    say(f"Scan {chosen}: {row['status']}, {row['mode']} mode, {elapsed}, {usage(store, chosen)}")
    say(f"Target: {markup(row['target'])}")
    _say_limits(_saved_limits(row))
    if not ended and not running:
        say(f"No process is running this scan. Continue it with: shrike resume {chosen}")
    show_table(["step", "agent", "status", "time", "summary"], [
        [step["name"], step["agent"], step["status"],
         duration(seconds_since(step["started"], step["finished"])) if step["finished"] or running else "-",
         f"{step['result'].summary}{'. ' + step['result'].reason if step['result'].reason else ''}"
         if step["result"] else ""] for step in steps])
    say(", ".join(f"{name.replace('_', ' ')}: {count}" for name, count in counters.items()))


def _tool_failed(item: dict[str, Any]) -> bool:
    """Scanners exit with 1 or more when they find something, so count only calls that did not finish."""
    detail = json.loads(item["detail"]) if item["detail"].startswith("{") else {}
    return bool(detail.get("timed_out") or detail.get("truncated") or detail.get("cancelled"))


@app.command()
def findings(
    scan_id: ScanId = None,
    severity: Annotated[Severity, typer.Option(help="Lowest severity to show")] = Severity.INFO,
    state: Annotated[FindingStatus | None, typer.Option("--status", help="Show only this status")] = None,
    as_json: AsJson = False,
) -> None:
    """List the issues a scan found."""
    store = Store()
    rows = [item for item in store.findings(pick_scan(store, scan_id))
            if item.severity.rank >= severity.rank and state in (None, item.status)]
    if as_json:
        print_json([item.model_dump(mode="json") for item in rows])
        return
    if not rows:
        say("No findings match.")
        return
    show_table(["id", "severity", "status", "category", "location", "title"], [
        [item.finding_id, item.severity.value, item.status.value, item.category,
         (f"{item.file}:{item.line}" if item.line else item.file) or item.url or item.package or "", item.title]
        for item in rows])


@app.command()
def report(scan_id: ScanId = None, output: Output = None, formats: Formats = None) -> None:
    """Write a scan's reports again, for example in another format."""
    store = Store()
    chosen = pick_scan(store, scan_id)
    destination = _check_output(output)
    if not is_finished(store, chosen):
        say("[yellow]Warning:[/yellow] This scan has not ended, so the report is partial.", error=True)
    try:
        context = build_context(store, chosen)
        if formats:
            context.config.report.formats = [item.value for item in formats]  # type: ignore[misc]
        result = catalog.BY_NAME["report"].execute(context)
        if result.status is not StepStatus.COMPLETED and result.status is not StepStatus.PASSED:
            raise _fail(f"{result.summary}. {result.reason}")
        copied = _copy_reports(store, chosen, result, destination) if destination else []
    except (OSError, ValueError, GatewayError) as error:
        raise _fail(clean(error)) from None
    for path in copied or [store.run_dir(chosen) / name for name in result.artifacts]:
        say(markup(path))


def _saved_limits(row: dict[str, Any]) -> list[str]:
    try:
        return limits(Config.model_validate_json(row["config"]).scan)
    except ValueError:  # written by another version of Shrike: one old scan must not hide the others
        return ["The saved settings could not be read"]


@app.command()
def history(as_json: AsJson = False) -> None:
    """List previous scans."""
    store = Store()
    rows = [{key: row[key] for key in ("scan_id", "status", "mode", "created", "target")}
            | {"limits": _saved_limits(row), "findings": len(store.findings(row["scan_id"]))} for row in store.scans()]
    if as_json:
        print_json(rows)
    elif rows:
        show_table(["scan", "status", "mode", "scope", "started", "findings", "target"], [
            [row["scan_id"], row["status"], row["mode"], "limited" if row["limits"] else "-", row["created"],
             row["findings"], row["target"]]
            for row in rows])
    else:
        say("No scans yet.")


@app.command()
def delete(
    scan_ids: Annotated[list[str] | None, typer.Argument(metavar="[SCAN_ID]...", help="Scan ids or prefixes")] = None,
    older_than: Annotated[int | None, typer.Option("--older-than", min=0, metavar="DAYS",
                                                   help="Every ended scan that started more than DAYS days ago")] = None,
    yes: Annotated[bool, typer.Option("--yes", help="Do not ask. Needed when there is no terminal")] = False,
) -> None:
    """Delete ended scans for good, with their evidence, logs and reports."""
    store = Store()
    if bool(scan_ids) == (older_than is not None):
        raise typer.BadParameter("give either scan ids or --older-than DAYS", param_hint="SCAN_ID")
    if scan_ids:
        chosen = list(dict.fromkeys(pick_scan(store, prefix) for prefix in scan_ids))
        if running := [item for item in chosen if not is_finished(store, item)]:
            raise _fail(f"Not ended yet: {', '.join(running)}. Use `shrike cancel` first")
    else:
        try:
            limit = datetime.now(UTC) - timedelta(days=older_than or 0)
        except OverflowError:
            raise typer.BadParameter("is too large", param_hint="--older-than") from None
        chosen = [row["scan_id"] for row in store.scans()
                  if datetime.fromisoformat(row["created"]) < limit and is_finished(store, row["scan_id"])]
    if not chosen:
        say("No scans to delete.")
        return
    for item in chosen:
        row = store.scan(item)
        say(markup(f"{item}  {row['created']}  {row['target']}"))
    if not yes:
        if not sys.stdin.isatty():
            raise _fail("Nothing was deleted. Add --yes to delete without being asked")
        if not typer.confirm(f"Delete {len(chosen)} scans for good?"):
            say("Nothing was deleted.")
            return
    failed = []
    for item in chosen:
        try:
            store.delete_scan(item)
        except OSError as error:
            failed.append(f"{item}: {clean(error)}")
    say(f"Deleted {len(chosen) - len(failed)} scans.")
    if failed:
        raise _fail("Not deleted, try again:\n" + "\n".join(failed))


@app.command()
def audit(scan_id: ScanId = None, as_json: AsJson = False) -> None:
    """Show every policy decision, tool run and answer."""
    store = Store()
    rows = store.audit_log(pick_scan(store, scan_id))
    if as_json:
        print_json(rows)
        return
    show_table(["time", "agent", "event", "detail"], [
        [row["at"], row["agent"], row["event"], row["detail"]] for row in rows])


# --- what a scan consists of ---------------------------------------------------------------------


def _uses_docker(spec: StepSpec) -> bool:
    return spec.phase in {"provision", "dynamic"} or spec.name in DOCKER_BEFORE_PROVISION


@app.command(name="types")
def types_command(as_json: AsJson = False) -> None:
    """Show the scan types for `scan --type`, the steps each one runs and whether it needs Docker."""
    rows: list[dict[str, Any]] = []
    for name, description in TYPES.items():
        steps = [spec for spec in catalog.STEPS if name in spec.types]
        rows.append({"type": name, "description": description, "steps": [spec.name for spec in steps],
                     "docker_steps": [spec.name for spec in steps if _uses_docker(spec)],
                     "starts_application": any(spec.needs_app for spec in steps),
                     "needs_other_types": bool(steps) and not any(examines(spec) for spec in steps)})
    if as_json:
        print_json(rows)
        return
    show_table(["type", "looks at", "steps", "docker"], [
        [row["type"], row["description"], ", ".join(row["steps"]) or "none installed, so it cannot be used",
         "no" if not row["docker_steps"] else "yes" if row["docker_steps"] == row["steps"]
         else f"only for {', '.join(row['docker_steps'])}"] for row in rows])
    apps = [row["type"] for row in rows if row["starts_application"]]
    say(f"\nThese types may first start the application in containers (env.provision): {', '.join(apps)}.")
    if extra := [row["type"] for row in rows if row["needs_other_types"]]:
        say(f"These types test nothing by themselves, so combine them with others: {', '.join(extra)}.")
    say("Every scan also reads the project, removes its containers, verifies findings and writes a report.\n"
        "Example: shrike scan PATH --type sast --type sca")


@app.command()
def phases(as_json: AsJson = False) -> None:
    """Show the phases of a scan in order, with their steps."""
    rows = [{"phase": phase, "description": PHASES[phase],
             "steps": [{"name": spec.name, "title": spec.title, "types": sorted(spec.types),
                        "installed": spec.absent is None,
                        "modes": [mode.value for mode in Mode if mode.value in spec.modes]}
                       for spec in catalog.STEPS if spec.phase == phase]} for phase in catalog.PHASES]
    if as_json:
        print_json(rows)
        return
    width = max(len(spec.name) for spec in catalog.STEPS)
    for number, phase in enumerate(catalog.PHASES, 1):
        say(f"{number}. [bold]{phase}[/bold]: {PHASES[phase]}")
        for spec in catalog.STEPS:
            if spec.phase == phase:
                modes = [mode.value for mode in Mode if mode.value in spec.modes]
                note = "" if len(modes) == len(Mode) else f" ({' and '.join(modes)} mode)"
                note += " (not installed)" if spec.absent else ""
                say(f"     {spec.name:<{width}}  {markup(spec.title)}{note}")
    say("\nSteps without a mode run in every mode. Steps that do not suit the project are skipped, with a reason.\n"
        "To go phase by phase: shrike scan PATH --stop-after static\n"
        "Clean-up, verification and the report always follow, whichever phase is the last.")


# --- set-up --------------------------------------------------------------------------------------


def _user_config() -> Path:
    return home() / "shrike.yaml"


def _write_private(path: Path, data: dict[str, Any]) -> None:
    """Replace atomically, readable by its owner only."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    try:
        with os.fdopen(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w",
                       encoding="utf-8") as stream:
            yaml.safe_dump(data, stream, sort_keys=False)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


@app.command()
def init(project: Annotated[Path | None, typer.Option(help="Also add a starter shrike.yaml to this project")] = None,
         ) -> None:
    """Create Shrike's home directory and configuration. Existing files are kept."""
    Store()
    defaults = Config().model_dump(mode="json")
    del defaults["project"]
    wanted = [(_user_config(), defaults)]
    if project:
        root = _check_target(str(project))
        wanted.append((root / "shrike.yaml", {"project": {"name": root.name}, "scan": {"mode": "standard"},
                                              "report": {"formats": defaults["report"]["formats"]}}))
    for path, data in wanted:
        if path.exists() or path.is_symlink():
            say(f"Kept {markup(path)}")
        else:
            _write_private(path, data)
            say(f"Created {markup(path)}")
    say("Next: shrike doctor, then shrike config llm (optional), then shrike scan PATH")


@app.command()
def doctor() -> None:
    """Check that everything a scan needs is installed and running."""
    store = Store()
    settings, _ = load()
    rows: list[tuple[str, bool, bool, str]] = []  # name, ok, required, detail

    executable = server.find_program("temporal")
    host, port = server.split_address(settings.temporal.address)
    up = server.listening(host, port)
    detail = f"server running at {settings.temporal.address}" if up else (
        f"{executable}, starts on demand" if executable else f"not installed, see {server.INSTALL}")
    rows.append(("temporal", up or bool(executable and server.is_loopback(host)), True, detail))
    gateway = Gateway(DOCTOR_SCAN, store.root, settings, store)
    try:
        rows.append(("docker", True, False, f"running, version {Sandbox(gateway, 'environment').check()}"))
    except Cancelled:
        rows.append(("docker", False, False, "not checked while the kill switch is on"))
    except GatewayError as error:
        rows.append(("docker", False, False, f"{error}. Standard and deep scans need it to run the application"))
    for tool in TOOLS:
        path = server.find_program(tool)
        rows.append((tool, bool(path), False, path or "not installed, so its checks will be blocked"))
    if (store.root / "KILL").exists():
        rows.append(("kill switch", False, True, "on. Turn it off with: shrike cancel --clear"))
    names = [value[2:-1] for value in (settings.llm.base_url, settings.llm.model) if value.startswith("${")]
    missing = [name for name in names if not os.environ.get(name)]
    rows.append(("llm", not missing, False, f"{', '.join(missing)} not set. AI-assisted steps will be skipped"
                 if missing else "configured. Test it with: shrike config llm test"))
    rows.append(("home", True, True, str(store.root)))
    show_table(["check", "result", "detail"], [
        [name, "ok" if ok else "missing" if required else "warning", detail] for name, ok, required, detail in rows])
    if any(required and not ok for _, ok, required, _ in rows):
        raise typer.Exit(1)


def _env_reference(name: str, option: str) -> str:
    if not ENV_NAME.match(name):  # the value may be a pasted key, so never repeat it
        raise typer.BadParameter("must be the NAME of an environment variable in capitals, not its value",
                                 param_hint=option)
    return f"${{{name}}}"


@llm_app.callback(invoke_without_command=True)
def config_llm(
    context: typer.Context,
    base_url_env: Annotated[str, typer.Option(help="Variable holding the provider's base URL")] = "LLM_BASE_URL",
    api_key_env: Annotated[str, typer.Option(help="Variable holding the API key")] = "LLM_API_KEY",
    model_env: Annotated[str, typer.Option(help="Variable holding the model name")] = "LLM_MODEL",
    input_price: Annotated[float | None, typer.Option(min=0, help="US dollars per million input tokens")] = None,
    output_price: Annotated[float | None, typer.Option(min=0, help="US dollars per million output tokens")] = None,
    max_cost: Annotated[float | None, typer.Option(min=0, help="Default budget per scan in US dollars")] = None,
) -> None:
    """Point Shrike at environment variables that hold the provider's settings. Keys are never stored."""
    if context.invoked_subcommand:
        return
    changes: dict[str, Any] = {
        "base_url": _env_reference(base_url_env, "--base-url-env"),
        "api_key": _env_reference(api_key_env, "--api-key-env"),
        "model": _env_reference(model_env, "--model-env")}
    changes |= {key: value for key, value in (("input_price_per_million", input_price),
                                              ("output_price_per_million", output_price),
                                              ("max_cost_usd", max_cost)) if value is not None}
    load()  # refuse to rewrite a file that is already broken
    path = _user_config()
    data = (yaml.safe_load(path.read_text(encoding="utf-8")) or {}) if path.is_file() else {}
    data["llm"] = {**(data.get("llm") or {}), **changes}
    Config.model_validate(data)
    _write_private(path, data)
    say(f"Saved {markup(path)}")
    for name in (base_url_env, api_key_env, model_env):
        say(f"  {name} is {'set' if os.environ.get(name) else 'not set yet'}")
    say("Then check it with: shrike config llm test")


@llm_app.command("test")
def config_llm_test() -> None:
    """Send one small request to the configured provider."""
    settings, _ = load()
    result = check_connection(settings)
    say(f"{'[green]OK[/green]' if result.ok else '[red]Failed[/red]'}: {markup(redact(result.detail))}")
    if result.endpoint:
        latency = f", {result.latency_s:.1f}s" if result.latency_s is not None else ""
        say(f"  {markup(result.model)} at {markup(result.endpoint)}{latency}")
    for warning in result.warnings:
        say(f"[yellow]Warning:[/yellow] {markup(warning)}")
    if not result.ok:
        raise typer.Exit(1)


# --- entry point ---------------------------------------------------------------------------------


def _show_version(wanted: bool) -> None:
    if wanted:
        try:
            say(f"shrike {version('shrike')}")
        except PackageNotFoundError:
            say("shrike, running from source")
        raise typer.Exit


@app.callback()
def root(show: Annotated[bool, typer.Option("--version", callback=_show_version, is_eager=True,
                                            help="Show the version and exit")] = False) -> None:
    """Defensive security and QA assessment for your own projects."""


def run(arguments: list[str]) -> int:
    try:
        app(args=arguments, prog_name="shrike")
    except SystemExit as error:
        return error.code if isinstance(error.code, int) else int(error.code is not None)
    except KeyboardInterrupt:
        return 130
    except ConfigError as error:
        say(f"[red]Error:[/red] {markup(redact(str(error)))}", error=True)
        return 2
    except OSError as error:
        # `shrike audit | head` closes our output early. Windows reports that as EINVAL.
        if error.errno in {errno.EPIPE, errno.EINVAL} and error.filename is None:
            with open(os.devnull, "w") as sink:
                os.dup2(sink.fileno(), sys.stdout.fileno())
        else:
            say(f"[red]Error:[/red] {markup(clean(error))}", error=True)
        return 1
    return 0
