"""Runs Trivy on the dependency files of a project and reads its report. Trivy never executes project code here."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from shrike.context import StepContext
from shrike.contracts import StepResult, StepStatus, ToolRequest
from shrike.discovery.files import clean, is_link, read_regular
from shrike.paths import is_remote, real
from shrike.redaction import redact
from shrike_supply.project import INSTALLED, Project

MAX_REPORT = 100 * 1024 * 1024
TIMEOUT_S = 600


class ToolFailure(Exception):
    """Trivy crashed, timed out or gave unusable output. The step must finish as ERROR."""


def run_trivy(ctx: StepContext, step: str, options: list[str], purpose: str) -> dict[str, Any]:
    # An empty ignore file of our own keeps Trivy from using the project's.
    ctx.store.save_text(ctx.scan_id, f"scanners/{step}.trivyignore", "")
    folder = real(ctx.run_dir / "scanners")
    raw = folder / f"{step}.raw.json"
    raw.unlink(missing_ok=True)  # a report left by an earlier attempt must never be taken for this one
    request = ToolRequest(agent="supply", tool="trivy", purpose=purpose, timeout_s=TIMEOUT_S, args=[
        "fs", *options, "--config", "", "--ignorefile", str(folder / f"{step}.trivyignore"), "--include-dev-deps",
        # Without --offline-scan Trivy fetches from Maven repositories that the project's pom.xml names.
        "--offline-scan", "--skip-db-update", "--skip-java-db-update", "--skip-version-check", "--disable-telemetry",
        # Packages installed in a virtual environment can carry requirement files of their own.
        "--skip-dirs", "**/site-packages", "--timeout", "9m", "--output", str(raw), str(ctx.target)])
    try:
        outcome = ctx.gateway.run(request)
        if outcome.timed_out:
            raise ToolFailure(f"Trivy did not finish within {TIMEOUT_S} seconds")
        if outcome.truncated:
            raise ToolFailure("Trivy produced too much output and was stopped")
        if outcome.exit_code:
            log = " ".join(Path(outcome.stderr_path).read_bytes()[-2000:].decode("utf-8", "replace").split())
            raise ToolFailure(f"Trivy failed with exit code {outcome.exit_code}: {redact(log)[-400:] or 'no message'}")
        try:
            # Redacted before anything else sees it: a lockfile can hold download addresses with passwords.
            data = json.loads(redact(read_regular(raw, MAX_REPORT).decode("utf-8")))
        except (OSError, ValueError, RecursionError) as error:
            raise ToolFailure(f"Trivy's report is missing, too large or not valid JSON ({type(error).__name__})") from error
    finally:
        raw.unlink(missing_ok=True)
    if not isinstance(data, dict):
        raise ToolFailure("Trivy's report has an unexpected shape")
    return data


def in_project(ctx: StepContext, reported: str) -> str | None:
    """A dependency file as named by Trivy, relative to the project. None if it belongs to an installed package."""
    path = Path(reported)
    if is_remote(reported) or path.is_absolute() or ".." in path.parts or set(path.parts) & set(INSTALLED):
        return None
    return None if is_link(ctx.target / path) else path.as_posix()


def failure(title: str, reason: str, gaps: list[str]) -> StepResult:
    return StepResult(status=StepStatus.ERROR, summary=f"{title} did not complete", reason=reason, coverage_gaps=gaps)


def nothing_read(title: str, project: Project, read: set[str], gaps: list[str]) -> StepResult:
    """The right result when no package was found at all. It is never a clean one."""
    unread = [name for name in project.readable if name not in read]
    if unread:
        return failure(title, f"Trivy read no packages from: {clean(', '.join(unread[:5]))}", gaps)
    if project.unlocked:
        return StepResult(status=StepStatus.UNSUPPORTED, summary=f"{title}: exact dependency versions are needed",
                          reason="Dependencies are declared but there is no lockfile, so their versions are unknown",
                          coverage_gaps=gaps)
    if other := [name for name in project.locks if name not in read]:
        return StepResult(status=StepStatus.UNSUPPORTED, summary=f"{title}: no supported dependency files",
                          reason=f"Trivy cannot read {clean(', '.join(other[:5]))}", coverage_gaps=gaps)
    return StepResult(status=StepStatus.SKIPPED, summary=f"{title}: nothing to list", coverage_gaps=gaps,
                      reason="The dependency files name no dependencies" if read else "No dependency files were found")
