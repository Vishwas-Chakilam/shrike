"""API robustness: unusual but harmless input, only ever sent to the copy of the application that Shrike started."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from shrike import target as t
from shrike.catalog import BY_NAME, exclusion
from shrike.context import StepContext
from shrike.contracts import (
    CaseStatus,
    Confidence,
    Evidence,
    Finding,
    FindingKind,
    FindingStatus,
    Model,
    ScanPlan,
    Severity,
    StepResult,
    StepStatus,
    TestCase,
    fingerprint_of,
)
from shrike.packages import CORE
from shrike.redaction import redact
from shrike.sandbox import Sandbox, tail
from shrike_quality.sidecar.fuzz import KINDS

NAME = "quality.robustness"
SIDECAR = Path(__file__).resolve().parent / "sidecar" / "fuzz.py"
SEED = 20240101
LIMITS = {"requests": 3000, "per_second": 25, "seconds": 480, "timeout_s": 10}
ALIVE_S = 30
MAX_SPEC = 5 * 1024 * 1024
MAX_NODES = 500_000
SHOWN = 15
PROBLEMS = {
    "server-error": (Severity.MEDIUM, "fails with a server error", ["CWE-755"],
                     "An unhandled error makes the API unreliable and can disclose internals.",
                     "Check this input before it is used, and answer with a 4xx status and a clear message."),
    "no-answer": (Severity.MEDIUM, "closes the connection without an answer", ["CWE-755"],
                  "Clients cannot tell what went wrong, and a worker may have crashed.",
                  "Look for a crash in the application's log, and answer with a 4xx status instead."),
    "hang": (Severity.MEDIUM, "does not answer in time", ["CWE-400"],
             "A few such requests can keep every worker of the application busy.",
             "Limit the size of this input and the time spent on one request."),
    "invalid-json": (Severity.LOW, "answers with invalid JSON", [], "Clients cannot read the answer.",
                     "Build the answer with a JSON library, and replace values such as NaN that JSON does not have."),
    "contradiction": (Severity.LOW, "answers differently than its description says", [],
                      "Clients built from the description can fail.", "Align the implementation and the OpenAPI file."),
}


class Failure(Model):
    problem: str
    kind: str
    status: int
    detail: str
    input: str
    also: list[str]
    worked: str
    reported: bool
    exchange: str


class Unrepeated(Model):
    kind: str
    detail: str
    input: str


class Tested(Model):
    method: str
    path: str
    note: str
    counts: dict[str, dict[str, int]]
    failures: list[Failure]
    unrepeated: list[Unrepeated]
    accepted: int
    refused: list[int]
    unjudged: int

    @property
    def name(self) -> str:
        return f"{self.method} {self.path}"


class Output(Model):
    reachable: bool
    alive_after: bool = False
    source: str = ""
    operations: int = 0
    results: list[Tested] = []
    skipped: list[str] = []
    not_reached: list[str] = []
    broken: list[str] = []
    requests: int = 0
    last: list[str] = []


def run(ctx: StepContext) -> StepResult:
    if ctx.options.get("target_url"):  # checked here too, because --only skips the plan's own check
        return StepResult(status=StepStatus.SKIPPED, summary="No unusual input was sent",
                          reason="This check runs only against Shrike's own copy of the application, never --target-url")
    target = t.find_target(ctx)
    if isinstance(target, StepResult):
        return target
    gaps: list[str] = []
    spec, spec_file = _description(ctx, gaps)
    app = ctx.app()
    output = _send(ctx, target, {
        "openapi": spec, "openapi_file": spec_file, "seed": SEED, "limits": LIMITS, "alive_s": ALIVE_S,
        "health": app and app.health_path or "/", "contract_runs": _runs(ctx, "api.contract")})
    if isinstance(output, StepResult):
        output.coverage_gaps = gaps
        return output
    if not output.reachable:
        return t.unreachable(target, "no answer before the first request")
    return _report(ctx, target, output, gaps)


def _runs(ctx: StepContext, name: str) -> bool:
    """Whether another step is part of this scan. It may run at the same time, so its results cannot be read yet."""
    plan = ctx.load("plan", ScanPlan)
    left_out = any(step.name == name and not step.enabled for step in plan.steps) if plan else False
    return name in BY_NAME and not left_out and not exclusion(BY_NAME[name], ctx.config.scan)


def _description(ctx: StepContext, gaps: list[str]) -> tuple[dict[str, Any] | None, str]:
    """The project's OpenAPI file, as data: neither its servers nor references to other files are followed."""
    for name in ctx.manifest().openapi_files:
        path = ctx.target / name
        if not t.inside(path, ctx.target) or not path.is_file():
            continue
        try:
            if path.stat().st_size > MAX_SPEC:
                gaps.append(f"{name} is larger than 5 MiB and was not used")
                continue
            text = path.read_text(encoding="utf-8")
            data = json.loads(text) if name.endswith(".json") else yaml.safe_load(text)
            if not isinstance(data, dict) or not isinstance(data.get("paths"), dict):
                gaps.append(f"{name} has no paths, so it was not used")
                continue
            _check_size(data)
            return json.loads(json.dumps(data, default=str)), name  # dates and numeric keys become plain JSON
        except (OSError, ValueError, TypeError, RecursionError, yaml.YAMLError) as error:
            gaps.append(f"{name} could not be used: {redact(str(error)).splitlines()[0][:200]}")
    return None, ""


def _check_size(data: Any) -> None:
    """A few YAML aliases can stand for billions of values, or for a value that contains itself."""
    pending, count = [data], 0
    while pending:
        value = pending.pop()
        count += 1
        if count > MAX_NODES:
            raise ValueError("it is too large once its aliases are expanded")
        pending.extend(value.values() if isinstance(value, dict) else value if isinstance(value, list) else ())


def _send(ctx: StepContext, target: t.Target, spec: dict[str, Any]) -> Output | StepResult:
    sandbox = Sandbox(ctx.gateway, "quality")
    if blocked := t.tool_image(ctx, sandbox, t.PROBE_IMAGE):
        return blocked
    folder = t.output_dir(ctx, "robustness")
    (folder / "input.json").write_text(json.dumps(spec), encoding="utf-8")
    seconds = LIMITS["seconds"] + 2 * ALIVE_S + 120  # the script stops by itself long before this
    outcome = sandbox.run(
        "robustness", t.PROBE_IMAGE,
        ["python", "-B", "/shrike/fuzz.py", "--input", "/work/input.json", "--base", target.base_url,
         "--host", target.host_header],
        "Send unusual input to the sandboxed application", network="app", timeout_s=seconds, read_only=True,
        user="65534:65534", mounts=[
            (SIDECAR, "/shrike/fuzz.py", True), (CORE / "sidecar" / "probe.py", "/shrike/probe.py", True),
            (CORE / "redaction.py", "/shrike/redaction.py", True), (folder, "/work", True)])
    if outcome.timed_out or outcome.truncated or outcome.exit_code:
        why = "did not end in time" if outcome.timed_out else f"ended with exit code {outcome.exit_code}"
        return StepResult(status=StepStatus.ERROR, summary="The robustness test did not finish",
                          reason=f"The test container {why}. {redact(tail(outcome.stderr_path, 800)).strip()}".strip())
    try:
        return Output.model_validate_json(Path(outcome.stdout_path).read_bytes())
    except ValidationError:
        return StepResult(status=StepStatus.ERROR, summary="The robustness test did not finish",
                          reason="The test container returned output that could not be read")


def _report(ctx: StepContext, target: t.Target, output: Output, gaps: list[str]) -> StepResult:
    if output.alive_after and not output.results and not output.broken and not output.not_reached:
        reason = "Every described operation may change or remove data" if output.skipped \
            else "There is no OpenAPI description that says which input the API expects"
        return StepResult(status=StepStatus.SKIPPED, summary="No unusual input was sent", reason=reason, coverage_gaps=gaps)
    cases: list[TestCase] = []
    findings: list[Finding] = []
    for tested in output.results:
        for kind in dict.fromkeys(failure.kind for failure in tested.failures):
            case = _case(tested, kind, CaseStatus.FAILED, "")
            for failure in (item for item in tested.failures if item.kind == kind):
                wrong_answer = failure.problem in {"invalid-json", "contradiction"}
                identity = fingerprint_of(NAME, failure.problem, tested.method, tested.path,
                                          failure.status if wrong_answer else kind)
                proof = ctx.evidence("http", f"{case.title}: {failure.detail}"[:300], f"robustness/{identity[:16]}.txt",
                                     failure.exchange + ("\n\nFailed as well, sent once each:\n" + "\n".join(failure.also)
                                                         if failure.also else ""))
                detail = redact(f"{failure.detail}. Smallest input that fails: {failure.input}"
                                + (f". Still works: {failure.worked}" if failure.worked else "")
                                + (f". Failed as well: {'; '.join(failure.also)}" if failure.also else ""))
                if failure.reported:
                    detail += ". The api.contract step also tests this kind of input, so this is not a second finding"
                else:
                    findings.append(_finding(tested, failure, identity, detail, proof, target))
                case.detail = f"{case.detail}; {detail}".removeprefix("; ")
                case.evidence.append(proof)
            cases.append(case)
        cases += _other_cases(tested)
    gaps += _gaps(output)
    failed = sum(case.status is CaseStatus.FAILED for case in cases)
    metrics = {"requests": output.requests, "seed": SEED, "operations": output.operations, "openapi": output.source,
               "tested": len(output.results), "failed": failed}
    summary = f"{output.requests} requests to {len(output.results)} of {output.operations} operations, {failed} failures"
    if not output.alive_after:
        text = "The application stopped answering. Last requests, oldest first:\n" + "\n".join(output.last)
        proof = ctx.evidence("http", "The last requests before the application stopped answering",
                             "robustness/stopped.txt", text)
        last = redact(output.last[-1]) if output.last else "nothing"
        cases.append(TestCase(case_id="ROB-alive", title="The application survives unusual input", category="fuzz",
                              status=CaseStatus.FAILED, detail=f"Last request: {last}", evidence=[proof]))
        return StepResult(status=StepStatus.ERROR, summary=f"The application stopped answering. {summary}", cases=cases,
                          findings=findings, coverage_gaps=gaps, metrics=metrics,
                          reason=f"No answer for {ALIVE_S} seconds. The last request was {last}")
    status, reason = StepStatus.FAILED if failed else StepStatus.PASSED, ""
    judged = [case for case in cases if case.status in {CaseStatus.PASSED, CaseStatus.FAILED}]
    if not output.results:
        status, reason = StepStatus.ERROR, "None of the described operations could be tested"
    elif not judged:
        status, reason = StepStatus.BLOCKED, ("The API answered 401 or 403 to every operation, and this check does not "
                                              "sign in, so nothing could be judged")
    return StepResult(status=status, reason=reason, summary=summary, findings=findings, cases=cases, coverage_gaps=gaps,
                      metrics=metrics)


def _case(tested: Tested, kind: str, status: CaseStatus, detail: str) -> TestCase:
    """The id stays the same from scan to scan, so that scans can be compared."""
    return TestCase(case_id=f"ROB-{fingerprint_of(tested.method, tested.path, kind)[:10]}", category="fuzz",
                    title=f"{tested.name} with {KINDS[kind]}", status=status, detail=detail, evidence=[])


def _other_cases(tested: Tested) -> list[TestCase]:
    """One case for each kind of input that did not fail."""
    cases = []
    failed = {item.kind for item in tested.failures}
    doubtful = {item.kind: item for item in tested.unrepeated}
    for kind, counts in tested.counts.items():
        if kind in failed:
            continue
        status = CaseStatus.PASSED
        detail = f"Inputs sent: {sum(counts.values())}. Answers: " + ", ".join(
            f"{code} ({count})" for code, count in sorted(counts.items()))
        if set(counts) <= {"401", "403", "429"}:
            status = CaseStatus.BLOCKED
        elif kind in doubtful:
            status = CaseStatus.PARTIAL
            detail = redact(f"Failed once and then worked: {doubtful[kind].detail}. Input: {doubtful[kind].input}")
        elif any(code == "none" or code.startswith("5") for code in counts):
            status = CaseStatus.PARTIAL
            detail += ". Failures that a simpler input also causes are listed under that input"
        cases.append(_case(tested, kind, status, detail))
    return cases


def _finding(tested: Tested, failure: Failure, identity: str, detail: str, proof: Evidence, target: t.Target) -> Finding:
    severity, title, cwe, impact, recommendation = PROBLEMS[failure.problem]
    return Finding(
        fingerprint=identity, kind=FindingKind.FUNCTIONAL, category="API", severity=severity, confidence=Confidence.HIGH,
        title=f"{tested.name} {title}" + ("" if failure.kind == "valid" else f" for {KINDS[failure.kind]}"), cwe=cwe,
        status=FindingStatus.VERIFIED, status_reason=f"Observed at least twice: {failure.detail}",
        scanner="shrike-robustness", rule_id=failure.problem, url=target.shown_url + tested.path,
        impact=f"{impact} {detail}.", recommendation=recommendation, evidence=[proof])


def _gaps(output: Output) -> list[str]:
    def listed(names: list[str]) -> str:
        return ", ".join(names[:SHOWN]) + (f" and {len(names) - SHOWN} more" if len(names) > SHOWN else "")

    results = output.results
    refused = [item.name for item in results if item.note == "credentials"]
    vague = [f"{item.name} ({', '.join(map(str, item.refused))})" for item in results if item.refused]
    found = [
        ("Not called because they may remove data or have effects outside the API", output.skipped),
        ("Not reached because a limit was reached or the application stopped", output.not_reached),
        ("Their description could not be used", output.broken),
        ("Not tested because they need credentials, and this check does not sign in", refused),
        ("Refused input with a status that the description does not name", vague)]
    gaps = [f"{text}: {listed(names)}" for text, names in found if names]
    gaps += [redact(f"{item.name}: {item.note}") for item in results if item.note not in {"", "credentials"}]
    gaps += [redact(f"{item.name} failed once with {KINDS[once.kind]} but not again: {once.detail}")
             for item in results for once in item.unrepeated]
    if accepted := sum(item.accepted for item in results):
        gaps.append(f"{accepted} inputs with missing fields or wrong types were accepted. This check does not judge that")
    if unjudged := sum(item.unjudged for item in results):
        gaps.append(f"{unjudged} large requests were cut off by the server, which may be its normal limit")
    return gaps
