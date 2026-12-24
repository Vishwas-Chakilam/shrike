"""Measures the sandboxed application: one request at a time, under stepped load and, in deep scans, over time."""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable
from pathlib import Path
from statistics import median
from typing import Any

from shrike.context import StepContext
from shrike.contracts import (
    Action,
    AppRuntime,
    CaseStatus,
    Confidence,
    Evidence,
    Finding,
    FindingKind,
    FindingStatus,
    Severity,
    StepResult,
    StepStatus,
    TestCase,
    fingerprint_of,
)
from shrike.paths import real
from shrike.sandbox import Sandbox, cleanup, tail
from shrike_tests import runners

SIDECAR = Path(__file__).resolve().parent / "sidecar"
AGENT = "performance"
MAX_PATHS = 10
MAX_SECONDS = 300
REQUEST_TIMEOUT = 10
# Thresholds for a finding. They are deliberately wide, because sandbox timings are noisy.
ERROR_RATE = 0.01
SEVERE_ERROR_RATE = 0.10
SLOWDOWN = 5.0
SLOW_MS = 500.0
GROWTH = 1.5
GROWTH_BYTES = 50 * 1024 * 1024
# Endurance: a deep scan spends part of the same request budget on a slow, steady run.
ENDURANCE_SECONDS = 300
ENDURANCE_SHARE = 0.4
DRIFT = 2.0
DRIFT_MS = 100.0
LEAK = 1.2
LEAK_BYTES = 20 * 1024 * 1024

PLAIN_PATH = re.compile(r"/(?:[A-Za-z0-9._~@%-]+/?)*")
# A GET should be harmless, but some projects change state in one.
SIDE_EFFECT = re.compile(r"log-?_?out|sign-?_?out|delete|remove|destroy|shut-?_?down|restart|reset|send|purge|clear|"
                         r"unsubscribe|cancel|export|stream|events|websocket|\bws\b", re.IGNORECASE)
UNITS = {"B": 1, "KIB": 1024, "MIB": 1024**2, "GIB": 1024**3, "KB": 1000, "MB": 1000**2, "GB": 1000**3}
NOT_PRODUCTION = ("Timings come from a resource-limited sandbox on this computer, so they show relative behaviour "
                  "under load, not production performance")


def run(ctx: StepContext) -> StepResult:
    app = ctx.app()
    if app is None or not app.base_url:
        kinds = {"web", "api", "graphql", "service", "microservices"} & set(ctx.manifest().app_types)
        return StepResult(status=StepStatus.BLOCKED if kinds else StepStatus.SKIPPED,
                          summary="Performance was not measured",
                          reason="The application is not running in the sandbox" if kinds
                          else "The project has no web service to measure",
                          coverage_gaps=["Response times and behaviour under load are unknown"] if kinds else [])
    limits = ctx.config.sandbox
    paths, gaps = _paths(ctx, app)
    if limits.max_load_requests < len(paths) + 1 or limits.max_load_concurrency < 1:
        return StepResult(status=StepStatus.SKIPPED, summary="Performance was not measured",
                          reason="sandbox.max_load_requests or max_load_concurrency is too low for a load test")
    most = limits.max_load_concurrency
    levels = sorted({max(1, most // 4), max(1, most // 2), most})
    endurance = int(limits.max_load_requests * ENDURANCE_SHARE) if ctx.config.scan.mode == "deep" else 0
    stepped = limits.max_load_requests - endurance  # both parts together stay within the configured limit
    config = {"steady": False, "base_url": app.base_url, "paths": paths, "levels": levels, "max_requests": stepped,
              "baseline_requests": max(len(paths), min(50, stepped // 5)), "timeout_s": REQUEST_TIMEOUT,
              "max_seconds": MAX_SECONDS}
    summary = (f"Load test {app.base_url} inside the sandbox: at most {limits.max_load_requests} GET requests in "
               f"total, at most {most} at the same time (steps {', '.join(map(str, levels))}), for at most "
               f"{MAX_SECONDS} seconds, to {', '.join(paths)}")
    if endurance:
        summary += (f". {endurance} of these requests are an endurance run: one at a time, spread over "
                    f"{ENDURANCE_SECONDS} more seconds")
    ctx.gateway.confirm(AGENT, Action.LOAD_TEST, summary)

    bench = Bench(ctx, app)
    bench.sample("before")
    report, problem = bench.run("load", config)
    if report is None:
        return StepResult(status=StepStatus.ERROR, summary="The load test gave no result", reason=problem,
                          coverage_gaps=gaps)
    time.sleep(3)  # give the application a moment to release what the load used
    bench.sample("after")
    gaps += [f"{path} was left out of the load test because it answered {why} to a single request"
             for path, why in report["dropped"].items()]
    metrics: dict[str, Any] = {
        "baseline": report["baseline"], "stages": report["stages"], "requests_sent": report["sent"],
        "limits": {"requests": limits.max_load_requests, "concurrency": most}, "resources": bench.usage}
    if not report["baseline"]:
        return StepResult(status=StepStatus.ERROR, summary="No endpoint answered normally", coverage_gaps=gaps,
                          reason="Every endpoint failed or needs a login, so there was nothing to measure",
                          metrics=metrics)
    if not report["stages"]:
        return StepResult(status=StepStatus.ERROR, summary="No load was applied", coverage_gaps=gaps, metrics=metrics,
                          reason=report["stopped"] or "The request limit was used up by the baseline")

    steady: dict[str, Any] | None = None
    if endurance and not report["stopped"] and bench.running():
        steady, problem = bench.run("endurance", config | {
            "steady": True, "paths": report["paths"], "max_requests": endurance, "max_seconds": ENDURANCE_SECONDS})
        if steady and steady["requests"]:
            metrics["endurance"] = steady
            metrics["requests_sent"] += steady["sent"]
        else:
            steady = None
            gaps.append(f"The endurance run gave no result: {problem or 'no request was sent'}")
    elif endurance:
        gaps.append(f"The endurance run was skipped: {report['stopped'] or 'the application stopped during the load'}")
    else:
        gaps.append("Long-running stability was not tested (only deep scans do)")

    evidence = ctx.evidence("measurement", "Response times and container resources", "perf_load/measurements.json",
                            json.dumps({"config": config, "report": report, "endurance": steady,
                                        "resources": bench.usage}, indent=2))
    findings = _findings(app, report, steady, bench, evidence)
    gaps += [NOT_PRODUCTION, "Load beyond the configured limits was not tested"]
    if report["stopped"]:
        gaps.append(f"The test ended early: {report['stopped']}")
    if any(stage["rate_limited"] for stage in report["stages"]):
        gaps.append("Some requests were rate limited (HTTP 429), so the timings partly describe the limiter")
    if not bench.memory("load"):
        gaps.append("The load ended too quickly to sample CPU and memory while it ran")
    last = report["stages"][-1]
    lost = endurance and steady is None and not findings
    return StepResult(
        status=StepStatus.FAILED if findings else StepStatus.ERROR if lost else StepStatus.PASSED,
        reason="The endurance run gave no result" if lost else "", findings=findings, coverage_gaps=gaps,
        summary=f"{metrics['requests_sent']} requests: p95 {report['baseline']['p95_ms']} ms alone, {last['p95_ms']} "
                f"ms at concurrency {last['concurrency']} (sandbox figures, not production)",
        cases=_cases(report, steady, evidence), metrics=metrics)


def _paths(ctx: StepContext, app: AppRuntime) -> tuple[list[str], list[str]]:
    """GET endpoints that need no parameters. Everything else is reported as not covered."""
    wanted = [app.health_path or "/", "/"]
    skipped: list[str] = []
    for endpoint in ctx.manifest().endpoints:
        if endpoint.method.upper() != "GET":
            continue
        good = PLAIN_PATH.fullmatch(endpoint.path) and not SIDE_EFFECT.search(endpoint.path)
        (wanted if good else skipped).append(endpoint.path)
    wanted = [path for path in dict.fromkeys(wanted) if PLAIN_PATH.fullmatch(path)]
    gaps = []
    if skipped:
        gaps.append(f"{len(set(skipped))} GET endpoint(s) were not load tested because they need parameters or may "
                    "change data")
    if len(wanted) > MAX_PATHS:
        gaps.append(f"Only {MAX_PATHS} of {len(wanted)} suitable endpoints were load tested")
    return wanted[:MAX_PATHS], gaps


class Bench:
    """Runs the sidecar in the background, so that the application's resources can be sampled meanwhile."""

    def __init__(self, ctx: StepContext, app: AppRuntime) -> None:
        self.ctx = ctx
        self.sandbox = Sandbox(ctx.gateway, AGENT)
        self.sandbox.ensure_image(runners.PYTHON_IMAGE)
        self.containers = [name for name in app.containers if name.startswith(f"{ctx.gateway.network}-")]
        self.usage: list[dict[str, Any]] = []
        self.started = time.monotonic()

    def run(self, when: str, config: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
        """The sidecar's report, or None and the reason."""
        output = runners.fresh_dir(self.ctx, f"output/performance/{when}")
        saved, _ = self.ctx.store.save_text(self.ctx.scan_id, f"perf_load/{when}/load.json",
                                            json.dumps(config, sort_keys=True))
        suffix = f"performance-{when}"
        name = self.sandbox.name(suffix)
        try:
            started = self.sandbox.run(
                suffix, runners.PYTHON_IMAGE, ["python", "/shrike/load.py", "/in/load.json", "/out/load.json"],
                "Measure response times inside the sandbox network", network="app", detach=True, read_only=True,
                user=runners.container_user(), env=runners.environment(),
                mounts=[(SIDECAR, "/shrike", True),
                        (real(self.ctx.run_dir / saved).parent, "/in", True), (output, "/out", False)])
            if started.exit_code:
                return None, f"The load container could not start: {tail(started.stderr_path, 500).strip()}"
            deadline = time.monotonic() + config["max_seconds"] + 60
            while (state := self.state(name)).startswith("running"):
                if time.monotonic() > deadline:
                    return None, "The load test did not finish in time"
                self.sample(when)
                time.sleep(3 if config["steady"] else 0)
            if state != "exited 0":
                return None, f"The load container failed ({state}): {self.sandbox.logs(suffix)[-500:]}"
            return json.loads(runners.read_output(output, "load.json")), ""
        except (runners.ReportError, json.JSONDecodeError) as error:
            return None, str(error)
        finally:
            cleanup(self.ctx.gateway, [name])

    def state(self, name: str) -> str:
        outcome = self.sandbox.docker(["inspect", "--format", "{{.State.Status}} {{.State.ExitCode}}", name],
                                      f"Check whether {name} is running", 30)
        return tail(outcome.stdout_path).strip() if outcome.exit_code == 0 else "missing"

    def running(self) -> list[str]:
        return [name for name in self.containers if self.state(name).startswith("running")]

    def sample(self, when: str) -> None:
        names = self.running()
        if not names:
            return
        outcome = self.sandbox.docker(["stats", "--no-stream", "--format", "{{json .}}", *names],
                                      "Read CPU and memory use of the application", 60)
        for line in tail(outcome.stdout_path, 20_000).splitlines():
            try:
                data = json.loads(line)
                memory = _bytes(data["MemUsage"].split("/")[0])
                self.usage.append({"when": when, "second": round(time.monotonic() - self.started),
                                   "container": data["Name"], "memory_bytes": memory,
                                   "cpu_percent": float(data["CPUPerc"].rstrip("%"))})
            except (json.JSONDecodeError, KeyError, ValueError):
                continue  # "--" is printed for a container that stopped meanwhile

    def memory(self, when: str, container: str | None = None) -> list[int]:
        return [item["memory_bytes"] for item in self.usage
                if item["when"] == when and container in {None, item["container"]}]


def _bytes(text: str) -> int:
    match = re.fullmatch(r"\s*([\d.]+)\s*([A-Za-z]+)\s*", text)
    if not match or match.group(2).upper() not in UNITS:
        raise ValueError(f"Unknown memory size {text!r}")
    return int(float(match.group(1)) * UNITS[match.group(2).upper()])


def _cases(report: dict[str, Any], steady: dict[str, Any] | None, evidence: Evidence) -> list[TestCase]:
    cases = []
    stages = [("baseline", report["baseline"]), *((f"load-{s['concurrency']}", s) for s in report["stages"])]
    if steady:
        stages.append(("endurance", steady))
    for name, stage in stages:
        bad = stage["errors"] / stage["requests"] >= ERROR_RATE
        cases.append(TestCase(
            case_id=f"PERF-{name}", title=f"{name}: {stage['requests']} requests, {stage['concurrency']} at a time",
            category="performance", status=CaseStatus.FAILED if bad else CaseStatus.PASSED, evidence=[evidence],
            detail=f"p50 {stage['p50_ms']} ms, p95 {stage['p95_ms']} ms, p99 {stage['p99_ms']} ms, "
                   f"{stage['errors']} errors", duration_ms=stage["seconds"] * 1000))
    return cases


def _findings(app: AppRuntime, report: dict[str, Any], steady: dict[str, Any] | None, bench: Bench,
              evidence: Evidence) -> list[Finding]:
    findings = []

    def add(rule: str, title: str, severity: Severity, impact: str, advice: str) -> None:
        findings.append(Finding(
            fingerprint=fingerprint_of("perf.load", rule), kind=FindingKind.NONFUNCTIONAL, category="PERFORMANCE",
            title=title, severity=severity, confidence=Confidence.MEDIUM, status=FindingStatus.VERIFIED,
            status_reason="Measured in the sandbox, which is slower and smaller than production", scanner="shrike-load",
            rule_id=rule, url=app.base_url, impact=impact, recommendation=advice, evidence=[evidence]))

    baseline, stages = report["baseline"], report["stages"]
    worst = max(stages, key=lambda stage: stage["errors"] / stage["requests"])
    rate = worst["errors"] / worst["requests"]
    if rate >= ERROR_RATE:
        add("errors-under-load", f"{rate:.0%} of requests fail with {worst['concurrency']} at a time",
            Severity.HIGH if rate >= SEVERE_ERROR_RATE else Severity.MEDIUM,
            f"{worst['errors']} of {worst['requests']} requests ended in a server error, timeout or refused connection. "
            f"None failed one at a time. Threshold: {ERROR_RATE:.0%}.",
            "Check the application log for the failing requests, and the limits of its workers and connection pools.")
    slowest = max(stages, key=lambda stage: stage["p95_ms"])
    if slowest["p95_ms"] >= SLOW_MS and slowest["p95_ms"] >= SLOWDOWN * baseline["p95_ms"]:
        add("latency-under-load", f"Responses are {slowest['p95_ms'] / max(baseline['p95_ms'], 0.01):.0f} times slower "
            f"with {slowest['concurrency']} requests at a time", Severity.MEDIUM,
            f"p95 rose from {baseline['p95_ms']} ms to {slowest['p95_ms']} ms. "
            f"Threshold: {SLOWDOWN:.0f} times slower and at least {SLOW_MS:.0f} ms.",
            "Look for work that is done one request at a time, such as a single worker, a lock or a small pool.")
    for container in bench.containers:
        before, after = bench.memory("before", container), bench.memory("after", container)
        state = bench.state(container)
        if before and not state.startswith("running"):
            add(f"stopped-under-load:{container.removeprefix(bench.sandbox.network)}",
                f"Container {container} stopped during the load test", Severity.HIGH, f"Its state is now {state!r}.",
                "Check the container log and its memory limit.")
        elif before and after and after[-1] >= GROWTH * before[-1] and after[-1] - before[-1] >= GROWTH_BYTES:
            add(f"memory-growth:{container.removeprefix(bench.sandbox.network)}",
                f"Memory of {container} stays high after the load", Severity.LOW,
                f"It grew from {before[-1] // 2**20} MiB to {after[-1] // 2**20} MiB and was not released within 3 "
                f"seconds. Threshold: {GROWTH} times and {GROWTH_BYTES // 2**20} MiB. Caches can also cause this.",
                "Repeat with a longer run. If memory keeps growing, look for unbounded caches or lists.")
    if steady:
        _endurance(steady, bench, add)
    return findings


def _endurance(steady: dict[str, Any], bench: Bench, add: Callable[[str, str, Severity, str, str], None]) -> None:
    first, last = steady["first_quarter"], steady["last_quarter"]
    rate = steady["errors"] / steady["requests"]
    if rate >= ERROR_RATE:
        add("errors-over-time", f"{rate:.0%} of requests fail during a slow, steady run", Severity.MEDIUM,
            f"{steady['errors']} of {steady['requests']} requests failed although only one was sent at a time. "
            f"Threshold: {ERROR_RATE:.0%}.", "Check the application log for the failing requests.")
    if last["p50_ms"] >= DRIFT * first["p50_ms"] and last["p50_ms"] - first["p50_ms"] >= DRIFT_MS:
        add("latency-drift", "Responses get slower the longer the application runs", Severity.MEDIUM,
            f"The median rose from {first['p50_ms']} ms in the first quarter of the run to {last['p50_ms']} ms in the "
            f"last, at a constant low rate. Threshold: {DRIFT:.0f} times and {DRIFT_MS:.0f} ms.",
            "Look for data that grows with every request, such as a list, a log table or an unindexed query.")
    for container in bench.containers:
        values = bench.memory("endurance", container)
        part = len(values) // 4
        if not part:
            continue
        start, end = median(values[:part]), median(values[-part:])
        if end >= LEAK * start and end - start >= LEAK_BYTES:
            add(f"memory-leak:{container.removeprefix(bench.sandbox.network)}",
                f"Memory of {container} keeps growing at a constant low rate", Severity.MEDIUM,
                f"It rose from {start / 2**20:.0f} MiB to {end / 2**20:.0f} MiB over {steady['seconds']:.0f} seconds and "
                f"{steady['requests']} requests. Threshold: {LEAK} times and {LEAK_BYTES // 2**20} MiB.",
                "Look for objects that are kept after a request ends. A cache that is still filling looks the same.")
