import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from temporalio.exceptions import ApplicationError
from temporalio.service import RPCError, RPCStatusCode
from temporalio.testing import ActivityEnvironment

from shrike import catalog
from shrike.config import Config, ScanConfig, SecurityConfig
from shrike.context import LLMError, LLMUnavailable
from shrike.contracts import (
    Action,
    AppRuntime,
    Finding,
    FindingStatus,
    PlannedStep,
    ScanPlan,
    Severity,
    StepResult,
    StepStatus,
)
from shrike.gateway import Cancelled, Denied, ToolUnavailable
from shrike.orchestration import activities, server, service
from shrike.orchestration.runner import (
    LIMITED,
    Interrupted,
    StepRun,
    close_unfinished,
    coverage_problems,
    exit_code,
    limits,
    phases_left_out,
    planned_order,
    unchecked_types,
)
from shrike.orchestration.workflows import BEFORE_CLEANUP
from shrike.sandbox import Sandbox
from shrike.steps import env_cleanup
from shrike.store import Store
from shrike.toolspecs import PYTHON_IMAGE

ROOT = Path(__file__).resolve().parents[1]

# Runs the real CLI in its own process with a catalog of fake steps. Shipping no hook for this is deliberate.
DRIVER = '''
import os, signal, sys, threading, time
from pathlib import Path
from shrike import catalog, toolspecs
from shrike.contracts import (Action, Finding, PlannedStep, ScanPlan, Severity, StepResult, StepStatus,
                              ToolRequest)

work = Path(sys.argv[1])
os.environ["PATH"] = os.path.dirname(sys._base_executable) + os.pathsep + os.environ["PATH"]
toolspecs.TOOLS["python"] = toolspecs.ToolSpec("python", (("-c",),), {}, positional=toolspecs.Arg.TEXT)
(work / "driver.pid").write_text(str(os.getpid()))
OK = StepResult(status=StepStatus.PASSED, summary="fine")

def hold(ctx):
    """Blocks until the test creates `go`."""
    while not (work / "go").exists():
        if ctx.cancel.is_set():
            return OK  # looks like success, and must not be recorded as such
        time.sleep(0.05)
    return OK

def ask(ctx):
    ctx.gateway.confirm("environment", Action.BUILD_IMAGE, "Build the project image \\x1b[2J — docker build .")
    return OK

def tool(ctx):
    code = ("import sys,time\\nwhile True:\\n    open(sys.argv[1],'a').write('x')\\n    time.sleep(0.1)")
    ctx.gateway.run(ToolRequest(agent="security", tool="python", args=["-c", code, str(work / "ticks")],
                                purpose="A tool that never ends"))
    return OK

def interrupt(ctx):
    if not (work / "go").exists():
        threading.Timer(1, signal.raise_signal, [signal.SIGINT]).start()
    return hold(ctx)

def find(ctx):
    return StepResult(status=StepStatus.FAILED, summary="found one", findings=[Finding(
        fingerprint="f1", category="SAST", title="Bad [bold]thing[/bold]", severity=Severity.HIGH, scanner="fake")])

def prioritize(ctx):
    ctx.save("plan", ScanPlan(steps=[PlannedStep(name=n) for n in ("d.c", "nonsense", "d.b")]))
    return OK

def brief(ctx):
    time.sleep(1)  # long enough that the first two hold both slots
    return OK

def long(ctx):
    time.sleep(22)
    return OK

def freeze_terminal():
    from shrike.orchestration.display import Progress
    draw, frozen = Progress.tick, []
    def tick(self):
        if (work / "calls.log").exists() and "s.long" in (work / "calls.log").read_text() and not frozen:
            frozen.append(1)
            time.sleep(20)  # longer than the heartbeat timeout
        draw(self)
    Progress.tick = tick

def break_store():
    """Shrike's own storage fails for one step, which no step can cause or catch."""
    from shrike.store import Store
    real = Store.step_started
    def step_started(self, scan_id, name, *rest):
        if name == "s.crash":
            raise RuntimeError("private-detail")
        return real(self, scan_id, name, *rest)
    Store.step_started = step_started

def report(ctx):
    ctx.store.save_text(ctx.scan_id, "reports/report.json", ctx.store.scan(ctx.scan_id)["status"])
    return StepResult(status=StepStatus.COMPLETED, summary="written", artifacts=["reports/report.json"])

class Fake(catalog.StepSpec):
    def execute(self, ctx):
        with (work / "calls.log").open("a") as log:
            log.write(self.name + "\\n")
        return globals()[self.module](ctx)

def step(name, phase, behaviour):
    return Fake(name, "security", phase, behaviour, name, section="security" if phase == "static" else "core",
                optional=False)

ok = solo = lambda ctx: OK
names = sys.argv[2].split(",")
catalog.STEPS = (step("discover", "discover", "ok"), *(step(f"s.{n}", "static", n) for n in names),
                 *(step(f"d.{n}", "dynamic", "brief") for n in "abcd" if "prioritize" in names),
                 step("cleanup", "cleanup", "ok"), step("verify", "verify", "ok"), step("report", "report", "report"))
if "solo" in names:
    import dataclasses
    catalog.STEPS = tuple(dataclasses.replace(s, alone=s.name == "d.c") for s in catalog.STEPS)
catalog.BY_NAME = {s.name: s for s in catalog.STEPS}
if "long" in names:
    freeze_terminal()
if "crash" in names:
    break_store()
from shrike.cli import main
raise SystemExit(main(sys.argv[3:]))
'''


# --- step outcomes, no Temporal ------------------------------------------------------------------


@pytest.fixture
def fake_step(monkeypatch, make_ctx):
    """fake_step(function, config) -> (ctx, StepRun) for a catalog whose sast.builtin does `function(ctx)`."""

    def factory(work, config=None, name="sast.builtin"):
        class Fake(catalog.StepSpec):
            def execute(self, ctx):
                return work(ctx)

        spec = Fake(**{field: getattr(catalog.BY_NAME[name], field) for field in catalog.StepSpec.__dataclass_fields__})
        monkeypatch.setattr(catalog, "BY_NAME", catalog.BY_NAME | {name: spec})
        ctx = make_ctx(config=config)
        return ctx, StepRun(ctx.store, ctx.scan_id, name)

    return factory


def raising(error):
    def work(ctx):
        raise error
    return work


def saved(ctx, name="sast.builtin"):
    return next(row for row in ctx.store.steps(ctx.scan_id) if row["name"] == name)


@pytest.mark.parametrize(("error", "status", "reason"), [
    (Denied("no way"), "blocked", "no way"),
    (ToolUnavailable("semgrep is not installed"), "blocked", "pip install semgrep"),
    (LLMUnavailable("none"), "skipped", "none"),
    (LLMError("bad answer"), "error", "bad answer"),
    (ValueError("boom"), "error", "ValueError: boom"),
    (SystemExit(0), "error", "SystemExit"),
    (Cancelled("tool refused"), "error", "cancelled"),
])
def test_exceptions_become_honest_statuses(fake_step, error, status, reason):
    ctx, run = fake_step(raising(error))
    assert run().status == status
    assert reason in saved(ctx)["result"].reason


def test_error_messages_are_redacted(fake_step):
    secret = "ghp_" + "a1B2" * 10
    ctx, run = fake_step(raising(RuntimeError(f"token {secret}")))
    run()
    trace = (ctx.run_dir / "logs/sast.builtin.error.txt").read_text(encoding="utf-8")
    assert "RuntimeError" in trace
    assert secret not in trace + saved(ctx)["result"].reason + json.dumps(ctx.store.audit_log(ctx.scan_id))


def test_a_step_that_returns_nothing_is_an_error(fake_step):
    _, run = fake_step(lambda ctx: None)
    assert run().status == "error"


def ask_to_build(ctx):
    ctx.gateway.confirm("environment", Action.BUILD_IMAGE, "Build it")
    return StepResult(status=StepStatus.PASSED, summary="built")


def test_interactive_approval_waits_and_then_reruns(fake_step):
    ctx, run = fake_step(ask_to_build)
    outcome = run()
    assert outcome.status == "waiting" and ctx.store.scan(ctx.scan_id)["status"] == "waiting"
    assert "Build it" not in outcome.model_dump_json(), "request text must stay out of Temporal"
    ctx.store.answer_approval(ctx.scan_id, outcome.digest, True)
    assert StepRun(ctx.store, ctx.scan_id, "sast.builtin")().status == "passed"
    assert saved(ctx)["attempt"] == 2


def test_denied_and_headless_approvals_are_blocked(fake_step):
    ctx, run = fake_step(ask_to_build)
    ctx.store.answer_approval(ctx.scan_id, run().digest, False)
    assert StepRun(ctx.store, ctx.scan_id, "sast.builtin")().status == "blocked"
    ctx, run = fake_step(ask_to_build, Config(scan=ScanConfig(interactive=False)))
    assert run().status == "blocked"
    assert "--approve build_image" in saved(ctx)["result"].reason
    _, run = fake_step(ask_to_build, Config(security=SecurityConfig(pre_approved=[Action.BUILD_IMAGE])))
    assert run().status == "passed"


def test_finished_steps_never_run_again(fake_step):
    calls = []
    ctx, run = fake_step(lambda ctx: calls.append(1) or StepResult(status=StepStatus.PASSED, summary="x"))
    run()
    assert StepRun(ctx.store, ctx.scan_id, "sast.builtin")().status == "passed"
    assert calls == [1]


def test_plan_can_only_disable_optional_steps(fake_step):
    done = StepResult(status=StepStatus.PASSED, summary="x")
    for name, expected in (("sast.builtin", "passed"), ("dast.zap", "skipped")):
        ctx, run = fake_step(lambda ctx: done, name=name)
        ctx.save("plan", ScanPlan(steps=[PlannedStep(name=name, enabled=False, reason="not a web app")]))
        assert run().status == expected
    assert saved(ctx, "dast.zap")["result"].reason == "not a web app"


def test_plan_sets_the_order_but_not_the_set_of_steps(make_ctx):
    ctx = make_ctx()
    names = ["func.existing", "dast.zap", "ui.browser", "perf.load"]
    assert planned_order(ctx.store, ctx.scan_id, names) == names, "no plan"
    wanted = ["perf.load", "discover", "rm -rf", "dast.zap", "perf.load"]
    ctx.save("plan", ScanPlan(steps=[PlannedStep(name=name) for name in wanted]))
    assert planned_order(ctx.store, ctx.scan_id, names) == ["perf.load", "dast.zap", "func.existing", "ui.browser"]
    (ctx.run_dir / "state/plan.json").write_text("{broken", encoding="utf-8")
    assert planned_order(ctx.store, ctx.scan_id, names) == names


def test_stopped_steps_do_not_record_a_result(fake_step):
    done = StepResult(status=StepStatus.PASSED, summary="x")
    ctx, run = fake_step(lambda ctx: done)
    run.stop("interrupted")
    with pytest.raises(Interrupted):
        run()
    assert saved(ctx)["finished"] is None
    ctx, run = fake_step(lambda ctx: done)
    run.stop("timeout")
    assert run().status == "error" and "seconds" in saved(ctx)["result"].reason
    ctx, run = fake_step(lambda ctx: (ctx.run_dir / "CANCEL").touch() or done)
    assert run().status == "cancelled" and saved(ctx)["status"] == "skipped"


def test_result_arriving_after_abandonment_is_ignored(fake_step):
    release = threading.Event()
    ctx, run = fake_step(lambda ctx: release.wait(10) and StepResult(status=StepStatus.PASSED, summary="late"))
    errors = []

    def work():
        try:
            run()
        except BaseException as error:  # noqa: BLE001
            errors.append(type(error).__name__)

    thread = threading.Thread(target=work)
    thread.start()
    while not ctx.store.steps(ctx.scan_id):
        time.sleep(0.01)
    run.abandon(StepResult(status=StepStatus.ERROR, summary="stuck", reason="stuck"))
    release.set()
    thread.join(10)
    assert saved(ctx)["status"] == "error" and errors == ["Interrupted"]


@pytest.mark.parametrize("obedient", [True, False])
async def test_timeouts_end_a_step_even_if_it_ignores_cancellation(fake_step, monkeypatch, obedient):
    release = threading.Event()
    ctx, _ = fake_step(lambda ctx: (ctx.cancel if obedient else release).wait(30))
    monkeypatch.setattr(activities, "GRACE_S", 1)
    object.__setattr__(catalog.BY_NAME["sast.builtin"], "timeout_s", 1)
    beats = []
    environment = ActivityEnvironment()
    environment.on_heartbeat = lambda *_: beats.append(1)
    outcome = await environment.run(activities.Activities(ctx.store).run_step, ctx.scan_id, "sast.builtin")
    release.set()
    assert outcome.status == "error" and "within 1 seconds" in saved(ctx)["result"].reason
    assert len(beats) >= 2, "heartbeats go on while the step blocks its own thread"


async def test_a_crash_in_shrike_itself_leaves_a_local_traceback(fake_step, monkeypatch):
    ctx, _ = fake_step(lambda ctx: None)
    secret = "ghp_" + "a1B2" * 10
    acts = activities.Activities(ctx.store)

    def broken(*_):
        raise RuntimeError(f"database said {secret}")

    with monkeypatch.context() as patch:
        patch.setattr(ctx.store, "step_started", broken)
        with pytest.raises(ApplicationError) as raised:
            await ActivityEnvironment().run(acts.run_step, ctx.scan_id, "sast.builtin")
        patch.setattr(ctx.store, "save_text", broken)  # a full disk must not replace the error being reported
        with pytest.raises(ApplicationError, match="RuntimeError"):
            await ActivityEnvironment().run(acts.run_step, ctx.scan_id, "sast.builtin")
    assert raised.value.message == "Could not run the step: RuntimeError" and raised.value.__cause__ is None
    assert (await ActivityEnvironment().run(acts.record_failure, ctx.scan_id, "sast.builtin")).status == "error"
    file = f"runs/{ctx.scan_id}/logs/sast.builtin.crash.txt"
    assert file in saved(ctx)["result"].reason
    trace = (ctx.store.root / file).read_text(encoding="utf-8")
    assert "in broken" in trace and "RuntimeError: database said" in trace and secret not in trace


def test_coverage_and_exit_codes(make_ctx):
    ctx = make_ctx(config=Config(scan=ScanConfig(mode="quick")))
    store, scan_id = ctx.store, ctx.scan_id
    in_scope = [spec for spec in catalog.STEPS if not catalog.exclusion(spec, ctx.config.scan)]

    def finish(others, **extra):
        for spec in in_scope:
            store.step_finished(scan_id, spec.name, spec.agent, StepResult(status=others, summary="s", reason="r"))
        store.step_finished(scan_id, "sast.builtin", "security", StepResult(summary="s", reason="r", **extra))
        store.set_scan_status(scan_id, "completed")
        return exit_code(store, scan_id, Severity.HIGH)

    assert coverage_problems(store, scan_id), "steps that never ran are gaps"
    finding = Finding(fingerprint="a", category="SAST", title="t", severity=Severity.HIGH, scanner="x")
    assert finish(StepStatus.UNSUPPORTED, status=StepStatus.PASSED) == 0
    assert finish(StepStatus.UNSUPPORTED, status=StepStatus.FAILED, findings=[finding]) == 2
    assert exit_code(store, scan_id, Severity.CRITICAL) == 0
    store.update_finding(scan_id, finding.model_copy(update={"status": FindingStatus.FALSE_POSITIVE}))
    assert exit_code(store, scan_id, Severity.HIGH) == 0
    assert finish(StepStatus.BLOCKED, status=StepStatus.FAILED, findings=[finding]) == 1, "incomplete wins"
    assert finish(StepStatus.UNSUPPORTED, status=StepStatus.UNSUPPORTED) == 1, "nothing was assessed"
    store.set_scan_status(scan_id, "cancelled")
    assert exit_code(store, scan_id, Severity.HIGH) == 130


def run_all(ctx, **statuses):
    """Record a result for every step in scope: passed, or what `statuses` says with _ for the dot."""
    for spec in catalog.STEPS:
        excluded = catalog.exclusion(spec, ctx.config.scan)
        status = StepStatus.SKIPPED if excluded else statuses.get(spec.name.replace(".", "_"), StepStatus.PASSED)
        ctx.store.step_finished(ctx.scan_id, spec.name, spec.agent,
                                StepResult(status=status, summary="s", reason=excluded or "r"))
    ctx.store.set_scan_status(ctx.scan_id, "completed")
    return exit_code(ctx.store, ctx.scan_id, Severity.HIGH)


@pytest.mark.parametrize(("scan", "code"), [
    ({}, 0), ({"types": ["sast", "sca"]}, 0), ({"only": ["sast"]}, 0),
    ({"stop_after": "static"}, LIMITED), ({"stop_after": "plan"}, LIMITED), ({"stop_after": "provision"}, LIMITED),
    ({"stop_after": "dynamic"}, 0),  # nothing is left out
    ({"mode": "quick", "stop_after": "static"}, 0),  # nor here, except planning steps that quick mode does not have
    ({"types": ["sast"], "stop_after": "static"}, 0),
    ({"stop_after": "discover"}, 1), ({"types": ["requirements"]}, 1),  # nothing was checked at all
])
def test_a_scan_that_stops_early_is_never_a_full_pass(make_ctx, scan, code):
    ctx = make_ctx(config=Config(scan=ScanConfig(**scan)))
    assert run_all(ctx) == code
    assert bool(limits(ctx.config.scan)) == (code == LIMITED or "types" in scan or "only" in scan or code == 1)


def test_findings_and_gaps_come_before_the_limit(make_ctx):
    ctx = make_ctx(config=Config(scan=ScanConfig(stop_after="static")))
    finding = Finding(fingerprint="a", category="SAST", title="t", severity=Severity.HIGH, scanner="x")
    run_all(ctx)
    ctx.store.step_finished(ctx.scan_id, "sast.builtin", "security", StepResult(
        status=StepStatus.FAILED, summary="s", findings=[finding]))
    assert exit_code(ctx.store, ctx.scan_id, Severity.HIGH) == 2
    assert run_all(ctx, sca_osv=StepStatus.BLOCKED) == 1


def test_a_type_that_could_not_be_checked_is_not_a_pass(make_ctx):
    ctx = make_ctx(config=Config(scan=ScanConfig(types=["sast", "desktop"])))
    assert run_all(ctx, desktop_smoke=StepStatus.SKIPPED) == LIMITED
    assert unchecked_types(ctx.store, ctx.scan_id) == ["desktop"]
    ctx = make_ctx(config=Config(scan=ScanConfig(types=["desktop"])))
    assert run_all(ctx, desktop_smoke=StepStatus.UNSUPPORTED) == 1


def test_comparing_results_is_not_the_same_as_checking_the_project(make_ctx):
    ctx = make_ctx()
    others = {spec.name.replace(".", "_"): StepStatus.UNSUPPORTED for spec in catalog.STEPS
              if spec.section != "core" and spec.phase != "verify"}
    assert run_all(ctx, **others) == 1
    assert coverage_problems(ctx.store, ctx.scan_id)[0][0] == "scan"


def test_the_last_phase_can_be_any_that_comes_before_cleanup():
    for phase in BEFORE_CLEANUP:
        left = phases_left_out(ScanConfig(stop_after=phase))
        assert left == list(BEFORE_CLEANUP[BEFORE_CLEANUP.index(phase) + 1:])
    with pytest.raises(ValueError):
        ScanConfig(stop_after="cleanup")


def test_stopping_after_provision_still_starts_the_application(fake_step):
    done = StepResult(status=StepStatus.COMPLETED, summary="started")
    plan = ScanPlan(steps=[PlannedStep(name="env.provision", enabled=False, reason="No enabled step needs it")])
    for last, expected in (("provision", "completed"), (None, "skipped")):
        ctx, run = fake_step(lambda ctx: done, Config(scan=ScanConfig(stop_after=last)), "env.provision")
        ctx.save("plan", plan)
        assert run().status == expected


@pytest.mark.parametrize(("endpoint", "reason"), [("", None), ("http://127.0.0.1:1", "ConnectError"),
                                                  ("ftp://collector", "http(s) URL"), ("http://host:port", "InvalidURL")])
async def test_trace_export_problems_are_audited_not_raised(make_ctx, endpoint, reason):
    ctx = make_ctx(config=Config(observability={"otlp_endpoint": endpoint}))
    sent = await ActivityEnvironment().run(activities.Activities(ctx.store).export_trace, ctx.scan_id)
    failures = [row["detail"] for row in ctx.store.audit_log(ctx.scan_id) if row["event"] == "telemetry.failed"]
    assert sent is False and len(failures) == (reason is not None)
    assert reason is None or reason in failures[0]


@pytest.mark.temporal
def test_scan_exports_its_trace_and_survives_a_dead_collector(lab):
    received = []

    class Collector(BaseHTTPRequestHandler):
        def do_POST(self):
            received.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *_):
            pass

    collector = HTTPServer(("127.0.0.1", 0), Collector)
    threading.Thread(target=collector.serve_forever, daemon=True).start()
    config = lab.home / "shrike.yaml"
    config.write_text(config.read_text(encoding="utf-8") + "observability: {otlp_endpoint: "
                      f"'http://127.0.0.1:{collector.server_port}'}}\n", encoding="utf-8")
    assert lab.scan("ok").wait(90) == 0, lab.output()
    collector.shutdown()
    collector.server_close()
    spans = {span["name"]: span for span in received[0]["resourceSpans"][0]["scopeSpans"][0]["spans"]}
    status = next(item for item in spans["shrike.scan"]["attributes"] if item["key"] == "shrike.status")
    assert status["value"] == {"stringValue": "completed"} and "step report" in spans
    assert lab.scan("ok").wait(90) == 0, lab.output(1)
    assert "Warning: The trace was not exported" in lab.output(1) and "not exported" not in lab.output(0)


def test_close_unfinished_keeps_real_results(make_ctx):
    ctx = make_ctx()
    ctx.store.step_finished(ctx.scan_id, "discover", "discovery", StepResult(status=StepStatus.COMPLETED, summary="x"))
    close_unfinished(ctx.store, ctx.scan_id, "stopped")
    rows = {row["name"]: row for row in ctx.store.steps(ctx.scan_id)}
    assert rows["discover"]["status"] == "completed" and rows["verify"]["result"].reason == "stopped"
    assert "report" not in rows and "env.cleanup" not in rows


# --- clean-up step and server start-up -------------------------------------------------------------


@pytest.mark.docker
def test_cleanup_removes_only_this_scans_resources(make_ctx):
    ctx = make_ctx()
    box = Sandbox(ctx.gateway, "environment")
    box.ensure_network()
    box.ensure_image(PYTHON_IMAGE)
    outcome = box.run("sleeper", PYTHON_IMAGE, ["sleep", "300"], "Test container", detach=True, network="app")
    assert outcome.exit_code == 0
    (ctx.run_dir / "CANCEL").touch()  # clean-up has to work after a cancellation
    result = env_cleanup.run(ctx)
    assert result.status is StepStatus.COMPLETED and result.metrics["containers_removed"] == 1
    listed = subprocess.run(["docker", "ps", "--all", "--filter", f"name={ctx.gateway.network}", "--quiet"],
                            capture_output=True, text=True, check=True).stdout
    assert listed.strip() == ""


@pytest.mark.docker
@pytest.mark.parametrize("cancelled", [False, True])
@pytest.mark.parametrize("stuck", [False, True])
def test_cleanup_removes_built_images_or_says_how(make_ctx, monkeypatch, cancelled, stuck):
    ctx = make_ctx()
    Sandbox(ctx.gateway, "environment").ensure_image(PYTHON_IMAGE)
    image = f"{ctx.gateway.network}-app"
    subprocess.run(["docker", "tag", PYTHON_IMAGE, image], check=True)
    if stuck:
        monkeypatch.setattr(env_cleanup, "cleanup", lambda gateway: [])
    if cancelled:
        (ctx.run_dir / "CANCEL").touch()
    try:
        result = env_cleanup.run(ctx)
        left = subprocess.run(["docker", "image", "ls", "--quiet", image], capture_output=True, text=True, check=True)
        assert result.status is StepStatus.COMPLETED and bool(left.stdout.strip()) == stuck
        assert result.metrics["images_removed"] == (0 if stuck else 1)
        assert not stuck or f"docker image rm {image}" in result.coverage_gaps[0]
    finally:
        subprocess.run(["docker", "image", "rm", "--force", image], capture_output=True, check=False)


@pytest.mark.parametrize("stuck", [False, True])
def test_cleanup_deletes_the_copy_of_the_project(make_ctx, monkeypatch, stuck):
    ctx = make_ctx()
    monkeypatch.setenv("PATH", "")  # even without Docker, and after a cancellation
    (ctx.run_dir / "CANCEL").touch()
    copy = ctx.run_dir / "stage" / ".git" / "objects"
    copy.mkdir(parents=True)
    (copy / "a").write_text("secret", encoding="utf-8")
    (copy / "a").chmod(0o444)
    if stuck:
        monkeypatch.setattr("shrike.paths.shutil.rmtree", lambda *_, **__: (_ for _ in ()).throw(PermissionError()))
    result = env_cleanup.run(ctx)
    assert (ctx.run_dir / "stage").exists() is False
    assert any("could not be deleted" in gap for gap in result.coverage_gaps) == stuck
    assert not stuck or str(ctx.run_dir / "stage.old1") in result.coverage_gaps[-1]


def test_cleanup_without_docker(make_ctx, monkeypatch):
    ctx = make_ctx()
    monkeypatch.setenv("PATH", "")
    assert env_cleanup.run(ctx).status is StepStatus.SKIPPED
    ctx.save("app_runtime", AppRuntime(network="n", containers=["c"]))
    assert env_cleanup.run(ctx).status is StepStatus.ERROR, "containers may have been left behind"


def test_program_search_ignores_the_project_and_current_directory(tmp_path, monkeypatch):
    name = "temporal.exe" if sys.platform == "win32" else "temporal"
    planted = tmp_path / "project" / "bin"
    planted.mkdir(parents=True)
    (planted / name).write_bytes(b"MZ")
    (planted / name).chmod(0o755)
    monkeypatch.chdir(planted)
    monkeypatch.setenv("PATH", os.pathsep.join([".", "", str(planted)]))
    assert server.find_program("temporal", tmp_path / "project") is None
    assert server.find_program("temporal") == str(planted / name)


async def test_server_errors_are_clear(tmp_path, monkeypatch):
    settings = Config().temporal
    settings.address = f"localhost:{free_port()}"
    monkeypatch.setenv("PATH", "")
    with pytest.raises(server.ServerError, match="Temporal CLI is not installed"):
        await server.connect(settings, tmp_path)
    settings.address = "nonsense"
    with pytest.raises(server.ServerError, match="host:port"):
        await server.connect(settings, tmp_path)


async def test_start_waits_for_a_new_servers_namespace():
    answers = [RPCError("no namespace", RPCStatusCode.NOT_FOUND, b""), "handle"]

    class Client:
        async def start_workflow(self, *_, **__):
            answer = answers.pop(0)
            if isinstance(answer, Exception):
                raise answer
            return answer

    assert await service._start(Client(), "0" * 12, "queue") == "handle"
    answers.append(RPCError("denied", RPCStatusCode.PERMISSION_DENIED, b""))
    with pytest.raises(RPCError):
        await service._start(Client(), "0" * 12, "queue")


def test_server_binds_to_loopback_without_a_ui(tmp_path):
    command = server.start_command("temporal", Config().temporal, tmp_path)
    assert command[command.index("--ip") + 1] == "127.0.0.1" and "--headless" in command
    assert command[command.index("--db-filename") + 1] == str(tmp_path / "temporal.db")


# --- whole scans against a real Temporal server ----------------------------------------------------


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def wait_until(condition, timeout=60, what="condition"):
    deadline = time.monotonic() + timeout
    while not (value := condition()):
        assert time.monotonic() < deadline, f"Timed out waiting for {what}"
        time.sleep(0.1)
    return value


class Lab:
    """A temporary home and project, with the CLI in separate processes."""

    def __init__(self, folder: Path, port: int) -> None:
        self.folder, self.home, self.project = folder, folder / "home", folder / "project dir"
        self.home.mkdir()
        self.project.mkdir()
        (self.home / "shrike.yaml").write_text(f"temporal: {{address: 'localhost:{port}'}}\n", encoding="utf-8")
        (folder / "driver.py").write_text(DRIVER, encoding="utf-8")
        self.env = {k: v for k, v in os.environ.items() if k not in {"CI", "PYTHONPATH"}} | {
            "SHRIKE_HOME": str(self.home), "PYTHONPATH": str(ROOT), "PYTHONIOENCODING": "utf-8"}
        self.store = Store(self.home)
        self.running: list[subprocess.Popen[bytes]] = []

    def start(self, steps: str, *arguments: str) -> subprocess.Popen[bytes]:
        with (self.folder / f"out-{len(self.running)}.txt").open("wb") as out:
            process = subprocess.Popen([sys.executable, str(self.folder / "driver.py"), str(self.folder), steps,
                                        *arguments], env=self.env, stdout=out, stderr=out, stdin=subprocess.DEVNULL)
        self.running.append(process)
        return process

    def scan(self, steps: str, *extra: str) -> subprocess.Popen[bytes]:
        return self.start(steps, "scan", str(self.project), *extra)

    def cli(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        """The real CLI, without fake steps."""
        return subprocess.run([sys.executable, "-m", "shrike", *arguments], env=self.env, cwd=self.folder, timeout=90,
                              capture_output=True, text=True, encoding="utf-8", stdin=subprocess.DEVNULL, check=False)

    def output(self, index: int = 0) -> str:
        return (self.folder / f"out-{index}.txt").read_text(encoding="utf-8", errors="replace")

    def scan_id(self) -> str:
        return wait_until(self.store.scans, what="the scan")[0]["scan_id"]

    def steps(self) -> dict:
        return {row["name"]: row for row in self.store.steps(self.scan_id())}

    def wait_for(self, name: str, status: str) -> dict:
        return wait_until(lambda: (row := self.steps().get(name)) and row["status"] == status and row,
                          what=f"{name} to be {status}\n{self.output(len(self.running) - 1)}")

    def calls(self) -> list[str]:
        log = self.folder / "calls.log"
        return log.read_text().split() if log.exists() else []

    def kill(self) -> None:
        """Kill only the Python process, abruptly. In a venv on Windows, Popen's child is just a launcher."""
        os.kill(int((self.folder / "driver.pid").read_text()), signal.SIGTERM if os.name == "nt" else signal.SIGKILL)
        self.running[-1].wait(30)

    def kill_server(self) -> None:
        pid = self.home / "temporal.pid"
        if pid.is_file():
            os.kill(int(pid.read_text()), signal.SIGTERM)
            pid.unlink()


@pytest.fixture
def lab(tmp_path):
    place = Lab(tmp_path, free_port())
    yield place
    for process in place.running:
        if process.poll() is None:
            place.kill()
    place.kill_server()


@pytest.mark.temporal
def test_scan_finds_reports_and_exits_with_2(lab):
    process = lab.scan("ok,find", "--output", str(lab.folder / "out dir"))
    assert process.wait(90) == 2, lab.output()
    assert (lab.folder / "out dir/report.json").read_text() == "completed", "the report sees the final status"
    assert lab.store.scan(lab.scan_id())["status"] == "completed"
    assert "1 high" in lab.output()
    listed = lab.cli("findings")
    assert "Bad [bold]thing[/bold]" in listed.stdout, "markup from findings is printed literally"
    # Nothing about the project may reach Temporal's history.
    database = b"".join(path.read_bytes() for path in lab.home.glob("temporal.db*"))
    assert b"run_step" in database and b"project dir" not in database and b"found one" not in database


@pytest.mark.temporal
def test_approval_from_another_process_continues_the_scan(lab):
    process = lab.scan("ok,ask")
    lab.wait_for("s.ask", "waiting")
    wait_until(lambda: lab.store.scan(lab.scan_id())["status"] == "waiting", what="the scan to be waiting")
    shown = lab.cli("questions").stdout
    assert "build_image" in shown and "docker build ." in shown and "\x1b" not in shown and "\\x1b[2J" in shown
    assert process.poll() is None
    answered = lab.cli("answer", "approve", "--note", "fine by me")
    assert answered.returncode == 0 and "no process" not in answered.stdout, answered.stdout + answered.stderr
    assert process.wait(60) == 0, lab.output()
    assert lab.calls().count("s.ask") == 2 and lab.calls().count("s.ok") == 1
    assert lab.cli("answer", "deny").returncode == 1, "nothing is pending any more"


@pytest.mark.temporal
def test_a_frozen_terminal_does_not_make_a_step_run_twice(lab):
    assert lab.scan("long").wait(120) == 0, lab.output()
    assert lab.calls().count("s.long") == 1 and lab.steps()["s.long"]["attempt"] == 1


@pytest.mark.temporal
def test_dynamic_steps_start_in_the_planned_order(lab):
    assert lab.scan("prioritize").wait(90) == 0, lab.output()
    started = [name for name in lab.calls() if name.startswith("d.")]
    # Two run at a time, so each pair may swap within itself.
    assert [set(started[:2]), set(started[2:])] == [{"d.c", "d.b"}, {"d.a", "d.d"}]


@pytest.mark.temporal
def test_a_step_that_disturbs_the_application_runs_by_itself_at_the_end(lab):
    assert lab.scan("prioritize,solo").wait(90) == 0, lab.output()  # the plan wants d.c first
    steps = {name: row for name, row in lab.steps().items() if name.startswith("d.")}
    alone = steps.pop("d.c")
    assert len(steps) == 3 and alone["started"] >= max(row["finished"] for row in steps.values())


@pytest.mark.temporal
def test_stopping_early_still_cleans_up_verifies_and_reports(lab):
    assert lab.scan("ok,prioritize", "--stop-after", "static").wait(90) == LIMITED, lab.output()
    assert lab.calls()[0] == "discover" and lab.calls()[-3:] == ["cleanup", "verify", "report"]
    assert not [name for name in lab.calls() if name.startswith("d.")]
    assert lab.steps()["d.a"]["status"] == "skipped"
    shown = lab.output()
    assert "Phases not run: dynamic" in shown and "not a full pass" in shown and "skipped" not in shown
    assert "Limited scan" in lab.cli("status").stdout and "  limited  " in lab.cli("history").stdout


@pytest.mark.temporal
def test_a_crash_in_shrike_is_explained_locally_and_kept_out_of_temporal(lab):
    assert lab.scan("ok,crash").wait(120) == 1, lab.output()
    file = f"runs/{lab.scan_id()}/logs/s.crash.crash.txt"
    assert "private-detail" in (lab.home / file).read_text(encoding="utf-8")
    assert lab.steps()["s.crash"]["status"] == "error" and lab.steps()["s.ok"]["status"] == "passed"
    assert f"Not covered: s.crash. Shrike could not run this step after several attempts. The error is in {file}" in lab.output()
    history = b"".join(path.read_bytes() for path in lab.home.glob("temporal.db*"))
    assert b"Could not run the step: RuntimeError" in history and b"private-detail" not in history


@pytest.mark.temporal
def test_headless_approval_is_blocked(lab):
    assert lab.scan("ok,ask", "--non-interactive").wait(90) == 1, lab.output()
    assert lab.steps()["s.ask"]["status"] == "blocked" and lab.calls().count("s.ask") == 1
    assert lab.store.scan(lab.scan_id())["status"] == "incomplete"
    assert "Not covered: s.ask" in lab.output()


@pytest.mark.temporal
@pytest.mark.parametrize("server_dies_too", [False, True])
def test_killed_cli_resumes_without_repeating_work(lab, server_dies_too):
    lab.scan("ok,hold")
    wait_until(lambda: "s.hold" in lab.calls(), what="the step to start")
    before = lab.wait_for("s.ok", "passed")
    lab.kill()
    if server_dies_too:
        lab.kill_server()
    assert lab.steps()["s.hold"]["status"] == "running", "the crash left the step unfinished"
    (lab.folder / "go").touch()
    assert lab.start("ok,hold", "resume").wait(120) == 0, lab.output(1)
    assert lab.steps()["s.ok"] == before
    calls = lab.calls()
    assert (calls.count("discover"), calls.count("s.ok"), calls.count("s.hold")) == (1, 1, 2)
    started = [json.loads(row["detail"])["step"] for row in lab.store.audit_log(lab.scan_id())
               if row["event"] == "step.started"]
    assert started.count("s.ok") == 1 and started.count("s.hold") == 2
    assert lab.store.scan(lab.scan_id())["status"] == "completed"


def ticking(lab) -> bool:
    ticks = lab.folder / "ticks"
    size = ticks.stat().st_size if ticks.exists() else 0
    time.sleep(0.6)
    return ticks.exists() and ticks.stat().st_size > size


@pytest.mark.temporal
def test_cancel_kills_the_tool_and_still_reports(lab):
    process = lab.scan("ok,tool,ask")
    lab.wait_for("s.ask", "waiting")
    wait_until(lambda: ticking(lab), what="the tool to run")
    result = lab.cli("cancel")
    assert result.returncode == 0, result.stdout + result.stderr
    assert process.wait(60) == 130, lab.output()
    assert not ticking(lab), "the child process is still alive"
    steps = lab.steps()
    assert steps["s.tool"]["status"] == "skipped" and "cancelled" in steps["s.tool"]["result"].reason
    assert steps["cleanup"]["status"] == "passed" and steps["report"]["status"] == "completed"
    assert "verify" not in lab.calls() and steps["verify"]["status"] == "skipped"
    report = lab.store.run_dir(lab.scan_id()) / "reports/report.json"
    assert report.read_text() == "cancelled"


@pytest.mark.temporal
def test_cancel_finishes_a_scan_whose_cli_is_gone(lab):
    lab.scan("hold")
    wait_until(lambda: "s.hold" in lab.calls(), what="the step to start")
    lab.kill()
    assert lab.start("hold", "cancel").wait(120) == 0, lab.output(1)
    assert lab.store.scan(lab.scan_id())["status"] == "cancelled"
    assert lab.steps()["report"]["status"] == "completed" and lab.calls().count("s.hold") == 1


@pytest.mark.temporal
def test_kill_switch_stops_everything_until_cleared(lab):
    process = lab.scan("tool")
    wait_until(lambda: ticking(lab), what="the tool to run")
    assert lab.cli("cancel", "--all").returncode == 0
    assert process.wait(60) == 130, lab.output()
    assert not ticking(lab)
    refused = lab.cli("scan", str(lab.project))
    assert refused.returncode == 1 and "cancel --clear" in refused.stderr
    assert lab.cli("cancel", "--clear").returncode == 0
    assert lab.scan("ok").wait(60) == 0, lab.output(1)


@pytest.mark.temporal
def test_ctrl_c_pauses_and_resume_continues(lab):
    process = lab.scan("ok,interrupt")
    assert process.wait(90) == 130, lab.output()
    scan_id = lab.scan_id()
    assert f"shrike resume {scan_id}" in lab.output()
    assert lab.steps()["s.interrupt"]["finished"] is None, "a result from an interrupted step is worthless"
    (lab.folder / "go").touch()
    assert lab.start("ok,interrupt", "resume", scan_id[:6]).wait(90) == 0, lab.output(1)
    assert lab.calls().count("s.ok") == 1 and lab.calls().count("s.interrupt") == 2


@pytest.mark.temporal
def test_answer_given_while_nothing_runs_is_used_on_resume(lab):
    lab.scan("ask")
    lab.wait_for("s.ask", "waiting")
    lab.kill()
    answered = lab.cli("answer", "deny")
    assert answered.returncode == 0
    assert lab.start("ask", "resume").wait(90) == 1, lab.output(1)
    assert lab.steps()["s.ask"]["result"].reason == "Denied by the user"


def test_account_passwords_are_masked_from_the_first_step(tmp_path, monkeypatch):
    from shrike import redaction
    from shrike.config import TestAccount
    from shrike.orchestration.runner import build_context

    monkeypatch.setattr(redaction, "_registered", frozenset())
    monkeypatch.setenv("SHRIKE_APP_MAILER", "Opaque-Mailer-Value")
    monkeypatch.setenv("SHRIKE_APP_MODE", "production")
    monkeypatch.setenv("DEMO_LOGIN", "correct horse battery")  # the name does not say that this is a secret
    store = Store(tmp_path / "home")
    target = tmp_path / "app"
    target.mkdir()
    config = Config(test_account=TestAccount(username="ada", password="${DEMO_LOGIN}"))
    scan_id = store.create_scan(target, "standard", config.model_dump_json(), {})
    assert "horse" in redaction.redact("typed correct horse battery")
    build_context(store, scan_id)
    assert "horse" not in redaction.redact("typed correct horse battery")
    assert redaction.redact("Opaque-Mailer-Value in production").endswith("] in production")
