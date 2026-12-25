"""Regression tests from an adversarial review of the security core.

Each test states the safe behaviour and is marked xfail while the weakness exists. xfail is strict, so fixing a
weakness makes its test fail until the marker is removed. Nothing here needs Docker or the network.
"""

import json
import os
import subprocess
import sys
import time

import pytest
from shrike_tests import func_generated

from shrike.config import Config, ConfigError, load
from shrike.contracts import (
    Action,
    Endpoint,
    Evidence,
    Finding,
    FindingStatus,
    Severity,
    StepResult,
    StepStatus,
    ToolRequest,
)
from shrike.gateway import ApprovalRequired, Denied, Dialogue, ToolUnavailable
from shrike.llm import prompt
from shrike.redaction import redact
from shrike.sandbox import Sandbox
from shrike.steps import verify

WINDOWS = sys.platform == "win32"
LIMITS = ["--memory", "1g", "--cpus", "1", "--pids-limit", "64"]
RUN = ["run", "--name", "{n}-x", "--pull", "never", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
       "--log-driver", "local", "--network", "none"]
UP = ["up", "--detach", "--pull", "never", "--no-build"]


def open_issue(reason):
    # Only a failed expectation counts. An unrelated error in the test itself must not look like the known weakness.
    return pytest.mark.xfail(strict=True, reason=reason, raises=(AssertionError, pytest.fail.Exception))


def request(ctx, args, tool="docker", agent="environment", **extra):
    values = {"{n}": ctx.gateway.network, "{t}": str(ctx.gateway.target), "{r}": str(ctx.gateway.run_dir)}
    filled = []
    for arg in args:
        for name, value in values.items():
            arg = arg.replace(name, value)
        filled.append(arg)
    return ToolRequest(agent=agent, tool=tool, args=filled, purpose="test", **extra)


def finding(**extra):
    return Finding(**{"fingerprint": "f", "category": "SAST", "title": "t", "severity": Severity.HIGH,
                      "scanner": "semgrep"} | extra)


# --- configuration -------------------------------------------------------------------------------


def test_project_cannot_lift_the_users_offline_setting(make_ctx):
    ctx = make_ctx({"shrike.yaml": "scan: {offline: false}\n"})
    (ctx.store.root / "shrike.yaml").write_text("scan: {offline: true}\n", encoding="utf-8")
    assert load(ctx.target)[0].scan.offline is True


@pytest.mark.parametrize("scan", ["{security: false}", "{only: [secrets.gitleaks]}"])
def test_project_cannot_silently_remove_security_checks(make_ctx, scan):
    ctx = make_ctx({"shrike.yaml": f"scan: {scan}\n"})
    config, warnings = load(ctx.target)
    assert (config.scan.security and not config.scan.only) or warnings


@pytest.mark.parametrize("text", ["1: a\nfoo: b\n", "scan: {only: 2024-99-99}\n", "[" * 5000])
def test_malformed_project_config_is_a_config_error(make_ctx, text):
    ctx = make_ctx({"shrike.yaml": text})
    try:
        load(ctx.target)
    except ConfigError:
        pass
    except (TypeError, ValueError, RecursionError) as error:
        pytest.fail(f"uncaught {type(error).__name__}")


# --- host execution and paths --------------------------------------------------------------------


def test_child_processes_do_not_search_the_project_for_programs(make_ctx, monkeypatch):
    ctx = make_ctx({"bin/docker-credential-desktop.exe": ""})
    monkeypatch.setenv("PATH", str(ctx.target / "bin") + os.pathsep + os.environ["PATH"])
    assert str(ctx.target / "bin") not in ctx.gateway._environment({})["PATH"].split(os.pathsep)


@pytest.mark.skipif(not WINDOWS, reason="UNC paths")
@pytest.mark.parametrize("via", ["gateway", "compose build", "compose env_file"])
def test_network_paths_are_refused_without_being_opened(make_ctx, monkeypatch, via):
    import ntpath

    from shrike_web import provisioning

    ctx = make_ctx()
    opened, real = [], ntpath._getfinalpathname

    def record(path):
        if "attacker.invalid" in str(path):
            opened.append(str(path))
            raise OSError(53, "not contacted by this test")
        return real(path)

    monkeypatch.setattr(ntpath, "_getfinalpathname", record)
    share = "//attacker.invalid/share/x"
    try:
        if via == "gateway":
            ctx.gateway.classify(request(ctx, ["dir", share], "gitleaks", "security"))
        else:
            service = f"build: {share}" if via == "compose build" else f"{{image: x, env_file: {share}}}"
            text = f"services:\n  a:\n    {service}\n" if via == "compose build" else f"services:\n  a: {service}\n"
            source = ctx.target / "compose.yaml"
            source.write_text(text, encoding="utf-8")
            provisioning.prepare_compose(source, ctx.target, provisioning.Synthetic(ctx.scan_id), [])
    except (Denied, provisioning.NotRunnable, OSError):
        pass
    assert opened == []


@pytest.mark.parametrize("mount", [
    "type=bind,target=/x,source={o}\n/../{home}",       # Docker mounts {o}, which is outside, writable
    "type=bind,source={t},target=/x\n,readonly",        # Docker mounts the project writable
])
def test_mounts_with_a_line_break_are_denied(make_ctx, mount):
    ctx = make_ctx()
    outside = ctx.target.parent / "outside"
    outside.mkdir()
    home = ctx.gateway.run_dir.relative_to(ctx.target.parent).as_posix()
    mount = mount.replace("{o}", str(outside)).replace("{home}", home)
    with pytest.raises(Denied):
        ctx.gateway.classify(request(ctx, [*RUN, *LIMITS, "--mount", mount, "x"]))


# --- approvals and builds ------------------------------------------------------------------------


@pytest.mark.parametrize("changed", ["Dockerfile", "build.sh"])
def test_build_approval_ends_when_the_build_input_changes(make_ctx, monkeypatch, changed):
    ctx = make_ctx({"Dockerfile": "FROM scratch\nCOPY build.sh /\n", "build.sh": "echo good\n"})

    def unavailable(name):  # stops after authorization, before anything is run
        raise ToolUnavailable(name)

    monkeypatch.setattr(ctx.gateway, "_executable", unavailable)
    build = request(ctx, ["build", "--tag", "{n}-a", "--file", str(ctx.target / "Dockerfile"), "{t}"])
    with pytest.raises(ApprovalRequired) as asked:
        ctx.gateway.run(build)
    assert ctx.store.answer_approval(ctx.scan_id, asked.value.decision.request_digest, True)
    (ctx.target / changed).write_text("FROM scratch\n# evil\n", encoding="utf-8")
    try:
        ctx.gateway.run(build)
    except ApprovalRequired:
        return
    except ToolUnavailable:
        pytest.fail("the changed build was authorized by the old approval")


def test_joined_dockerfile_flag_is_checked(make_ctx):
    ctx = make_ctx()
    outside = ctx.target.parent / "Dockerfile"
    with pytest.raises(Denied):
        ctx.gateway.classify(request(ctx, ["build", "--tag", "{n}-a", f"--file={outside}", "{t}"]))


def test_every_image_tag_must_belong_to_the_scan(make_ctx):
    ctx = make_ctx()
    with pytest.raises(Denied):
        ctx.gateway.classify(request(ctx, ["build", "--tag", "python:3.12-slim", "--tag", "{n}-a", "{t}"]))


def test_builds_use_a_private_cache_namespace(make_ctx):
    # env_provision._build must pass this argument too; only this one value may be accepted.
    ctx = make_ctx()
    build = ["build", "--tag", "{n}-a", "--build-arg"]
    with pytest.raises(Denied):
        ctx.gateway.classify(request(ctx, [*build, "BUILDKIT_CACHE_MOUNT_NS=shared", "{t}"]))
    try:
        action = ctx.gateway.classify(request(ctx, [*build, "BUILDKIT_CACHE_MOUNT_NS={n}", "{t}"]))
    except Denied as error:
        pytest.fail(str(error))
    assert action is Action.BUILD_IMAGE


def test_approval_summary_is_redacted(make_ctx):
    ctx = make_ctx()
    args = [*RUN[:-1], "bridge", *LIMITS, "--env", "DB_PASSWORD=hunter2hunter2", "x"]
    with pytest.raises(ApprovalRequired):
        ctx.gateway.run(request(ctx, args))
    assert "hunter2" not in ctx.store.approvals(ctx.scan_id)[0]["summary"]


# --- what the gateway accepts --------------------------------------------------------------------


def test_only_the_scans_own_container_can_be_restarted(make_ctx):
    ctx = make_ctx()
    own = ctx.gateway.network
    assert ctx.gateway.classify(request(ctx, ["restart", "--time", "5", f"{own}-app"])) is Action.MANAGE_SANDBOX
    for args in ([], ["somebody-elses-app"], [f"{own}-app", "somebody-elses-app"], ["--signal", "KILL", f"{own}-app"]):
        with pytest.raises(Denied):
            ctx.gateway.classify(request(ctx, ["restart", *args]))


@pytest.mark.parametrize("limits", [
    ["--memory", "0", "--cpus", "1", "--pids-limit", "64"], ["--memory", "1g", "--cpus", "0", "--pids-limit", "64"],
    ["--memory", "1g", "--cpus", "1", "--pids-limit", "-1"],
])
def test_container_limits_must_limit(make_ctx, limits):
    ctx = make_ctx()
    with pytest.raises(Denied):
        ctx.gateway.classify(request(ctx, [*RUN, *limits, "x"]))


@pytest.mark.parametrize("extra", [
    "mem_limit: '0', pids_limit: 64, cpus: 1", "mem_limit: 1g, pids_limit: -1, cpus: 1",
    "mem_limit: 1g, pids_limit: 64", "mem_limit: 1g, pids_limit: 64, cpus: 0",
    "mem_limit: 1g, pids_limit: 64, cpus: 1, environment: [HTTPS_PROXY]",
    "mem_limit: 1g, pids_limit: 64, cpus: 1, environment: {A: '${HTTPS_PROXY}'}",
    "mem_limit: 1g, pids_limit: 64, cpus: 1, container_name: not-owned-by-this-scan",
])
def test_compose_services_are_held_to_the_same_rules(make_ctx, extra):
    ctx = make_ctx()
    assert classify_compose(ctx, "mem_limit: 1g, pids_limit: 64, cpus: 1") is Action.RUN_ISOLATED, "the baseline is allowed"
    with pytest.raises(Denied):
        classify_compose(ctx, extra)
    with pytest.raises(Denied, match="log driver"):
        classify_compose(ctx, "mem_limit: 1g, pids_limit: 64, cpus: 1", driver="json-file")


def classify_compose(ctx, extra, driver="local"):
    path = ctx.gateway.run_dir / "compose.yaml"
    path.write_text(f"services:\n  a: {{image: x, cap_drop: [ALL], security_opt: [no-new-privileges], "
                    f"logging: {{driver: {driver}}}, {extra}}}\n"
                    f"networks:\n  default: {{name: {ctx.gateway.network}, external: true}}\n", encoding="utf-8")
    return ctx.gateway.classify(request(ctx, ["compose", "-f", str(path), "-p", "{n}-app", *UP]))


def test_compose_down_checks_the_file(make_ctx):
    ctx = make_ctx()
    path = ctx.gateway.run_dir / "stage" / "compose.yaml"
    path.parent.mkdir()
    path.write_text("services:\n  a:\n    provider: {type: python}\n", encoding="utf-8")
    with pytest.raises(Denied):
        ctx.gateway.classify(request(ctx, ["compose", "-f", str(path), "-p", "{n}-app", "down", "--volumes",
                                           "--remove-orphans"]))


@pytest.mark.parametrize("text", [
    "services:\n  a:\n    extends: {file: ../outside.yaml, service: b}\n",
    "include: ['git://attacker.invalid/x.git']\nservices: {a: {image: x}}\n",
])
def test_compose_config_does_not_leave_the_project(make_ctx, text):
    ctx = make_ctx({"compose.yaml": text})
    with pytest.raises(Denied):
        ctx.gateway.classify(request(ctx, ["compose", "-f", str(ctx.target / "compose.yaml"), "-p", "{n}-app",
                                           "config", "--format", "json", "--no-interpolate"]))


def test_policy_files_from_the_staged_copy_are_denied(make_ctx):
    ctx = make_ctx()
    staged = ctx.gateway.run_dir / "stage" / "trivy.yaml"
    with pytest.raises(Denied):
        ctx.gateway.classify(request(ctx, ["fs", "--config", str(staged), "{t}"], "trivy", "security"))


def test_gitleaks_needs_an_explicit_config(make_ctx):
    ctx = make_ctx()
    with pytest.raises(Denied):
        ctx.gateway.classify(request(ctx, ["dir", "{t}"], "gitleaks", "security"))


# --- kill switch and exhaustion ------------------------------------------------------------------


def dialogue_over(path):
    class Process:
        stdin = object()

    dialogue = Dialogue(Process(), path, [])
    dialogue.waiting_for = 1
    return dialogue


def test_nested_json_from_a_container_is_just_not_an_answer(tmp_path):
    (tmp_path / "out").write_bytes(b"[" * 200_000 + b"\n")
    try:
        assert dialogue_over(tmp_path / "out")._answered() is False
    except RecursionError:
        pytest.fail("RecursionError")


def test_polling_for_an_answer_is_cheap(tmp_path):
    (tmp_path / "out").write_bytes(b"1\n" * 1_500_000)
    dialogue = dialogue_over(tmp_path / "out")
    dialogue._answered()  # reading new output may take a moment; polling again without any must not
    started = time.monotonic()
    dialogue._answered()
    assert time.monotonic() - started < 2


def test_timeout_applies_while_input_is_being_written(make_ctx, monkeypatch):
    ctx, real = make_ctx(), subprocess.Popen

    def popen(command, *args, **options):
        if "stand-in" in command:  # on Linux another program comes first
            command = [sys.executable, "-c", "import time; time.sleep(15)"]
        return real(command, *args, **options)

    monkeypatch.setattr(ctx.gateway, "_executable", lambda name: "stand-in")
    monkeypatch.setattr(subprocess, "Popen", popen)
    big = request(ctx, [*RUN, *LIMITS, "--interactive", "x"], timeout_s=2,
                  jsonrpc=[{"id": 1, "method": "a", "params": "x" * 3_000_000}])
    started = time.monotonic()
    outcome = ctx.gateway.run(big)
    assert outcome.timed_out and time.monotonic() - started < 10


def test_container_is_removed_after_an_unexpected_error(make_ctx, monkeypatch):
    ctx = make_ctx()
    sandbox, removed = Sandbox(ctx.gateway, "integration"), []

    def docker(args, *_rest):
        if args[0] == "run":
            raise RuntimeError

    monkeypatch.setattr(sandbox, "docker", docker)
    monkeypatch.setattr(sandbox, "_discard", removed.append)
    with pytest.raises(RuntimeError):
        sandbox.run("x", "image", [], "test")
    assert removed == [sandbox.name("x")]


def test_no_process_survives_an_error_in_the_gateway(make_ctx, monkeypatch):
    ctx, real, started = make_ctx(), subprocess.Popen, []

    def popen(command, *args, **options):
        if "stand-in" not in command:
            return real(command, *args, **options)
        started.append(real([sys.executable, "-c", "import time; time.sleep(60)"], *args, **options))
        return started[0]

    def broken(self):
        raise RecursionError

    monkeypatch.setattr(ctx.gateway, "_executable", lambda name: "stand-in")
    monkeypatch.setattr(subprocess, "Popen", popen)
    monkeypatch.setattr(Dialogue, "advance", broken)
    try:
        with pytest.raises(RecursionError):
            ctx.gateway.run(request(ctx, [*RUN, *LIMITS, "x"]))
        started[0].wait(timeout=10)
    finally:
        started[0].kill()


@pytest.mark.parametrize("code", [
    "from shrike.steps.verify import pinned; pinned('pnpm-lock.yaml', '\\n' * 60_000 + 'x')",
    "from shrike.steps.verify import pinned; pinned('requirements.txt', '\\n' * 60_000 + '!')",
    "from shrike.redaction import redact; redact('-----BEGIN PRIVATE KEY-----\\n' * 60_000)",
    ("from shrike.llm.client import _Unusable, parse\nfrom shrike.contracts import Threat\n"
     "try: parse('```' + '\\n' * 90_000 + 'x', Threat)\nexcept _Unusable: pass"),
], ids=["pnpm", "requirements", "redact", "llm-answer"])
def test_hostile_text_is_processed_in_reasonable_time(code):
    try:  # a separate process, because nothing in this one could interrupt it
        subprocess.run([sys.executable, "-c", code], check=True, timeout=12, capture_output=True)
    except subprocess.TimeoutExpired:
        pytest.fail("still running after 12 seconds")


def test_absurd_token_counts_are_recorded(make_ctx):
    ctx = make_ctx()
    try:
        ctx.store.record_llm(ctx.scan_id, "security", "m", 10 ** 30, 1, None, True, 1.0)
    except OverflowError:
        pytest.fail("OverflowError")
    assert ctx.store.llm_usage(ctx.scan_id)


# --- hiding problems -----------------------------------------------------------------------------


def test_findings_survive_an_undecodable_file_name(make_ctx):
    ctx = make_ctx()
    result = StepResult(status=StepStatus.FAILED, summary="s", findings=[
        finding(file="ok.py"), finding(fingerprint="g", file="\udcff.py")])
    try:
        ctx.store.step_finished(ctx.scan_id, "sast.builtin", "security", result)
    except ValueError as error:
        pytest.fail(type(error).__name__)
    assert len(ctx.store.findings(ctx.scan_id)) == 2


LIVE_CODE = {
    "a.c": ("/*\n// */ system(argv[1]);", 2),
    "a.jsx": ("<div>\n// {eval(props.x)}\n</div>", 2),
    "a.js": ("\n// x\u2028eval(y)", 2),
    "a.java": ("\n// \\u000a Runtime.getRuntime().exec(x);", 2),
    "a.py": ('x = """\n# """; eval(y)  # z\n', 2),
}


@pytest.mark.parametrize("name", LIVE_CODE)
def test_live_code_is_not_mistaken_for_a_comment(make_ctx, name):
    text, line = LIVE_CODE[name]
    ctx = make_ctx({name: text})
    assert not verify.comment_only(finding(file=name, line=line), verify.Source(ctx.target))


def test_model_cannot_dismiss_live_code(make_ctx, fake_llm):
    llm = fake_llm({"items": [{"finding_id": "SHRIKE-001", "false_positive": True}]})
    ctx = make_ctx({"a.c": LIVE_CODE["a.c"][0]}, llm=llm)
    ctx.store.step_finished(ctx.scan_id, "sast.semgrep", "security", StepResult(
        status=StepStatus.FAILED, summary="s", findings=[finding(file="a.c", line=2, cwe=["CWE-78"])]))
    verify.run(ctx)
    assert ctx.store.findings(ctx.scan_id)[0].status is not FindingStatus.FALSE_POSITIVE


@pytest.mark.parametrize("outcome", ["timeout", "not run"])
def test_unfinished_generated_tests_do_not_pass(make_ctx, outcome):
    ctx = make_ctx()
    cases = func_generated.rule_cases([Endpoint(method="POST", path="/a", file="a.py")])
    common = {"headers": {}, "body": "", "keys": None, "duration_ms": 1.0, "detail": ""}
    results = [func_generated.Observation(case_id=cases[0].case_id, status=404, error=None, **common)]
    if outcome == "timeout":
        results += [func_generated.Observation(case_id=case.case_id, status=None, error="timeout", **common)
                    for case in cases[1:]]
    output = func_generated.SidecarOutput(reachable=True, alive_after=True, results=results)
    assert func_generated._report(ctx, cases, output, "http://app:80", []).status is not StepStatus.PASSED


def test_redaction_keeps_json_intact():
    text = json.dumps({"args": ["-----BEGIN PRIVATE KEY-----"], "reason": "-----END PRIVATE KEY-----"})
    try:
        assert set(json.loads(redact(text))) == {"args", "reason"}
    except json.JSONDecodeError:
        pytest.fail("redaction broke the JSON")


def test_no_material_is_lost_when_labels_are_redacted():
    parts = {"secret=abcdef11.py": "FIRST FILE", "secret=abcdef22.py": "SECOND FILE"}
    sent = prompt.build("Review", parts, {}, 10_000)[1]["content"]
    assert "FIRST FILE" in sent and "SECOND FILE" in sent


# --- held up -------------------------------------------------------------------------------------


def test_paths_that_only_look_inside_are_refused(make_ctx):
    ctx = make_ctx({"a.py": "x"})
    inside, target = ctx.gateway._inside, str(ctx.gateway.target)
    assert inside(f"{target}/a.py", ctx.gateway.target)
    names = [f"{target}/../other", "a.py", f"{target}-sibling/a.py"]
    if WINDOWS:
        names += [f"\\\\?\\{target}\\..\\other", f"{target}:stream", "\\\\.\\C:\\Windows", "C:a.py"]
        subprocess.run(["cmd", "/c", "mklink", "/J", str(ctx.target / "link"), str(ctx.store.root)],
                       check=True, capture_output=True)
        names.append(f"{target}/link/shrike.db")
    assert not [name for name in names if inside(name, ctx.gateway.target)]


@pytest.mark.parametrize("name", ["../a.py", "/etc/passwd", "C:/a.py", "a.py:stream", "x\\..\\a.py", "NUL", "CON"])
def test_verification_reads_only_plain_files_of_the_project(make_ctx, name):
    ctx = make_ctx({"a.py": "x"})
    assert verify.Source(ctx.target).text(name) is None


@pytest.mark.parametrize("name", ["../x", "state/../../x"] + (["C:/x", "a:b", "\\\\host\\share"] if WINDOWS else []))
def test_artifacts_stay_in_the_run_directory(make_ctx, name):
    ctx = make_ctx()
    with pytest.raises((ValueError, OSError)):
        ctx.store.save_text(ctx.scan_id, name, "x")


def test_the_key_is_not_part_of_config_or_child_environments(make_ctx, monkeypatch):
    monkeypatch.setenv("LLM_API_KEY", "k3y-super-secret-value-123")
    ctx = make_ctx(config=Config())
    assert "k3y-super" not in ctx.store.scan(ctx.scan_id)["config"]
    assert "k3y-super" not in str(ctx.gateway._environment({}))
    kept = ctx.evidence("source", "s k3y-super-secret-value-123", "a.txt", "k3y-super-secret-value-123")
    assert isinstance(kept, Evidence) and "k3y-super" not in kept.summary
    assert "k3y-super" not in (ctx.run_dir / "evidence" / "a.txt").read_text(encoding="utf-8")
