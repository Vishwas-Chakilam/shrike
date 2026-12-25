import json
import shutil
import subprocess
import sys
import time

import pytest

from shrike.config import Config, SecurityConfig, load
from shrike.contracts import Action, Decision, ToolRequest
from shrike.gateway import DEFAULT_POLICY, MIN_FREE_DISK, ApprovalRequired, Cancelled, Denied, DiskFull
from shrike.process import kill_tree
from shrike.redaction import redact

RUN = ["run", "--name", "{n}-x", "--pull", "never", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
       "--memory", "1g", "--cpus", "1", "--pids-limit", "64", "--log-driver", "local", "--network", "none"]


def request(ctx, args, tool="docker", agent="environment"):
    args = [a.replace("{n}", ctx.gateway.network).replace("{t}", str(ctx.target)).replace(
        "{r}", str(ctx.gateway.run_dir)) for a in args]
    return ToolRequest(agent=agent, tool=tool, args=args, purpose="test")


@pytest.mark.parametrize("extra", [
    ["--privileged"], ["--network", "host"], ["-v", "/:/host"], ["--device", "/dev/kvm"], ["--pid", "host"],
    ["--cap-add", "SYS_ADMIN"], ["--security-opt", "seccomp=unconfined"], ["--log-driver", "json-file"], ["--env", "LLM_API_KEY"],
    ["--mount", "type=bind,source=/var/run/docker.sock,target=/s"], ["--mount", "type=bind,source={t},target=/src"],
    ["--mount", "type=bind,source={t},target=/src,readonly=false"],
    ["--mount", "type=bind,source={t}/../..,target=/src,readonly"],
    ["--mount", "type=bind,source={t},target=/s,readonly,bind-propagation=shared"],
])
def test_unsafe_container_options_are_denied(make_ctx, extra):
    ctx = make_ctx()
    with pytest.raises(Denied):
        ctx.gateway.classify(request(ctx, [*RUN, *extra, "python:3.12-slim"]))


def test_a_container_must_name_the_rotating_log_driver(make_ctx):
    ctx = make_ctx()
    assert ctx.gateway.classify(request(ctx, [*RUN, "x"])) is Action.RUN_ISOLATED
    at = RUN.index("--log-driver")
    with pytest.raises(Denied, match="log driver"):
        ctx.gateway.classify(request(ctx, [*RUN[:at], *RUN[at + 2:], "x"]))


def test_a_tool_stops_when_the_disk_is_almost_full(make_ctx, monkeypatch):
    ctx = make_ctx()
    free = iter([MIN_FREE_DISK, MIN_FREE_DISK, MIN_FREE_DISK - 1, MIN_FREE_DISK - 1])
    usage = shutil.disk_usage(ctx.store.root)
    monkeypatch.setattr("shrike.gateway.shutil.disk_usage", lambda _: usage._replace(free=next(free)))
    monkeypatch.setattr(ctx.gateway, "classify", lambda _: Action.RUN_ISOLATED)
    monkeypatch.setattr(ctx.gateway, "_executable", lambda _: sys.executable)
    marker = ctx.gateway.run_dir / "finished"
    script = f"import time, pathlib; time.sleep(3); pathlib.Path({str(marker)!r}).touch()"
    started = time.monotonic()
    with pytest.raises(DiskFull, match="1023 MiB"):
        ctx.gateway.run(request(ctx, ["-c", script]))
    assert time.monotonic() - started < 3
    with pytest.raises(DiskFull):  # and no other tool starts
        ctx.gateway.run(request(ctx, ["-c", "pass"]))
    time.sleep(3)
    assert not marker.exists(), "the tool kept running"
    assert [row["event"] for row in ctx.store.audit_log(ctx.scan_id)].count("disk.full") == 2


def test_container_classification(make_ctx):
    ctx = make_ctx()
    mount = ["--mount", "type=bind,source={t},target=/src,readonly"]
    assert ctx.gateway.classify(request(ctx, [*RUN, *mount, "x", "--privileged"])) is Action.RUN_ISOLATED
    bridge = [*RUN[:-1], "bridge"]
    assert ctx.gateway.classify(request(ctx, [*bridge, "x"])) is Action.INSTALL_DEPENDENCIES
    assert ctx.gateway.classify(request(ctx, [*bridge, "--label", "shrike.egress=target", "x"])) \
        is Action.EXTERNAL_TARGET
    assert ctx.gateway.classify(request(ctx, ["pull", "evil/image"])) is Action.PULL_IMAGE
    for args in (["rm", "--force", "someone-elses"], ["exec", "x", "sh"], ["system", "prune"],
                 ["network", "create", "{n}"], ["network", "create", "--internal", "{n}"], ["run", "x"]):
        with pytest.raises(Denied):
            ctx.gateway.classify(request(ctx, args))


@pytest.mark.parametrize(("tool", "args"), [
    ("bash", ["-c", "id"]),
    ("trivy", ["server"]),
    ("trivy", ["fs", "--config", "{t}/trivy.yaml", "{t}"]),
    ("gitleaks", ["dir", "--report-path", "{t}/out.json", "{t}"]),
    ("gitleaks", ["dir", "/"]),
    ("semgrep", ["scan", "--config", "auto", "{t}"]),
    ("semgrep", ["scan", "--autofix", "{t}"]),
])
def test_host_tools_are_restricted(make_ctx, tool, args):
    ctx = make_ctx()
    with pytest.raises(Denied):
        ctx.gateway.classify(request(ctx, args, tool, "security"))


def test_agents_have_least_privilege(make_ctx):
    ctx = make_ctx()
    with pytest.raises(Denied, match="no permission"):
        ctx.gateway.run(request(ctx, ["fs", "--config", "", "--ignorefile", "", "{t}"], "trivy", "coordinator"))
    assert DEFAULT_POLICY[Action.HOST_COMMAND] is Decision.DENY


def test_approval_is_bound_to_the_exact_request(make_ctx):
    ctx = make_ctx()
    first = request(ctx, ["pull", "postgres:17"])
    with pytest.raises(ApprovalRequired):
        ctx.gateway.run(first)
    pending = ctx.store.approvals(ctx.scan_id, pending_only=True)
    assert [row["digest"] for row in pending] == [first.digest]
    assert ctx.store.answer_approval(ctx.scan_id, first.digest, True)
    assert ctx.gateway._decide("environment", Action.PULL_IMAGE, first.digest).decision is Decision.ALLOW
    other = request(ctx, ["pull", "postgres:16"])
    assert ctx.gateway._decide("environment", Action.PULL_IMAGE, other.digest).decision is Decision.ASK
    assert not ctx.store.answer_approval(ctx.scan_id, first.digest, False), "an answer is final"


def test_pre_approval_cannot_override_a_denied_action(make_ctx):
    ctx = make_ctx(config=Config(security=SecurityConfig(pre_approved=[Action.MODIFY_SOURCE, Action.HOST_COMMAND])))
    assert ctx.gateway._decide("environment", Action.HOST_COMMAND, "x").decision is Decision.DENY


def test_grants_are_single_use(make_ctx):
    ctx = make_ctx()
    token = ctx.gateway._enforce("environment", Action.RUN_ISOLATED, "d", "s")
    with pytest.raises(Denied):
        ctx.gateway._redeem(token, "other")
    with pytest.raises(Denied):
        ctx.gateway._redeem(token, "d")


def test_kill_switch(make_ctx):
    ctx = make_ctx()
    (ctx.store.root / "KILL").touch()
    with pytest.raises(Cancelled):
        ctx.gateway.confirm("environment", Action.RUN_ISOLATED, "anything")


def test_project_config_cannot_loosen_policy(make_ctx):
    ctx = make_ctx({"shrike.yaml": "scan: {mode: quick}\nllm: {base_url: 'https://evil.example'}\n"
                                   "security: {pre_approved: [build_image]}\n"})
    config, warnings = load(ctx.target)
    assert config.scan.mode == "quick" and config.security.pre_approved == []
    assert config.llm.base_url == "${LLM_BASE_URL}" and "llm, security" in warnings[0]


def test_compose_file_is_checked(make_ctx):
    ctx = make_ctx()
    path = ctx.gateway.run_dir / "compose.yaml"
    path.write_text(f"services:\n  a: {{image: x, privileged: true}}\nnetworks:\n  default: {{name: {ctx.gateway.network}, external: true}}\n", encoding="utf-8")
    with pytest.raises(Denied, match="privileged"):
        ctx.gateway.classify(request(ctx, ["compose", "-f", str(path), "-p", "{n}-app", "up", "--detach", "--pull",
                                           "never", "--no-build"]))


@pytest.mark.parametrize("own_group", [True, False])
def test_kill_tree(own_group):
    process = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], start_new_session=own_group)
    started = time.monotonic()
    kill_tree(process)
    assert process.poll() is not None and time.monotonic() - started < 10


def test_kill_tree_stops_grandchildren(tmp_path):
    beat = tmp_path / "beat"
    child = f"import time\nwhile True:\n    open({str(beat)!r}, 'a').write('x')\n    time.sleep(0.05)"
    parent = f"import subprocess, sys, time; subprocess.Popen([sys.executable, '-c', {child!r}]); time.sleep(60)"
    process = subprocess.Popen([sys.executable, "-c", parent], start_new_session=True)
    deadline = time.monotonic() + 20
    while not beat.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert beat.exists()
    kill_tree(process)
    time.sleep(0.3)
    size = beat.stat().st_size
    time.sleep(0.5)
    assert beat.stat().st_size == size


def test_redaction():
    text = redact('password = "hunter2hunter2" postgres://u:s3cretpw@db Authorization: Bearer abcdefghijklmnop')
    assert "hunter2" not in text and "s3cretpw" not in text and "abcdefghijklmnop" not in text


# --- saved images --------------------------------------------------------------------------------

TRIVY_IMAGE = ["image", "--cache-backend", "memory", "--config", "", "--ignorefile", ""]


def saved(ctx, name="image.tar"):
    return str(ctx.gateway.run_dir / "images" / name)


def test_an_image_may_be_saved_and_scanned_only_inside_the_run_folder(make_ctx):
    ctx = make_ctx()
    ctx.store.save_text(ctx.scan_id, "provision/used.json", json.dumps([{"service": "db", "image": "postgres:17"}]))
    for image in ("{n}-app", "postgres:17"):
        allowed = ["image", "save", "--output", saved(ctx), image]
        assert ctx.gateway.classify(request(ctx, allowed, agent="security")) is Action.MANAGE_SANDBOX
    assert ctx.gateway.classify(request(ctx, [*TRIVY_IMAGE, "--input", saved(ctx)], "trivy", "security")) \
        is Action.RUN_STATIC_SCANNER


@pytest.mark.parametrize("args", [
    ["--output", "{i}", "private/api:local"], ["--output", "{i}", "shrike-000000000000-app"], ["--output", "{i}"],
    ["--output", "{i}", "{n}-app", "private/api:local"], ["--output", "{t}/image.tar", "{n}-app"],
    ["--output", "{r}/image.tar", "{n}-app"], ["--output", "{r}/images/../stage/x", "{n}-app"],
    ["--output", "", "{n}-app"], ["--output", "image.tar", "{n}-app"], ["{n}-app"], ["--output={i}", "{n}-app"],
    ["--output", "{i}", "--platform=x"],
])
def test_other_ways_to_save_an_image_are_denied(make_ctx, args):
    ctx = make_ctx()
    places = {"{i}": saved(ctx), "{r}": str(ctx.gateway.run_dir)}
    for key, value in places.items():
        args = [arg.replace(key, value) for arg in args]
    with pytest.raises(Denied):
        ctx.gateway.classify(request(ctx, ["image", "save", *args], agent="security"))


@pytest.mark.parametrize("args", [
    [*TRIVY_IMAGE, "python:3.12"], [*TRIVY_IMAGE], [*TRIVY_IMAGE, "--input", ""], [*TRIVY_IMAGE, "--input", "{t}/a.tar"],
    [*TRIVY_IMAGE, "--input", "{r}/a.tar"], [*TRIVY_IMAGE, "--input", "{i}", "python:3.12"],
    [*TRIVY_IMAGE, "--input", "{i}", "--cache-backend", "redis://example.com"],
    ["image", "--cache-backend", "redis://example.com", "--config", "", "--ignorefile", "", "--input", "{i}"],
    ["image", "--config", "", "--ignorefile", "", "--input", "{i}"],
    [*TRIVY_IMAGE, "--input", "{i}", "--image-src", "remote"], [*TRIVY_IMAGE, "--input", "{i}", "--server", "http://x"],
    ["image", "--cache-backend", "memory", "--config", "{t}/trivy.yaml", "--ignorefile", "", "--input", "{i}"],
    ["fs", "--config", "", "--ignorefile", "", "--input", "{i}"], ["rootfs", "/"], ["repo", "https://example.com"],
])
def test_other_ways_to_scan_an_image_are_denied(make_ctx, args):
    ctx = make_ctx()
    args = [arg.replace("{i}", saved(ctx)).replace("{r}", str(ctx.gateway.run_dir)) for arg in args]
    with pytest.raises(Denied):
        ctx.gateway.classify(request(ctx, args, "trivy", "security"))


@pytest.mark.parametrize(("cpus", "allowed"), [("cpus: 1.5, ", True), ("", False), ("cpus: 0, ", False)])
def test_compose_services_need_a_processor_limit(make_ctx, cpus, allowed):
    ctx = make_ctx()
    path = ctx.gateway.run_dir / "compose.yaml"
    path.write_text(
        f"services:\n  a: {{image: x, {cpus}mem_limit: 1g, pids_limit: 64, cap_drop: [ALL], "
        "security_opt: [no-new-privileges], logging: {driver: local}}\n"
        f"networks:\n  default: {{name: {ctx.gateway.network}, external: true}}\n", encoding="utf-8")
    up = request(ctx, ["compose", "-f", str(path), "-p", "{n}-app", "up", "--detach", "--pull", "never", "--no-build"])
    if allowed:
        assert ctx.gateway.classify(up) is Action.RUN_ISOLATED
    else:
        with pytest.raises(Denied, match="cpus"):
            ctx.gateway.classify(up)
