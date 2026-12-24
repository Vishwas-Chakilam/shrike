import subprocess

import pytest

from shrike.contracts import ToolOutcome
from shrike.gateway import ToolUnavailable
from shrike.sandbox import Sandbox, cleanup
from shrike.toolspecs import PYTHON_IMAGE


def docker(*args):
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=60, check=False)


@pytest.mark.docker
def test_cleanup_after_cancel_removes_only_this_scans_resources(make_ctx):
    ctx = make_ctx()
    sandbox = Sandbox(ctx.gateway, "environment")
    sandbox.ensure_network()
    sandbox.ensure_image(PYTHON_IMAGE)
    mine, other = f"{ctx.gateway.network}-app:latest", "shrike-000000000000-app:latest"
    try:
        for tag in (mine, other):
            assert docker("tag", PYTHON_IMAGE, tag).returncode == 0
        assert sandbox.run("sleeper", PYTHON_IMAGE, ["sleep", "60"], "Sleep", network="app",
                           detach=True).exit_code == 0
        ctx.cancel.set()  # cleanup must work even though the gateway now refuses everything
        assert cleanup(ctx.gateway) == [sandbox.name("sleeper")]
        assert docker("image", "inspect", mine).returncode != 0
        assert docker("network", "inspect", ctx.gateway.network).returncode != 0
        assert docker("image", "inspect", other).returncode == 0
        assert docker("image", "inspect", PYTHON_IMAGE).returncode == 0
    finally:
        docker("image", "rm", other)


@pytest.mark.parametrize(("version", "ok"), [
    ("28.0.0", True), ("29.10.2", True), ("27.5.1", False), ("20.10.24+dfsg1", False), ("", False), ("dev", False)])
def test_old_docker_is_refused(make_ctx, monkeypatch, tmp_path, version, ok):
    sandbox = Sandbox(make_ctx().gateway, "environment")
    (tmp_path / "out").write_text(f"{version}\n", encoding="utf-8")
    monkeypatch.setattr(sandbox, "docker", lambda *_: ToolOutcome(
        exit_code=0, stdout_path=str(tmp_path / "out"), stderr_path="", duration_s=0))
    if ok:
        assert sandbox.check() == version
    else:
        with pytest.raises(ToolUnavailable, match="28 or later"):
            sandbox.check()


def test_no_network_is_created_on_old_docker(make_ctx, monkeypatch, tmp_path):
    sandbox, calls = Sandbox(make_ctx().gateway, "browser"), []
    (tmp_path / "out").write_text("27.5.1\n", encoding="utf-8")

    def docker(args, *_):
        calls.append(args[:2])
        return ToolOutcome(exit_code=1 if args[0] == "network" else 0, stdout_path=str(tmp_path / "out"),
                           stderr_path=str(tmp_path / "out"), duration_s=0)

    monkeypatch.setattr(sandbox, "docker", docker)
    with pytest.raises(ToolUnavailable, match="28 or later"):
        sandbox.ensure_network()
    assert ["network", "create"] not in calls
