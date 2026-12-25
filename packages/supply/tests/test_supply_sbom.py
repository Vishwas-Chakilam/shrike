import json
import shutil
from pathlib import Path

import pytest
from shrike_supply import STEPS, command, licenses, sbom, trivy
from shrike_supply.project import gaps as gaps_of
from shrike_supply.project import walk
from typer.testing import CliRunner

from shrike.contracts import StepResult, StepStatus, ToolOutcome, ToolRequest
from shrike.gateway import Denied
from shrike.orchestration import commands

needs_trivy = pytest.mark.skipif(shutil.which("trivy") is None, reason="trivy is not installed")
LOCK = json.dumps({"name": "demo", "version": "1.0.0", "lockfileVersion": 3, "packages": {
    "": {"name": "demo", "version": "1.0.0", "dependencies": {"left": "1.0.0"}},
    "node_modules/left": {"version": "1.0.0", "license": "MIT", "resolved": "https://me:" + "hunter2x9" + "@npm.example/left.tgz"}}})
BOTH = pytest.mark.parametrize("step", [sbom, licenses])


def gaps(result):
    return "\n".join(result.coverage_gaps)


@needs_trivy
def test_bill_of_materials(make_ctx):
    ctx = make_ctx({"web/package-lock.json": LOCK, "requirements.txt": "flask==3.0.0\nrequests>=2\n-r more.txt\n--no-binary x\n",
                    "deno.lock": '{"version": "4"}', "tool/Cargo.toml": '[dependencies]\nserde = "1"\n', "Dockerfile": "FROM scratch\n",
                    "node_modules/other/package-lock.json": LOCK.replace("left", "hidden")})
    result = sbom.run(ctx)
    assert result.status is StepStatus.COMPLETED, result
    text = (ctx.run_dir / sbom.ARTIFACT).read_text(encoding="utf-8")
    bom = json.loads(text)
    assert {item["purl"] for item in bom["components"] if "purl" in item} == {"pkg:npm/left@1.0.0", "pkg:pypi/flask@3.0.0"}
    assert result.metrics["components"] == 2 and result.metrics["ecosystems"] == {"npm": 1, "pypi": 1}
    assert result.artifacts == [sbom.ARTIFACT]
    # The file is meant to be given to others.
    assert bom["metadata"]["component"]["name"] == "project" and str(ctx.target.parent.name) not in text
    assert "hunter2x9" not in text and "vulnerabilities" not in bom
    assert bom["compositions"] == [{"aggregate": "incomplete", "assemblies": [bom["metadata"]["component"]["bom-ref"]]}]
    for expected in ("deno.lock (Deno)", "tool/Cargo.toml", "requests>=2 in requirements.txt", "-r more.txt", "container images"):
        assert expected in gaps(result)
    assert "no-binary" not in gaps(result) and "flask" not in gaps(result)


@needs_trivy
def test_a_list_without_gaps_is_still_not_called_complete(make_ctx):
    ctx = make_ctx({"package-lock.json": LOCK})
    result = sbom.run(ctx)
    assert not result.coverage_gaps
    assert json.loads((ctx.run_dir / sbom.ARTIFACT).read_text())["compositions"][0]["aggregate"] == "unknown"


@needs_trivy
@BOTH
@pytest.mark.parametrize(("files", "status"), [
    ({"a.py": "x = 1\n"}, StepStatus.SKIPPED), ({"package-lock.json": "{broken"}, StepStatus.ERROR),
    ({"requirements.txt": "flask\n"}, StepStatus.ERROR), ({"Cargo.toml": "[dependencies]\n"}, StepStatus.UNSUPPORTED),
    ({".terraform.lock.hcl": 'provider "x" {}\n'}, StepStatus.UNSUPPORTED)])
def test_nothing_read_is_never_a_result(make_ctx, step, files, status):
    ctx = make_ctx(files)
    result = step.run(ctx)
    assert result.status is status and result.reason and not result.artifacts
    assert not (ctx.run_dir / sbom.ARTIFACT).exists()


@needs_trivy
def test_a_project_without_dependencies_is_not_an_error(make_ctx):
    ctx = make_ctx({"go.mod": "module example.com/x\n\ngo 1.22\n"})
    assert licenses.run(ctx).status is StepStatus.SKIPPED
    assert sbom.run(ctx).status is not StepStatus.ERROR


@needs_trivy
def test_files_of_installed_packages_are_left_out(make_ctx):
    ctx = make_ctx({"requirements.txt": "flask==3.0.0\n", ".venv/Lib/site-packages/x/requirements.txt": "hidden==1.0\n"})
    assert sbom.run(ctx).metrics["components"] == 1 and "hidden" not in (ctx.run_dir / sbom.ARTIFACT).read_text()


def test_requirements_without_an_exact_version(tmp_path):
    password = "k9" + "Zq7xW2" * 12
    (tmp_path / "requirements.txt").write_text(
        f'a>=2; python_version == "3.11"\nb==1.*\nc==1.0; python_version >= "3.9"\nd @ https://me:{password}@host.example/d.zip\n')
    text = "\n".join(gaps_of(walk(tmp_path), {"requirements.txt"}))
    assert "(3)" in text and "a>=2" in text and "b==1.*" in text and "c==" not in text and password[:8] not in text


@BOTH
@pytest.mark.parametrize(("outcome", "report", "reason"), [
    ({"exit_code": 1}, "{}", "exit code 1"), ({"timed_out": True}, "{}", "did not finish"),
    ({"truncated": True}, "{}", "too much"), ({}, None, "missing"), ({}, "[" * 200_000, "not valid"), ({}, "[]", "shape"),
    ({}, '{"bomFormat": "CycloneDX", "components": [1], "Results": [1]}', "shape")])
def test_a_failed_tool_is_an_error(make_ctx, monkeypatch, step, outcome, report, reason):
    ctx = make_ctx({"package-lock.json": LOCK})

    def run(request):
        if report is not None:
            Path(request.args[request.args.index("--output") + 1]).write_text(report, encoding="utf-8")
        log = ctx.run_dir / "log"
        log.write_text("boom")
        return ToolOutcome(**{"exit_code": 0, "stdout_path": str(log), "stderr_path": str(log), "duration_s": 1} | outcome)

    monkeypatch.setattr(ctx.gateway, "run", run)
    result = step.run(ctx)
    assert result.status is StepStatus.ERROR and reason in result.reason
    assert not list((ctx.run_dir / "scanners").glob("*.raw.json"))


def test_the_agent_may_do_nothing_else(make_ctx):
    ctx = make_ctx()
    for tool, args in (("docker", ["run", "x"]), ("trivy", ["image", "x"]), ("trivy", ["fs", str(ctx.target)])):
        with pytest.raises(Denied):
            ctx.gateway.run(ToolRequest(agent="supply", tool=tool, args=args, purpose="test"))
    assert all("quick" in item.modes and not item.needs_app for item in STEPS)


@needs_trivy
def test_trivy_stays_offline_and_ignores_the_projects_settings(make_ctx, monkeypatch):
    ctx = make_ctx({"package-lock.json": LOCK, "trivy.yaml": "pkg:\n  types: os\n", ".trivyignore": "MIT\n"})
    seen, run = [], ctx.gateway.run
    monkeypatch.setattr(ctx.gateway, "run", lambda request: seen.append(request.args) or run(request))
    assert sbom.run(ctx).metrics["components"] == 1
    assert {"--offline-scan", "--skip-db-update", "--skip-java-db-update"} <= set(seen[0])


# --- shrike sbom -------------------------------------------------------------------------------------


def finished(ctx, result, status="completed"):
    if result:
        ctx.store.step_finished(ctx.scan_id, "supply.sbom", "supply", result)
    ctx.store.step_finished(ctx.scan_id, "report", "reporting", StepResult(status=StepStatus.COMPLETED, summary="x"))
    ctx.store.set_scan_status(ctx.scan_id, status)


def made(ctx, gap=()):
    path, _ = ctx.store.save_text(ctx.scan_id, sbom.ARTIFACT, '{"bomFormat": "CycloneDX"}\n')
    return StepResult(status=StepStatus.COMPLETED, summary="x", artifacts=[path], metrics={"components": 3}, coverage_gaps=list(gap))


def call(*args):
    return CliRunner().invoke(command.app, [str(item) for item in args])


def test_export(make_ctx, tmp_path):
    ctx = make_ctx()
    finished(ctx, made(ctx, ["Something is missing"]))
    output = tmp_path / "bom.json"
    done = call(ctx.scan_id[:6], "--output", output)
    assert done.exit_code == 0 and json.loads(output.read_text()) == {"bomFormat": "CycloneDX"}
    assert "Components: 3" in done.output and "Something is missing" in done.output
    assert json.loads(call().stdout) == {"bomFormat": "CycloneDX"}, "only the document goes to standard output"

    output.write_text("mine")
    assert call("--output", output).exit_code == 2 and output.read_text() == "mine"
    assert call("--output", output, "--force").exit_code == 0 and "CycloneDX" in output.read_text()
    for bad in (tmp_path, tmp_path / "no" / "bom.json", "//server/share/bom.json"):
        assert call("--output", bad, "--force").exit_code == 2
    assert not list(tmp_path.glob("*.tmp"))


@pytest.mark.parametrize(("result", "status", "text"), [
    (None, "completed", "not part of it"), (None, "running", "not finished"),
    (StepResult(status=StepStatus.ERROR, summary="x", reason="Trivy failed"), "completed", "Trivy failed")])
def test_no_export_without_a_result(make_ctx, tmp_path, result, status, text):
    finished(make_ctx(), result, status)
    done = call("--output", tmp_path / "bom.json")
    assert done.exit_code == 1 and text in " ".join(done.output.split()) and not (tmp_path / "bom.json").exists()


def test_the_command_is_registered():
    assert "sbom" in {group.name for group in commands.app.registered_groups}
    assert trivy.TIMEOUT_S < min(item.timeout_s for item in STEPS)
