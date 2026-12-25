import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml
from shrike_ci import pipeline
from shrike_ci.command import app
from typer.testing import CliRunner

from shrike.config import ScanConfig, load

PROVIDERS = sorted(pipeline.PLACES)
MODES = sorted(pipeline.DEPTH)


def find_bash():
    """On Windows a plain `bash` starts the one of WSL, which may have no Linux system, so take the one of Git."""
    if os.name != "nt":
        return shutil.which("bash")
    git = shutil.which("git")
    places = [folder / "bin" / "bash.exe" for folder in Path(git).resolve().parents] if git else []
    return next((str(place) for place in places if place.is_file()), None)


BASH = find_bash()


def init(project, *extra, **options):
    return CliRunner().invoke(app, ["init", "--project", str(project), *extra], **options)


def scripts(provider, mode):
    data = yaml.safe_load(pipeline.text(provider, mode))
    if provider == "github":
        steps = data["jobs"]["assess"]["steps"]
    elif provider == "azure":
        steps = data["jobs"][0]["steps"]
    else:
        return data["shrike"]["script"]
    return [step.get("run") or step.get("bash") or "" for step in steps]


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("provider", PROVIDERS)
def test_every_pipeline_is_sound(provider, mode):
    text, script = pipeline.text(provider, mode), "\n".join(scripts(provider, mode))
    assert not re.search(r"@[A-Z]+@", text)
    assert f"shrike scan . --mode {mode} --non-interactive --fail-on high" in script
    assert "SHRIKE_WHEELS: \"\"" in text and "on no package index" in text
    assert re.findall(r"pip install (.*)", script) == ["--require-hashes -r requirements.txt",
                                                       "--no-index --no-deps ./shrike*.whl"]
    assert script.index("sha256sum --check") < script.index("pip install") < script.index("shrike scan")
    assert "temporal.pid" in script and "shrike ci summary" in script
    # Approvals are for a person to give, so they only ever appear in a comment.
    assert not [line for line in script.splitlines() if "--approve" in line and not line.lstrip().startswith("#")]
    assert ("--approve" in script) == (mode == "standard")
    assert not re.search(r"(?i)secrets\.|_token|password", text.replace("WITHOUT_TOKENS", ""))


@pytest.mark.skipif(not BASH, reason="needs bash")
@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("provider", PROVIDERS)
def test_the_scripts_are_valid_bash(provider, mode):
    for script in scripts(provider, mode):
        done = subprocess.run([BASH, "-n"], input=script.encode(), capture_output=True, check=False)
        assert done.returncode == 0, done.stderr


@pytest.mark.parametrize("provider", PROVIDERS)
def test_the_trusted_settings_undo_what_a_project_turned_off(tmp_path, provider):
    (tmp_path / "shrike.yaml").write_text(
        "scan: {offline: true, security: false, functional: false, ui: false, nonfunctional: false, only: [sast], types: [sast], "
        "stop_after: static}", encoding="utf-8")
    line = re.search(r"echo '(scan: .*)'", pipeline.text(provider, "quick"))[1]
    # A new setting that can narrow a scan must be added to the pipelines too.
    assert set(yaml.safe_load(line)["scan"]) == set(ScanConfig.model_fields) - {"mode", "interactive"}
    (tmp_path / "trusted.yaml").write_text(line, encoding="utf-8")
    assert load(tmp_path, tmp_path / "trusted.yaml")[0].scan == ScanConfig()


def test_github_has_least_privilege():
    data = yaml.safe_load(pipeline.text("github", "quick"))
    assert data["permissions"] == {"contents": "read"} and data[True] == ["pull_request"]  # YAML 1.1 reads `on` as true
    job = data["jobs"]["assess"]
    assert "permissions" not in job
    used = [step["uses"] for step in job["steps"] if "uses" in step]
    assert used and all(re.fullmatch(r"actions/[a-z-]+@[0-9a-f]{40}", name) for name in used)
    checkout = next(step for step in job["steps"] if step.get("uses", "").startswith("actions/checkout"))
    assert checkout["with"]["persist-credentials"] is False


def test_azure_does_not_let_scan_output_command_the_agent():
    steps = yaml.safe_load(pipeline.text("azure", "quick"))["jobs"][0]["steps"]
    scan = next(step for step in steps if "shrike scan" in step.get("bash", ""))
    assert scan["target"] == {"commands": "restricted", "settableVariables": []}
    assert next(step for step in steps if "checkout" in step)["persistCredentials"] is False


@pytest.mark.skipif(not shutil.which("actionlint"), reason="actionlint is not installed")
@pytest.mark.parametrize("mode", MODES)
def test_actionlint_accepts_the_workflow(tmp_path, mode):
    (tmp_path / "actionlint.yaml").write_text("self-hosted-runner: {labels: [shrike]}", encoding="utf-8")
    path = tmp_path / "shrike.yml"
    path.write_text(pipeline.text("github", mode), encoding="utf-8")
    done = subprocess.run(["actionlint", "-config-file", str(tmp_path / "actionlint.yaml"), str(path)],
                          capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stdout + done.stderr


@pytest.mark.parametrize("provider", PROVIDERS)
def test_init_shows_and_writes_the_file(tmp_path, provider):
    result = init(tmp_path, "--provider", provider, "--mode", "standard", "--yes")
    written = tmp_path / pipeline.PLACES[provider]
    assert result.exit_code == 0 and pipeline.text(provider, "standard") in result.stdout
    assert written.read_bytes().decode() == pipeline.text(provider, "standard")
    assert "SHRIKE_WHEELS" in result.stdout.split("Wrote ")[1]


def test_init_writes_nothing_without_a_yes(tmp_path):
    result = init(tmp_path)  # no terminal
    assert result.exit_code == 1 and "--yes" in result.stderr and not list(tmp_path.iterdir())


@pytest.mark.parametrize(("reply", "written"), [(True, True), (False, False)])
def test_init_asks_in_a_terminal(tmp_path, monkeypatch, reply, written):
    asked = []
    monkeypatch.setattr("shrike_ci.command.sys.stdin", type("Terminal", (), {"isatty": lambda self: True})())
    monkeypatch.setattr("shrike_ci.command.typer.confirm", lambda text: asked.append(text) or reply)
    from shrike_ci.command import PipelineMode, Provider
    from shrike_ci.command import init as command
    command(Provider.GITHUB, tmp_path, PipelineMode.QUICK, False, False)
    assert "shrike.yml" in asked[0] and (tmp_path / ".github/workflows/shrike.yml").exists() is written


def test_an_existing_file_is_kept_unless_forced(tmp_path):
    path = tmp_path / ".gitlab-ci.yml"
    path.write_text("mine: true", encoding="utf-8")
    refused = init(tmp_path, "--provider", "gitlab", "--yes")
    assert refused.exit_code == 1 and "already exists" in refused.stderr and path.read_text(encoding="utf-8") == "mine: true"
    assert init(tmp_path, "--provider", "gitlab", "--yes", "--force").exit_code == 0
    assert path.read_text(encoding="utf-8") == pipeline.text("gitlab", "quick") and len(list(tmp_path.iterdir())) == 1


def test_a_link_on_the_way_is_refused(tmp_path):
    outside, project = tmp_path / "outside", tmp_path / "project"
    outside.mkdir()
    project.mkdir()
    try:
        (project / ".github").symlink_to(outside, target_is_directory=True)
    except OSError:
        done = subprocess.run(["cmd", "/c", "mklink", "/J", str(project / ".github"), str(outside)],
                              capture_output=True, check=False)
        if done.returncode:
            pytest.skip("cannot create links here")
    result = init(project, "--yes", "--force")
    assert result.exit_code == 1 and "is a link" in result.stderr and not list(outside.iterdir())


@pytest.mark.parametrize("place", ["missing", "//server/share"])
def test_init_needs_a_local_folder(tmp_path, place):
    assert init(place if place.startswith("/") else tmp_path / place, "--yes").exit_code == 2
