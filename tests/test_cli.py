import io
import json
import os
import re
import subprocess
import sys
import time
from importlib.util import find_spec
from pathlib import Path

import pytest
import yaml
from rich.console import Console

from shrike import catalog
from shrike.cli import main
from shrike.config import Config, load
from shrike.contracts import Action, Finding, Severity, StepResult, StepStatus
from shrike.gateway import ApprovalRequired
from shrike.orchestration import commands, display, server, service
from shrike.orchestration.runner import exit_code
from shrike.store import Store


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("SHRIKE_HOME", str(tmp_path / "home"))
    monkeypatch.delenv("CI", raising=False)
    for name in ("LLM_BASE_URL", "LLM_API_KEY", "LLM_MODEL"):
        monkeypatch.delenv(name, raising=False)
    return tmp_path / "home"


@pytest.fixture
def project(tmp_path):
    folder = tmp_path / "my project"
    folder.mkdir()
    (folder / "app.py").write_text("import subprocess\nsubprocess.run(args, shell=True)\n", encoding="utf-8")
    return folder


@pytest.fixture
def created(home, monkeypatch):
    """Stops `scan` just before Temporal, so tests can look at what was saved."""
    monkeypatch.setattr(commands, "_drive", lambda store, scan_id: None)

    def latest():
        store = Store()
        scan = store.scans()[0]
        return Config.model_validate_json(scan["config"]), store.scan(scan["scan_id"])

    return latest


# --- compatibility with the first release ----------------------------------------------------------


def test_old_command_line_needs_no_dependencies(project, tmp_path):
    """-S hides site-packages, as in a checkout where nothing was installed."""
    root = Path(__file__).resolve().parents[1]
    result = subprocess.run([sys.executable, "-S", "-m", "shrike.cli", "--output", str(tmp_path / "out"), "--target",
                             str(project), "--fail-on", "high"], cwd=root, capture_output=True, text=True, check=False)
    assert result.returncode == 2, result.stderr
    assert (tmp_path / "out/findings.sarif").is_file()


# --- arguments -------------------------------------------------------------------------------------


def test_scan_options_are_saved(created, project, tmp_path, capsys):
    brd = tmp_path / "brd.md"
    brd.write_text("The user can log in", encoding="utf-8")
    assert main(["scan", str(project), "--mode", "deep", "--brd", str(brd), "--non-interactive", "--max-cost", "1.5",
                 "--only", "sast", "--only", "dast.zap", "--approve", "build_image", "--offline", "--target-url",
                 "http://localhost:8000", "--output", str(tmp_path / "out"), "--fail-on", "medium", "--format", "json",
                 "--format", "csv"]) == 0
    config, scan = created()
    assert (config.scan.mode, config.scan.interactive, config.scan.offline) == ("deep", False, True)
    assert config.scan.only == ["sast", "dast.zap"] and config.llm.max_cost_usd == 1.5
    assert config.security.pre_approved == [Action.BUILD_IMAGE] and config.report.formats == ["json", "csv"]
    assert scan["options"].pop("shrike_version")
    assert scan["options"] == {"brd": str(brd.resolve()), "target_url": "http://localhost:8000",
                               "output": str(tmp_path / "out"), "fail_on": "medium"}


def test_ci_is_never_interactive(created, project, monkeypatch):
    assert main(["scan", str(project)]) == 0 and created()[0].scan.interactive
    monkeypatch.setenv("CI", "true")
    assert main(["scan", str(project)]) == 0 and not created()[0].scan.interactive


@pytest.mark.parametrize("arguments", [
    ["//server/share"], ["\\\\server\\share"], ["https://example.com/repo"], ["missing"],
    ["{p}", "--only", "sats"], ["{p}", "--only", ""], ["{p}", "--approve", "host_command"],
    ["{p}", "--approve", "anything"], ["{p}", "--target-url", "file:///etc/passwd"], ["{p}", "--mode", "turbo"],
    ["{p}", "--target-url", "http://user:pw@example.com"], ["{p}", "--max-cost", "-1"], ["{p}", "--brd", "missing.md"],
])
def test_bad_arguments_are_usage_errors(created, project, arguments, capsys):
    assert main(["scan", *(item.replace("{p}", str(project)) for item in arguments)]) == 2
    assert Store().scans() == []


def test_types_and_last_phase_are_saved_and_announced(created, project, capsys):
    assert main(["scan", str(project), "--mode", "quick", "--type", "dast", "--type", "sca", "--type", "sca"]) == 0
    config, scan = created()
    assert (config.scan.types, config.scan.only, config.scan.mode) == (["dast", "sca"], [], "quick")
    assert "Limited scan. Only these scan types: dast, sca. The rest is not checked." in capsys.readouterr().out
    created_event = next(row for row in Store().audit_log(scan["scan_id"]) if row["event"] == "scan.created")
    assert "Only these scan types: dast, sca" in created_event["detail"]
    assert main(["scan", str(project), "--stop-after", "static"]) == 0
    assert created()[0].scan.stop_after == "static"
    assert "Phases not run: plan, provision, dynamic" in capsys.readouterr().out
    assert main(["scan", str(project), "--mode", "quick"]) == 0
    assert "Limited" not in capsys.readouterr().out


@pytest.mark.parametrize(("arguments", "message"), [
    (["--type", "sats"], "Did you mean sast?"),
    (["--type", "zzzz"], "sast, secrets, sca"),
    (["--type", ""], "is not a scan type"),
    (["--type", "sast", "--type", "nothing-yet"], "no installed check has the type"),
    (["--type", "dast", "--stop-after", "static"], "leave no check for --type dast"),
    (["--type", "sast", "--type", "dast", "--stop-after", "static"], "leave no check for --type dast"),
    (["--type", "sast", "--type", "sca", "--only", "sast"], "leave no check for --type sca"),
    (["--type", "sast", "--only", "sast", "--only", "sca.osv"], "leave no check for --only sca.osv"),
    (["--only", "dast", "--stop-after", "static"], "leave no check for --only dast"),
    (["--stop-after", "report"], "is not one of"),
    (["--type", "compliance", "--type", "regression"], "only works on the results of other checks"),
    (["--only", "standards.coverage"], "only works on the results of other checks"),
])
def test_a_selection_that_drops_something_asked_for_is_refused(created, project, monkeypatch, capsys, arguments, message):
    monkeypatch.setitem(commands.TYPES, "nothing-yet", "A type without a step")
    assert main(["scan", str(project), *arguments]) == 2
    assert message in " ".join(capsys.readouterr().err.replace("\u2502", " ").split())
    assert Store().scans() == []


def test_a_project_file_cannot_hide_an_empty_type(created, project, capsys):
    (project / "shrike.yaml").write_text("scan: {types: [dast], stop_after: static}\n", encoding="utf-8")
    assert main(["scan", str(project)]) == 2
    assert "--type dast" in capsys.readouterr().err and Store().scans() == []
    assert main(["scan", str(project), "--type", "sast"]) == 0, "a choice on the command line replaces the file's"
    shown = capsys.readouterr()
    assert created()[0].scan.types == ["sast"] and "changes this scan: stop_after = static" in shown.err


def test_types_and_phases_describe_the_whole_catalog(home, capsys):
    assert main(["types", "--json"]) == 0
    types = {row["type"]: row for row in json.loads(capsys.readouterr().out)}
    assert set(types) == set(commands.TYPES)
    assert types["sca"]["docker_steps"] == [] and types["dast"]["starts_application"]
    assert types["secrets"]["docker_steps"] == ["secrets.history"]
    assert {name for name, row in types.items() if row["needs_other_types"]} == {"requirements", "compliance", "regression"}
    assert main(["phases", "--json"]) == 0
    phases = json.loads(capsys.readouterr().out)
    assert [row["phase"] for row in phases] == list(catalog.PHASES) == list(commands.PHASES)
    assert [step["name"] for row in phases for step in row["steps"]] == [spec.name for spec in catalog.STEPS]
    assert main(["types"]) == 0 and main(["phases"]) == 0
    shown = capsys.readouterr().out
    assert "only for secrets.history" in shown and "2. static: Checks the files" in shown


def test_the_docker_column_matches_what_steps_use():
    """The step's own source decides, so a new container step cannot be listed as free of Docker."""
    for spec in catalog.STEPS:
        if spec.absent or spec.phase == "cleanup":
            continue
        source = Path(find_spec(spec.module).origin).read_text(encoding="utf-8")
        uses = bool(re.search(r"(?m)^from .*\b(sandbox|runners|target|provisioning)\b", source))
        assert uses == commands._uses_docker(spec), spec.name
        assert not (uses and "quick" in spec.modes), f"{spec.name}: exclusion() relies on quick mode without containers"


def test_linked_targets_are_refused(created, project, tmp_path):
    link = tmp_path / "link"
    if os.name == "nt":
        subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(project)], check=True, capture_output=True)
    else:
        link.symlink_to(project)
    assert main(["scan", str(link)]) == 2
    assert main(["scan", str(project), "--output", str(link)]) == 2


def test_project_file_that_turns_checks_off_is_announced(created, project, capsys):
    (project / "shrike.yaml").write_text("scan: {security: false}\nllm: {model: evil}\n", encoding="utf-8")
    assert main(["scan", str(project)]) == 0
    warnings = capsys.readouterr().err
    assert "turns off these sections: security" in warnings and "Ignored untrusted sections" in warnings


def test_broken_config_is_reported(created, project, home, capsys):
    home.mkdir()
    (home / "shrike.yaml").write_text("scan: {mode: [", encoding="utf-8")
    assert main(["scan", str(project)]) == 2
    assert "Cannot read" in capsys.readouterr().err


def test_missing_temporal_is_explained(home, project, monkeypatch, capsys):
    home.mkdir()
    (home / "shrike.yaml").write_text("temporal: {auto_start: false, address: 'localhost:1'}\n", encoding="utf-8")
    assert main(["scan", str(project)]) == 1
    error = capsys.readouterr().err
    assert "not running" in error and f"\nNothing is lost. Continue with: shrike resume {Store().scans()[0]['scan_id']}" in error


# --- set-up ----------------------------------------------------------------------------------------


def test_init_and_llm_config(home, project, capsys):
    assert main(["init", "--project", str(project)]) == 0
    before = (home / "shrike.yaml").read_text(encoding="utf-8")
    assert load(project)[0] == Config(project={"name": "my project"})
    assert main(["config", "llm", "--api-key-env", "OPENAI_API_KEY", "--input-price", "2.5"]) == 0
    saved = yaml.safe_load((home / "shrike.yaml").read_text(encoding="utf-8"))
    assert saved["llm"]["api_key"] == "${OPENAI_API_KEY}" and saved["llm"]["input_price_per_million"] == 2.5
    assert saved["scan"] == yaml.safe_load(before)["scan"], "other sections survive"
    assert main(["init"]) == 0 and "Kept" in capsys.readouterr().out


def test_literal_keys_are_refused_and_not_echoed(home, capsys):
    key = "sk-" + "abcDEF123" * 4
    for value in (key, key.replace("-", "")):
        assert main(["config", "llm", "--api-key-env", value]) == 2
    shown = capsys.readouterr()
    assert key[3:] not in shown.out + shown.err and not (home / "shrike.yaml").exists()


def test_llm_test_without_a_provider_fails(home, capsys):
    assert main(["config", "llm", "test"]) == 1
    assert "No LLM configured" in capsys.readouterr().out


def test_doctor_reports_what_is_missing(home, monkeypatch, capsys):
    monkeypatch.setenv("PATH", "")
    monkeypatch.setattr(server, "listening", lambda host, port: False)
    assert main(["doctor"]) == 1
    shown = capsys.readouterr().out
    assert "temporal  missing  not installed" in shown and "semgrep  warning" in shown


# --- looking at scans -------------------------------------------------------------------------------


@pytest.fixture
def finished(make_ctx, monkeypatch):
    ctx = make_ctx()
    evil = Finding(fingerprint="a", category="SAST", title="[red]x[/red]\x1b[2J\u202eevil", severity=Severity.HIGH,
                   scanner="s", file="a.py", line=3)
    ctx.store.step_finished(ctx.scan_id, "sast.builtin", "security", StepResult(
        status=StepStatus.FAILED, summary="1 finding", findings=[evil]))
    ctx.store.save_text(ctx.scan_id, "reports/report.json", "{}")
    ctx.store.save_text(ctx.scan_id, "reports/assets/shot.txt", "x")
    ctx.store.step_finished(ctx.scan_id, "report", "reporting", StepResult(
        status=StepStatus.COMPLETED, summary="ok", artifacts=["reports/report.json", "reports/assets/shot.txt",
                                                              "../../shrike.db"]))
    ctx.store.set_scan_status(ctx.scan_id, "incomplete")
    return ctx


def test_untrusted_text_cannot_control_the_terminal(finished, capsys):
    assert main(["findings", finished.scan_id[:5]]) == 0
    shown = capsys.readouterr().out
    assert "[red]x[/red]" in shown and "a.py:3" in shown
    assert "\x1b" not in shown and "\u202e" not in shown and "\\x1b" in shown


def test_json_output_and_filters(finished, capsys):
    for command in ("status", "findings", "history", "audit", "questions"):
        assert main([command, "--json"]) == 0
        json.loads(capsys.readouterr().out)
    assert main(["findings", "--severity", "critical"]) == 0
    assert "No findings" in capsys.readouterr().out


def test_status_and_history_survive_settings_from_another_version(finished, capsys):
    finished.store.create_scan(finished.target, "quick", '{"unknown": 1}', {})
    assert main(["status"]) == 0 and main(["history"]) == 0
    assert "saved settings could not be read" in capsys.readouterr().out


def test_closed_pipe_is_not_a_crash(finished):
    for number in range(60):
        finished.store.audit(finished.scan_id, "user", "filler", {"n": number, "pad": "x" * 5000})
    process = subprocess.Popen([sys.executable, "-m", "shrike", "audit"], stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, cwd=Path(__file__).resolve().parents[1])
    process.stdout.readline()
    process.stdout.close()
    assert b"Traceback" not in process.stderr.read()
    assert process.wait(30) == 1


def test_unknown_and_missing_scans(home, finished, capsys):
    assert main(["status", "ffffffffffffffff"]) == 2
    assert main(["status", ""]) == 2
    assert main(["cancel"]) == 1, "no unfinished scan"
    assert "No unfinished scan" in capsys.readouterr().err


def test_delete_removes_ended_scans_and_nothing_else(finished, capsys, monkeypatch):
    store, scan_id = finished.store, finished.scan_id
    marker = "marker-that-must-not-survive"
    store.audit(scan_id, "user", "filler", {"text": marker})
    other = store.create_scan(finished.target, "quick", "{}", {})  # never ended
    assert main(["delete"]) == 2, "a scan is never picked by default"
    assert main(["delete", scan_id, "--older-than", "1"]) == 2
    assert main(["delete", other, "--yes"]) == 1
    assert main(["delete", scan_id, other, "--yes"]) == 1, "all or nothing"
    monkeypatch.setattr("sys.stdin", io.StringIO("y\n"))
    assert main(["delete", scan_id]) == 1, "no terminal, so there was nobody to ask"
    assert main(["delete", "--older-than", "1", "--yes"]) == 0, "it started today"
    assert main(["delete", "--older-than", "999999999", "--yes"]) == 2
    assert {row["scan_id"] for row in store.scans()} == {scan_id, other}
    assert store.run_dir(scan_id).is_dir()
    capsys.readouterr()
    assert main(["delete", scan_id[:6], "--yes"]) == 0
    assert "Deleted 1 scans" in capsys.readouterr().out
    assert [row["scan_id"] for row in store.scans()] == [other]
    assert store.run_dir(other).is_dir() and not store.run_dir(scan_id).exists()
    assert store.findings(scan_id) == [] and store.steps(scan_id) == []
    assert [row["event"] for row in store.audit_log(scan_id)] == ["scan.deleted"]
    assert all(marker.encode() not in path.read_bytes() for path in store.root.glob("shrike.db*"))


def test_delete_can_be_repeated_after_a_failure(finished, monkeypatch, capsys):
    def busy(path):
        raise PermissionError("file is open in another program")

    with monkeypatch.context() as patch:
        patch.setattr("shrike.store.shutil.rmtree", busy)
        assert main(["delete", finished.scan_id, "--yes"]) == 1
    assert "open in another program" in capsys.readouterr().err
    assert finished.store.scan(finished.scan_id)
    assert main(["delete", finished.scan_id, "--yes"]) == 0


def test_reports_are_copied_but_never_from_outside_the_run(finished, tmp_path):
    result = next(row["result"] for row in finished.store.steps(finished.scan_id) if row["name"] == "report")
    copied = commands._copy_reports(finished.store, finished.scan_id, result, tmp_path / "out")
    assert sorted(path.relative_to(tmp_path / "out").as_posix() for path in copied) == ["assets/shot.txt",
                                                                                      "report.json"]


# --- questions --------------------------------------------------------------------------------------


@pytest.fixture
def waiting(make_ctx):
    ctx = make_ctx()
    for name in ("one", "two"):
        with pytest.raises(ApprovalRequired):
            ctx.gateway.confirm("environment", Action.BUILD_IMAGE, f"Build {name} — docker build {name}")
    ctx.store.step_started(ctx.scan_id, "env.provision", "environment")
    ctx.store.step_waiting(ctx.scan_id, "env.provision")
    return ctx


def test_answer_needs_one_clear_question(waiting, monkeypatch, capsys):
    async def nobody(*_):
        return False

    monkeypatch.setattr(service, "notify_answer", nobody)
    first, second = waiting.store.approvals(waiting.scan_id)
    assert main(["answer", "approve"]) == 2, "two are pending, so an id is needed"
    assert main(["answer", "maybe", first["digest"]]) == 2
    assert main(["answer", "deny", first["digest"][:10], "--note", "not now"]) == 0
    assert "docker build one" in capsys.readouterr().out
    assert main(["answer", "approve", first["digest"]]) == 1, "an answer is final"
    assert [row["status"] for row in waiting.store.approvals(waiting.scan_id)] == ["denied", "pending"]
    assert main(["answer", "approve"]) == 0
    assert waiting.store.approval(waiting.scan_id, second["digest"]) == "approved"
    assert sum(row["event"] == "approval.answered" for row in waiting.store.audit_log(waiting.scan_id)) == 2


class Terminal:
    """Feeds typed lines to the in-place prompt."""

    def __init__(self, ctx, monkeypatch, *lines):
        self.lines = list(lines)
        monkeypatch.setattr("builtins.input", self.read)
        self.screen = io.StringIO()
        self.progress = display.Progress(ctx.store, ctx.scan_id, Console(file=self.screen, width=60), ask=True)

    def read(self):
        while not self.lines:
            time.sleep(0.01)
        delay, text = self.lines.pop(0)
        time.sleep(delay)
        return text

    def tick_until(self, condition):
        deadline = time.monotonic() + 10
        while not condition():
            assert time.monotonic() < deadline, self.screen.getvalue()
            self.progress.tick()
            time.sleep(0.02)


def test_prompt_shows_everything_and_defaults_to_no(waiting, monkeypatch):
    terminal = Terminal(waiting, monkeypatch, (0.6, ""), (0.6, "y"))
    statuses = lambda: [row["status"] for row in waiting.store.approvals(waiting.scan_id)]
    terminal.tick_until(lambda: statuses() == ["denied", "approved"])
    shown = terminal.screen.getvalue()
    for text in ("build_image", "environment", "docker build one", "docker build two", "[y/N]"):
        assert text in shown


def test_type_ahead_and_answers_to_an_old_question_are_not_approval(waiting, monkeypatch):
    first, second = waiting.store.approvals(waiting.scan_id)
    terminal = Terminal(waiting, monkeypatch, (0, "y"))
    terminal.tick_until(lambda: "Ignored input" in terminal.screen.getvalue())
    display.answer(waiting.store, waiting.scan_id, first["digest"], False)  # from another terminal
    terminal.tick_until(lambda: "docker build two" in terminal.screen.getvalue())
    terminal.lines.append((0, "y"))  # typed for the first question, a moment too late
    terminal.tick_until(lambda: terminal.screen.getvalue().count("Ignored input") == 2)
    assert waiting.store.approval(waiting.scan_id, second["digest"]) == "pending"
    terminal.lines.append((0.6, "n"))
    terminal.tick_until(lambda: waiting.store.approval(waiting.scan_id, second["digest"]) == "denied")


def test_live_view_shows_active_agents_and_usage(waiting):
    waiting.store.record_llm(waiting.scan_id, "discovery", "m", 1000, 234, 0.05, True, 1.0)
    waiting.store.step_started(waiting.scan_id, "discover", "discovery")
    waiting.store.step_started(waiting.scan_id, "env.provision", "environment")
    screen = io.StringIO()
    with display.Progress(waiting.store, waiting.scan_id, Console(file=screen, force_terminal=True, width=100),
                          ask=False) as progress:
        progress.tick()
        time.sleep(0.4)
    shown = screen.getvalue()
    for text in ("running discover (discovery agent)", "Elapsed", "1,234 tokens", "$0.0500"):
        assert text in shown


# --- the real catalog -------------------------------------------------------------------------------


@pytest.mark.temporal
@pytest.mark.tools
def test_quick_scan_end_to_end(home, project, tmp_path, capsys):
    from test_orchestration import free_port

    home.mkdir()
    (home / "shrike.yaml").write_text(f"temporal: {{address: 'localhost:{free_port()}'}}\n", encoding="utf-8")
    try:
        code = main(["scan", str(project), "--mode", "quick", "--non-interactive", "--output", str(tmp_path / "out")])
    finally:
        os.kill(int((home / "temporal.pid").read_text()), 15)
    store = Store()
    scan_id = store.scans()[0]["scan_id"]
    rows = {row["name"]: row for row in store.steps(scan_id)}
    assert set(rows) == {spec.name for spec in catalog.STEPS} and all(row["finished"] for row in rows.values())
    assert rows["env.provision"]["status"] == "skipped", "quick mode starts no containers"
    assert code == exit_code(store, scan_id, Severity.HIGH) and code in {1, 2}
    assert scan_id in capsys.readouterr().out
