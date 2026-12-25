"""What a report may claim: findings are not lost, limits hold, and doubt is stated. From an outside review."""

import json
import os
import threading
import time

import pytest

from shrike import source_state
from shrike import target as p
from shrike.config import Config, ConfigError, LLMConfig, ReportConfig, ScanConfig, load
from shrike.context import LLMBudgetExceeded, LLMUnavailable
from shrike.contracts import Evidence, Finding, Severity, StepResult, StepStatus
from shrike.gateway import ToolUnavailable
from shrike.llm import build_llm
from shrike.llm.budget import Budget
from shrike.observability import ExportError, export
from shrike.reporting import RenderError, build, render
from shrike.steps import env_cleanup, verify
from shrike.steps import report as report_step
from shrike.store import Store


def finding(key="same", scanner="osv", severity=Severity.HIGH):
    return Finding(fingerprint=key, category="SCA", title=key, severity=severity, scanner=scanner,
                   evidence=[Evidence(kind="scanner_output", summary=scanner)])


def finish(ctx, step, *findings):
    ctx.store.step_finished(ctx.scan_id, step, "security", StepResult(
        status=StepStatus.FAILED if findings else StepStatus.PASSED, summary="", findings=list(findings)))


# --- evidence that the user withheld -------------------------------------------------------------


@pytest.mark.parametrize(("own", "project", "explicit", "expected"), [
    (False, True, None, False), (True, False, None, False), (None, False, None, False), (None, None, None, True),
    (False, None, True, True), (False, "yes", None, False)])
def test_a_project_cannot_turn_evidence_on(tmp_path, monkeypatch, own, project, explicit, expected):
    monkeypatch.setenv("SHRIKE_HOME", str(tmp_path / "home"))
    paths = [tmp_path / "home", tmp_path / "project", tmp_path / "other"]
    for folder, value in zip(paths, (own, project, explicit), strict=True):
        folder.mkdir()
        if value is not None:
            (folder / "shrike.yaml").write_text(json.dumps({"report": {"include_evidence": value}}), encoding="utf-8")
    config, warnings = load(paths[1], paths[2] / "shrike.yaml" if explicit is not None else None)
    assert config.report.include_evidence is expected
    assert bool(warnings) is (project is not None)


def test_a_malformed_report_section_is_refused(tmp_path, monkeypatch):
    monkeypatch.setenv("SHRIKE_HOME", str(tmp_path / "home"))
    (tmp_path / "shrike.yaml").write_text("report: [1]", encoding="utf-8")
    with pytest.raises(ConfigError):
        load(tmp_path)


# --- two steps that see the same problem ---------------------------------------------------------


@pytest.mark.parametrize("order", [("sca.osv", "sca.trivy"), ("sca.trivy", "sca.osv")])
def test_a_retry_without_the_finding_keeps_what_the_other_step_saw(make_ctx, order):
    ctx = make_ctx()
    for step in order:
        finish(ctx, step, finding(scanner=step))
    shown = ctx.store.findings(ctx.scan_id)
    assert len(shown) == 1 and shown[0].scanner == "sca.osv", "the same whichever finished first"
    assert {item.summary for item in shown[0].evidence} == {"sca.osv", "sca.trivy"}
    assert ctx.store.finding_reporters(ctx.scan_id) == {"same": ["sca.osv", "sca.trivy"]}
    finish(ctx, order[0])
    left = ctx.store.findings(ctx.scan_id)
    assert [(item.scanner, item.finding_id) for item in left] == [(order[1], shown[0].finding_id)]
    finish(ctx, order[1])
    assert not ctx.store.findings(ctx.scan_id)


def test_the_most_severe_view_is_shown_and_ids_survive_a_retry(make_ctx):
    ctx = make_ctx()
    finish(ctx, "a", finding(severity=Severity.LOW), finding("other"))
    finish(ctx, "b", finding(severity=Severity.CRITICAL))
    before = {item.fingerprint: item.finding_id for item in ctx.store.findings(ctx.scan_id)}
    assert ctx.store.findings(ctx.scan_id)[0].severity is Severity.CRITICAL
    finish(ctx, "a", finding("added"), finding("other"), finding(severity=Severity.LOW))
    after = {item.fingerprint: item.finding_id for item in ctx.store.findings(ctx.scan_id)}
    assert before.items() <= after.items() and len(set(after.values())) == 3


def test_steps_that_finish_together_lose_nothing(make_ctx):
    ctx = make_ctx()
    threads = [threading.Thread(target=finish, args=(ctx, f"step{number}", finding(), finding(f"own{number}")))
               for number in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    found = ctx.store.findings(ctx.scan_id)
    assert len(found) == 9 and len({item.finding_id for item in found}) == 9
    assert len(ctx.store.finding_reporters(ctx.scan_id)["same"]) == 8


def test_a_scan_of_an_older_version_still_works(make_ctx):
    ctx = make_ctx()
    finish(ctx, "sca.osv", finding())
    with ctx.store._db() as db:
        db.execute("DROP TABLE observations")  # as in a database of version 0.1
    store = Store(ctx.store.root)
    assert store.finding_reporters(ctx.scan_id) == {"same": ["sca.osv"]} and len(store.findings(ctx.scan_id)) == 1
    ctx.store = store
    finish(ctx, "sca.osv")
    assert not store.findings(ctx.scan_id)


# --- the spending limit --------------------------------------------------------------------------


PRICED = {"input_price_per_million": 1.0, "output_price_per_million": 1.0}


def test_a_dollar_limit_without_prices_sends_nothing(make_ctx):
    ctx = make_ctx()
    with pytest.raises(LLMBudgetExceeded, match="prices are not"):
        Budget(LLMConfig(max_cost_usd=1), "m", ctx.store, ctx.scan_id).reserve(1, 1)
    Budget(LLMConfig(), "m", ctx.store, ctx.scan_id).reserve(1, 1)  # no dollar limit was asked for


def test_two_workers_share_one_budget(make_ctx):
    """Each `Budget` opens the database itself, as a second process would."""
    ctx = make_ctx()
    config = LLMConfig(max_cost_usd=1, max_tokens_total=10**9, **PRICED)
    one, two = (Budget(config, "m", Store(ctx.store.root), ctx.scan_id) for _ in range(2))
    held = one.reserve(300_000, 100_000)
    second = two.reserve(300_000, 100_000)
    with pytest.raises(LLMBudgetExceeded):
        two.reserve(300_000, 100_000)
    one.release(held)
    third = two.reserve(300_000, 100_000)
    two.settle(second, "security", 10, 10, 0.00002, True, 1)
    two.settle(third, "security", 10, 10, 0.00002, True, 1)
    assert len(ctx.store.llm_usage(ctx.scan_id)) == 2
    one.reserve(400_000, 400_000)


def test_a_request_whose_worker_died_still_counts(make_ctx):
    ctx = make_ctx()
    config = LLMConfig(max_tokens_total=100)
    Budget(config, "m", ctx.store, ctx.scan_id).reserve(60, 0)  # never settled
    with pytest.raises(LLMBudgetExceeded):
        Budget(config, "m", Store(ctx.store.root), ctx.scan_id).reserve(60, 0)


# --- offline -------------------------------------------------------------------------------------


def test_an_offline_scan_contacts_no_remote_model_or_collector(make_ctx, monkeypatch):
    def refuse(*_, **__):
        raise AssertionError("something was sent")

    monkeypatch.setattr("httpx.post", refuse)
    monkeypatch.setattr("httpx.Client.send", refuse)
    monkeypatch.setenv("LLM_API_KEY", "k" * 20)
    config = Config(scan=ScanConfig(offline=True), llm=LLMConfig(base_url="https://llm.example/v1", model="m"))
    config.observability.otlp_endpoint = "https://collector.example"
    ctx = make_ctx(config=config)
    with pytest.raises(LLMUnavailable, match="offline"):
        build_llm(config, ctx.gateway, ctx.store, ctx.scan_id).complete("security", "x", "x", {}, ReportConfig)
    with pytest.raises(ExportError, match="offline"):
        export(config, ctx.store, ctx.scan_id)


# --- reports -------------------------------------------------------------------------------------


def test_a_failed_format_leaves_no_old_file_and_no_false_success(make_ctx, monkeypatch):
    ctx = make_ctx(config=Config(report=ReportConfig(formats=["json", "pdf"])))
    render(ctx.store, ctx.scan_id, ["json", "pdf"])
    ctx.store.step_started(ctx.scan_id, "report", "reporting")
    ctx.store.set_scan_status(ctx.scan_id, "completed")

    def broken(*_):
        raise ValueError("no fonts")

    monkeypatch.setattr("shrike.reporting.to_pdf", broken)
    result = report_step.run(ctx)
    folder = ctx.run_dir / "report"
    assert result.status is StepStatus.ERROR and not (folder / "report.pdf").exists()
    assert json.loads((folder / "report.json").read_text(encoding="utf-8"))["scan_status"] == "incomplete"
    with pytest.raises(RenderError):
        render(ctx.store, ctx.scan_id, ["pdf"])


def test_unreadable_records_make_a_report_incomplete_and_withhold_evidence(make_ctx):
    ctx = make_ctx()
    finish(ctx, "sca.osv", finding())
    ctx.store.save_text(ctx.scan_id, "state/manifest.json", "{")
    data = build(ctx.store, ctx.scan_id)
    assert not data.complete and any("manifest" in reason for reason in data.incomplete_reasons)
    assert data.findings[0].evidence
    with ctx.store._db() as db:
        db.execute("UPDATE scans SET config='{'")
    data = build(ctx.store, ctx.scan_id)
    assert not data.evidence_included and not data.findings[0].evidence


def test_a_report_names_the_version_that_ran_the_scan(make_ctx, monkeypatch):
    ctx = make_ctx()
    ran = build(ctx.store, ctx.scan_id).shrike_version
    monkeypatch.setattr("shrike.reporting.model.installed_version", lambda: "99.0")
    data = build(ctx.store, ctx.scan_id)
    assert data.shrike_version == ran != "99.0" and data.rendered_by == "99.0"


@pytest.mark.parametrize(("digest", "accepted"), [("right", True), ("wrong", False), (None, False)])
def test_evidence_counts_only_with_its_digest(make_ctx, digest, accepted):
    ctx = make_ctx()
    proof = ctx.evidence("http", "answer", "a.txt", "HTTP/1.1 500")
    if digest != "right":
        proof.sha256 = digest and "0" * 64
    seen = finding().model_copy(update={"category": "API", "evidence": [proof]})
    assert (verify._observed(ctx, seen) is not None) is accepted


# --- the project and its documents ---------------------------------------------------------------


def test_a_project_that_changes_during_the_scan_is_reported(make_ctx):
    ctx = make_ctx(files={"a.py": "x = 1\n", "b.py": "y = 1\n"})
    names = ("a.py", "b.py")
    ctx.save(source_state.SEEN, source_state.SeenFiles(files={n: source_state.stamp(ctx.target / n) for n in names}))
    assert not source_state.changes(ctx)
    (ctx.target / "a.py").write_text("x = 22\n", encoding="utf-8")
    gaps = source_state.changes(ctx)
    assert len(gaps) == 1 and "a.py" in gaps[0] and "b.py" not in gaps[0]


def test_documents_that_grow_when_read_are_refused():
    value = ["x"] * 10
    for _ in range(8):
        value = [value] * 10
    with pytest.raises(ValueError, match="too large"):
        p.plain(value)
    assert p.plain({200: [1.5, None, float("inf")]}) == {"200": [1.5, None, None]}


# --- cleanup and stopping ------------------------------------------------------------------------


@pytest.mark.parametrize("began", [False, True])
def test_cleanup_without_docker_is_only_fine_if_nothing_was_started(make_ctx, monkeypatch, began):
    ctx = make_ctx()
    if began:
        ctx.store.audit(ctx.scan_id, "environment", "policy.allow", {"action": "run_isolated"})

    def gone(*_):
        raise ToolUnavailable("Docker is not running")

    monkeypatch.setattr(env_cleanup.Sandbox, "check", gone)
    monkeypatch.setattr(env_cleanup, "built_images", gone)
    result = env_cleanup.run(ctx)
    assert result.status is (StepStatus.ERROR if began else StepStatus.SKIPPED)


def test_stopping_a_program_takes_seconds(tmp_path):
    import subprocess
    import sys

    from shrike.process import HostProcess

    code = "import subprocess, sys, time; subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); time.sleep(60)"
    process = HostProcess([sys.executable, "-c", code], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          cwd=tmp_path, stdin=subprocess.DEVNULL, env=dict(os.environ))
    time.sleep(1)
    started = time.monotonic()
    process.stop()
    process.close()
    assert process.poll() is not None and time.monotonic() - started < 10
