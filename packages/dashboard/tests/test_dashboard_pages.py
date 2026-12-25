"""What the pages say about a scan."""

import os
import re
import time
from dataclasses import replace

import pytest
from shrike_dashboard.command import app
from shrike_dashboard.server import Dashboard
from shrike_dashboard.views import LOOK, PHASE_TEXT, BadRequest, NotFound, Pages
from typer.testing import CliRunner

from shrike import catalog
from shrike.contracts import (
    CaseStatus,
    Finding,
    FindingKind,
    FindingStatus,
    ReportSection,
    Severity,
    StepResult,
    StepStatus,
    TestCase,
    TraceMatrix,
    TraceRow,
)
from shrike.orchestration.runner import CANCEL_REASON, close_unfinished


def words(page):
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", page.split("</header>")[1]))


def finish(ctx, name, status, summary="", reason="", **more):
    ctx.store.step_finished(ctx.scan_id, name, catalog.BY_NAME[name].agent,
                            StepResult(status=status, summary=summary, reason=reason, **more))


def finding(number, severity, **changes):
    return Finding(**{"fingerprint": str(number), "category": "SAST", "title": f"Problem {number}", "severity": severity,
                      "scanner": "builtin"} | changes)


@pytest.fixture
def scan(make_ctx):
    ctx = make_ctx({"app.py": ""})
    ctx.pages = Pages(ctx.store)
    return ctx


def end(ctx, status="completed"):
    ctx.store.set_scan_status(ctx.scan_id, status)
    finish(ctx, "report", StepStatus.COMPLETED, "Wrote the report")


def test_no_scans_shows_how_to_start_one(scan):
    scan.store.delete_scan(scan.scan_id)
    page = scan.pages.scans({})
    assert "No scans yet" in page and "shrike scan PATH" in page


def test_every_phase_and_status_has_words():
    assert set(PHASE_TEXT) == set(catalog.PHASES)
    assert {item.value for item in StepStatus} | {item.value for item in CaseStatus} | {"running", "waiting"} <= set(LOOK)


def test_progress_lists_phases_in_order_with_reasons(scan):
    finish(scan, "discover", StepStatus.COMPLETED, "3 files")
    finish(scan, "sast.builtin", StepStatus.FAILED, "2 findings", coverage_gaps=["big.py is too large"])
    finish(scan, "sast.semgrep", StepStatus.BLOCKED, "Could not run", "semgrep is missing")
    finish(scan, "sca.osv", StepStatus.ERROR, "Stopped", "It timed out")
    finish(scan, "ai.review", StepStatus.SKIPPED, "Not run", "No agent library")
    scan.store.step_started(scan.scan_id, "secrets.gitleaks", "static")
    page = scan.pages.scan(scan.scan_id, "progress", {})
    titles = [PHASE_TEXT[name][0] for name in catalog.PHASES]
    assert [title for title in re.findall(r"<h2>\d+\. ([^<]+)</h2>", page)] == titles
    text = words(page)
    for expected in ("semgrep is missing", "It timed out", "No agent library", "big.py is too large", "found problems", "running",
                     "not started"):
        assert expected in text
    assert "data-live=" in page


def test_a_failed_report_step_shows(scan):
    scan.store.set_scan_status(scan.scan_id, "incomplete")
    finish(scan, "report", StepStatus.ERROR, "Report failed", "The disk is full")
    assert "The disk is full" in scan.pages.scan(scan.scan_id, "", {})


def test_a_waiting_scan_shows_the_whole_request_and_the_commands(scan):
    digest, command = "ab12" * 16, "docker build " + "x" * 30_000 + " LAST"
    scan.store.step_started(scan.scan_id, "env.provision", "environment")
    scan.store.step_waiting(scan.scan_id, "env.provision")
    scan.store.request_approval(scan.scan_id, digest, "build_image", "environment", f"Build the image — {command}")
    page = scan.pages.scan(scan.scan_id, "", {})
    assert command in page and f"shrike answer approve {digest[:12]}" in page and f"shrike answer deny {digest[:12]}" in page
    assert f"shrike resume {scan.scan_id}" in page, "no process runs this scan"
    marker = scan.store.run_dir(scan.scan_id) / "worker.alive"
    marker.touch()
    page = scan.pages.scan(scan.scan_id, "", {})
    assert "shrike resume" not in page and f"shrike cancel {scan.scan_id}" in page
    os.utime(marker, (time.time() - 60, time.time() - 60))
    assert "shrike resume" in scan.pages.scan(scan.scan_id, "", {})
    end(scan)
    assert "shrike answer" not in scan.pages.scan(scan.scan_id, "", {})


def test_the_kill_switch_shows(scan):
    (scan.store.root / "KILL").touch()
    assert "shrike cancel --clear" in scan.pages.scans({})


def test_a_finished_scan_with_missing_results_never_looks_clean(scan):
    finish(scan, "sast.builtin", StepStatus.PASSED, "Nothing found")
    end(scan)
    scan.store.set_scan_status(scan.scan_id, "incomplete")  # what Shrike stores when a step has no result
    for page in (scan.pages.scans({}), scan.pages.scan(scan.scan_id, "", {})):
        assert "finished, with gaps" in page and "tag good" not in page
    page = scan.pages.scan(scan.scan_id, "", {})
    assert "This assessment is incomplete" in page and "data-live" not in page
    assert "does not mean that all is well" in scan.pages.scan(scan.scan_id, "findings", {})
    assert "Semgrep" in scan.pages.scan(scan.scan_id, "gaps", {})


def test_a_complete_scan_says_so_without_promising_safety(scan):
    for spec in catalog.STEPS:
        finish(scan, spec.name, StepStatus.PASSED, "Fine")
    end(scan)
    page = scan.pages.scan(scan.scan_id, "", {})
    assert "Every step in scope ran" in page and "does not prove" in page and "incomplete" not in page


@pytest.mark.parametrize("status", ["cancelled", "error"])
def test_a_stopped_scan_counts_what_never_ran_as_missing(scan, status):
    finish(scan, "sast.builtin", StepStatus.PASSED, "Nothing found")
    close_unfinished(scan.store, scan.scan_id, CANCEL_REASON)
    end(scan, status)
    page = scan.pages.scan(scan.scan_id, "", {})
    assert "This assessment is incomplete" in page and "did not apply" not in page and "banner good" not in page
    assert "Semgrep" in page and CANCEL_REASON in page
    assert "does not mean that all is well" in scan.pages.scan(scan.scan_id, "findings", {})


def test_a_scan_that_checked_nothing_is_not_complete(scan, monkeypatch):
    end(scan)
    real = scan.pages.reader.view(scan.scan_id)
    core = [step.model_copy(update={"status": "completed", "ran": True}) for step in real.steps if step.section == "core"]
    data = real.data.model_copy(update={"incomplete_reasons": ["Nothing was checked"], "complete": False})
    view = replace(real, data=data, phases=[replace(real.phases[0], steps=core)])
    assert not view.problems and not view.quiet
    monkeypatch.setattr(scan.pages.reader, "view", lambda _: view)
    page = scan.pages.scan(scan.scan_id, "", {})
    assert "Nothing was checked" in page and "This assessment is incomplete" in page and "banner good" not in page
    assert "Incomplete" in scan.pages.scans({})
    assert "does not mean that all is well" in scan.pages.scan(scan.scan_id, "findings", {})


def test_a_question_that_the_scan_has_moved_past_is_not_shown(scan):
    scan.store.request_approval(scan.scan_id, "cd" * 32, "build_image", "environment", "Build — docker build")
    finish(scan, "env.provision", StepStatus.BLOCKED, "Needs approval", "Allow it with --approve build_image")
    page = scan.pages.scan(scan.scan_id, "", {})
    assert "shrike answer" not in page and "waiting for your answer" not in page and "--approve build_image" in page


@pytest.fixture
def filled(scan):
    finish(scan, "sast.builtin", StepStatus.FAILED, findings=[
        finding(1, Severity.HIGH, status=FindingStatus.VERIFIED, recommendation="Use parameters"),
        finding(2, Severity.LOW, file="web/login.py"),
        finding(3, Severity.HIGH, status=FindingStatus.FALSE_POSITIVE),
        finding(4, Severity.HIGH, category="API", kind=FindingKind.FUNCTIONAL)])
    return scan


@pytest.mark.parametrize(("query", "expected"), [
    ({}, {1, 2, 4}), ({"severity": "high"}, {1, 4}), ({"status": "verified"}, {1}), ({"status": "false_positive"}, {3}),
    ({"status": "all"}, {1, 2, 3, 4}), ({"type": "API"}, {4}), ({"q": "LOGIN problem"}, {2}), ({"severity": "critical"}, set())])
def test_filters(filled, query, expected):
    page = filled.pages.scan(filled.scan_id, "findings", query)
    assert {int(number) for number in re.findall(r"<strong>Problem (\d)", page)} == expected
    assert ("No finding matches" in page) == (not expected)


def test_the_counts_match_what_their_links_show(filled):
    page = filled.pages.scan(filled.scan_id, "", {})
    counts = {level: int(count) for level, count in re.findall(r'severity=(\w+)"><span class="number">(\d+)', page)}
    assert counts == {"critical": 0, "high": 2, "medium": 0, "low": 1, "info": 0}
    for level, count in counts.items():
        assert filled.pages.scan(filled.scan_id, "findings", {"severity": level}).count('<details class="finding"') == count
    assert "1 false alarm not counted" in words(page)


@pytest.mark.parametrize("query", [{"severity": "x"}, {"status": "x"}, {"page": "0"}, {"page": "-1"}, {"page": "²"}])
def test_invalid_filters_are_refused(filled, query):
    with pytest.raises(BadRequest):
        filled.pages.scan(filled.scan_id, "findings", query)


def test_long_lists_are_split_and_keep_the_filter(scan):
    finish(scan, "sast.builtin", StepStatus.FAILED, findings=[finding(n, Severity.LOW) for n in range(120)])
    page = scan.pages.scan(scan.scan_id, "findings", {"severity": "low", "page": "3"})
    assert page.count('<details class="finding"') == 20 and "?severity=low&amp;page=2" in page


def test_one_finding(filled):
    assert "Use parameters" in filled.pages.finding(filled.scan_id, "SHRIKE-001")
    with pytest.raises(NotFound):
        filled.pages.finding(filled.scan_id, "SHRIKE-999")


def test_tests_requirements_and_tables(scan):
    finish(scan, "func.existing", StepStatus.FAILED, cases=[
        TestCase(case_id="T-1", title="Adds numbers", category="unit", status=CaseStatus.FAILED, detail="1 != 2")])
    scan.store.save_model(scan.scan_id, "trace", TraceMatrix(rows=[
        TraceRow(requirement_id="R-1", text="Sums are right", origin="supplied", result="not_tested")]))
    finish(scan, "standards.coverage", StepStatus.COMPLETED)
    scan.store.save_model(scan.scan_id, "sections/standards.coverage/asvs", ReportSection(
        title="ASVS", columns=["Rule", "Result"], rows=[["V1 <i>", "not checked"]]))
    assert "1 != 2" in scan.pages.scan(scan.scan_id, "tests", {})
    page = scan.pages.scan(scan.scan_id, "requirements", {})
    assert "Sums are right" in page and "not tested" in page and "ASVS" in page and "V1 &lt;i&gt;" in page


def test_results_appear_as_soon_as_a_step_ends(scan):
    assert "Problem 1" not in scan.pages.scan(scan.scan_id, "findings", {})
    finish(scan, "sast.builtin", StepStatus.FAILED, findings=[finding(1, Severity.LOW)])
    assert "Problem 1" in scan.pages.scan(scan.scan_id, "findings", {})


def test_a_damaged_scan_does_not_hide_the_others(scan, tmp_path):
    other = scan.store.create_scan(tmp_path / "broken", "standard", "{}", {})
    with scan.store._db() as db:
        db.execute("INSERT INTO findings VALUES (?,?,?,?,?)", (other, "SHRIKE-001", "x", "verify", "not json"))
    page = scan.pages.scans({})
    assert "cannot be read" in page and f"/scans/{scan.scan_id}" in page


def test_the_command_prints_a_private_link_and_stops(scan, monkeypatch):
    opened = []
    monkeypatch.setattr("webbrowser.open", lambda link: opened.append(link) or True)

    def interrupted(self):
        raise KeyboardInterrupt

    monkeypatch.setattr(Dashboard, "serve_forever", interrupted)
    done = CliRunner().invoke(app, ["--no-open"])
    assert done.exit_code == 0 and "http://127.0.0.1:" in done.output and "stopped" in done.output and not opened
    CliRunner().invoke(app, [])
    assert len(opened) == 1 and "?token=" in opened[0]


def test_a_used_port_gives_a_clear_error(scan):
    with Dashboard(scan.store) as server:
        done = CliRunner().invoke(app, ["--no-open", "--port", str(server.server_port)])
    assert done.exit_code == 1 and "cannot be used" in done.output


def test_a_check_added_to_shrike_later_does_not_spoil_an_old_scan(scan):
    for spec in catalog.STEPS:
        if spec.name != "sca.osv":
            finish(scan, spec.name, StepStatus.PASSED, "Fine")
    end(scan)
    page = scan.pages.scan(scan.scan_id, "", {})
    assert "This assessment is incomplete" not in page
    assert "added to Shrike after the scan" in scan.pages.scan(scan.scan_id, "gaps", {})
