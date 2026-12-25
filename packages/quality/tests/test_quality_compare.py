import json

import pytest
from shrike_quality import regression
from shrike_quality.comparison import compare, previous

from shrike.catalog import STEPS
from shrike.cli import main
from shrike.config import Config, ScanConfig
from shrike.contracts import (
    CaseStatus,
    Finding,
    FindingStatus,
    Severity,
    StepResult,
    StepStatus,
    TestCase,
    fingerprint_of,
)

PASSED, FAILED, ERROR = StepStatus.PASSED, StepStatus.FAILED, StepStatus.ERROR


def finding(name, severity=Severity.HIGH, **changes):
    return Finding(**{"fingerprint": fingerprint_of(name), "category": "SAST", "title": name, "severity": severity,
                      "scanner": "semgrep", "file": "app.py", "line": 3} | changes)


def test_case(name, status=CaseStatus.PASSED, case_id=None):
    return TestCase(case_id=case_id or name, title=name, category="unit", status=status, detail=f"{status}!")


test_case.__test__ = False


@pytest.fixture
def scan(make_ctx):
    """scan({"sast.semgrep": (status, [findings], [cases])}) -> StepContext of a scan with these results"""
    def factory(steps, status="completed", **options):
        ctx = make_ctx(**options)
        for name, (result, findings, cases, *gaps) in steps.items():
            reason = "it broke" if result in {ERROR, StepStatus.BLOCKED, StepStatus.SKIPPED} else ""
            ctx.store.step_finished(ctx.scan_id, name, "security", StepResult(
                status=result, summary="", reason=reason, findings=findings, cases=cases, coverage_gaps=gaps))
        ctx.store.set_scan_status(ctx.scan_id, status)
        return ctx
    return factory


def titles(items):
    return [item.title for item in items]


def test_new_fixed_and_still_open(scan):
    old = scan({"sast.semgrep": (FAILED, [finding("kept"), finding("gone")], [])})
    new = scan({"sast.semgrep": (FAILED, [finding("kept"), finding("added")], [])})
    result = compare(new.store, old.scan_id, new.scan_id)
    assert (titles(result.new_findings), titles(result.fixed), titles(result.still_open)) == (["added"], ["gone"], ["kept"])
    assert result.compared == ["sast.semgrep"] and not result.differences and not result.not_compared


@pytest.mark.parametrize("status", [ERROR, StepStatus.BLOCKED, StepStatus.SKIPPED, StepStatus.UNSUPPORTED])
def test_a_finding_is_not_fixed_when_its_step_did_not_run(scan, status):
    old = scan({"sast.semgrep": (FAILED, [finding("a")], []), "sca.osv": (PASSED, [], [])})
    new = scan({"sast.semgrep": (status, [], []), "sca.osv": (PASSED, [], [])})
    result = compare(new.store, old.scan_id, new.scan_id)
    assert not result.fixed and titles(result.not_checked_again) == ["a"]
    assert status.value in result.not_checked_again[0].reason
    assert [(gap.step, gap.lost) for gap in result.not_compared] == [
        ("sast.semgrep", status in {ERROR, StepStatus.BLOCKED})]


def test_a_step_that_is_missing_from_the_new_scan_fixes_nothing(scan):
    old = scan({"sast.semgrep": (FAILED, [finding("a")], [])})
    result = compare(old.store, old.scan_id, scan({"sca.osv": (PASSED, [], [])}).scan_id)
    assert not result.fixed and titles(result.not_checked_again) == ["a"] and not result.compared


def test_a_finding_of_a_step_that_did_not_run_before_is_not_called_new(scan):
    old = scan({"sast.semgrep": (ERROR, [], []), "sca.osv": (PASSED, [], [])})
    new = scan({"sast.semgrep": (FAILED, [finding("a")], []), "sca.osv": (PASSED, [], [])})
    result = compare(new.store, old.scan_id, new.scan_id)
    assert not result.new_findings and titles(result.not_checked_before) == ["a"]


def test_a_finding_that_a_broken_step_still_reports_is_open(scan):
    old = scan({"sast.semgrep": (FAILED, [finding("a")], [])})
    new = scan({"sast.semgrep": (ERROR, [finding("a")], [])})
    assert titles(compare(new.store, old.scan_id, new.scan_id).still_open) == ["a"]


def test_false_positives_and_model_findings_are_neither_new_nor_fixed(scan):
    wrong, model = {"status": FindingStatus.FALSE_POSITIVE}, {"rule_id": "llm-expectation"}
    old = scan({"sast.semgrep": (FAILED, [finding("judged"), finding("asked", **model), finding("fp", **wrong)], [])})
    new = scan({"sast.semgrep": (FAILED, [finding("judged", **wrong), finding("other", **model)], [])})
    result = compare(new.store, old.scan_id, new.scan_id)
    assert not result.new_findings and not result.fixed and not result.still_open
    assert titles(result.dismissed) == ["judged"]
    assert (titles(result.not_checked_again), titles(result.not_checked_before)) == (["asked"], ["other"])


def test_cases_are_matched_by_title_when_their_ids_are_numbers(scan):
    """API-001 is another check after an endpoint was added."""
    passed, failed = CaseStatus.PASSED, CaseStatus.FAILED
    old = scan({"api.contract": (PASSED, [], [
        test_case("GET /a", passed, "API-001"), test_case("GET /b", passed, "API-002"),
        test_case("GET /c", failed, "API-003"), test_case("GET /d", passed, "API-004"),
        test_case("baseline: 50 requests", passed, "PERF-baseline")])})
    new = scan({"api.contract": (FAILED, [], [
        test_case("GET /new", failed, "API-001"), test_case("GET /a", passed, "API-002"),
        test_case("GET /b", failed, "API-003"), test_case("GET /c", failed, "API-004"),
        test_case("GET /d", CaseStatus.BLOCKED, "API-005"), test_case("baseline: 80 requests", failed, "PERF-baseline")])})
    result = compare(new.store, old.scan_id, new.scan_id)
    assert titles(result.stopped_passing) == ["GET /b", "baseline: 80 requests"]
    assert titles(result.not_run_again) == ["GET /d"]


def test_cases_that_share_a_title_passed_only_together(scan):
    both = [test_case("same", CaseStatus.PASSED, "API-001"), test_case("same", CaseStatus.FAILED, "API-002")]
    old, new = scan({"api.contract": (FAILED, [], both)}), scan({"api.contract": (FAILED, [], both)})
    assert not compare(new.store, old.scan_id, new.scan_id).stopped_passing


def test_another_target_url_is_another_application(scan):
    steps = {"api.contract": (FAILED, [finding("a")], [test_case("t")]), "sca.osv": (PASSED, [], [])}
    old = scan(steps)
    new = scan({"api.contract": (FAILED, [finding("b")], [test_case("t", CaseStatus.FAILED)]), "sca.osv": (PASSED, [], [])},
               options={"target_url": "https://staging.example.com"})
    result = compare(new.store, old.scan_id, new.scan_id)
    assert result.compared == ["sca.osv"] and not result.new_findings and not result.fixed and not result.stopped_passing
    assert any("target URL" in item for item in result.differences)


def test_mode_scope_and_new_gaps_are_named(scan):
    old = scan({"sast.semgrep": (FAILED, [finding("a")], [])})
    new = scan({"sast.semgrep": (PASSED, [], [], "2 files were too large")},
               config=Config(scan=ScanConfig(mode="quick", only=["sast"])))
    result = compare(new.store, old.scan_id, new.scan_id)
    assert any("scan.mode: standard then, quick now" in item for item in result.differences)
    assert any("scan.only" in item for item in result.differences)
    assert "2 files were too large" in result.notes[0]


def test_the_previous_scan_is_the_last_completed_one_of_this_folder(scan, tmp_path):
    other = tmp_path / "other"
    wanted = scan({})
    scan({}, status="incomplete")
    scan({}, status="cancelled")
    scan({}, target=other)
    now = scan({}, status="running")
    scan({})  # started later
    assert previous(now.store, now.scan_id) == wanted.scan_id


# --- the step --------------------------------------------------------------------------------------


def test_the_first_scan_is_skipped(scan):
    result = regression.run(scan({"sast.semgrep": (PASSED, [], [])}, status="running"))
    assert result.status is StepStatus.SKIPPED and "first scan" in result.reason


def test_only_unfinished_scans_before_is_skipped(scan):
    scan({"sast.semgrep": (PASSED, [], [])}, status="incomplete")
    result = regression.run(scan({"sast.semgrep": (PASSED, [], [])}, status="running"))
    assert result.status is StepStatus.SKIPPED and "none of them" in result.reason


def test_nothing_in_common_is_skipped(scan):
    scan({"sast.semgrep": (FAILED, [finding("a")], [])})
    result = regression.run(scan({"sast.semgrep": (ERROR, [], [])}, status="running"))
    assert result.status is StepStatus.SKIPPED and any("may still be there" in gap for gap in result.coverage_gaps)


def test_the_step_reports_changes_without_repeating_findings(scan):
    old = scan({"sast.semgrep": (FAILED, [finding("gone")], []), "func.existing": (PASSED, [], [test_case("t")])})
    new = scan({"sast.semgrep": (FAILED, [finding("added")], []),
                "func.existing": (FAILED, [], [test_case("t", CaseStatus.FAILED)])}, status="running")
    result = regression.run(new)
    assert result.status is FAILED and result.findings == [] and old.scan_id in result.summary
    assert result.metrics["new_findings"] == result.metrics["fixed"] == result.metrics["stopped_passing"] == 1
    assert [case.status for case in result.cases] == [CaseStatus.FAILED, CaseStatus.FAILED]
    assert "SHRIKE-001 high: added" in result.cases[0].detail
    text = (new.run_dir / result.cases[0].evidence[0].artifact).read_text(encoding="utf-8")
    assert "Fixed (1)" in text and "gone" in text


def test_steps_that_run_later_are_not_called_missing(scan):
    names = [step.name for step in STEPS]
    later = names[names.index("quality.regression") + 1]
    old = scan({"sast.semgrep": (PASSED, [], []), later: (FAILED, [finding("a")], [test_case("t")])})
    now = scan({"sast.semgrep": (PASSED, [], [])}, status="running")
    result = regression.run(now)
    assert result.status is PASSED and result.coverage_gaps == []
    assert titles(compare(now.store, old.scan_id, now.scan_id).not_checked_again) == ["a"]  # `shrike compare` does say so


def test_no_change_passes(scan):
    steps = {"sast.semgrep": (FAILED, [finding("a")], [])}
    scan(steps)
    assert regression.run(scan(steps, status="running")).status is PASSED


# --- the command -----------------------------------------------------------------------------------


@pytest.fixture
def pair(scan):
    old = scan({"sast.semgrep": (FAILED, [finding("gone")], []), "sca.osv": (PASSED, [], [])})
    new = scan({"sast.semgrep": (FAILED, [finding("[red]added", Severity.MEDIUM)], []), "sca.osv": (PASSED, [], [])})
    return old.scan_id, new.scan_id


@pytest.mark.parametrize(("level", "code"), [("critical", 0), ("high", 0), ("medium", 2), ("low", 2)])
def test_exit_code_depends_only_on_new_findings(pair, capsys, level, code):
    assert main(["compare", "--fail-on", level]) == code
    assert "[red]added" in capsys.readouterr().out


@pytest.mark.parametrize("order", [
    "compare OLD NEW --json --fail-on medium", "compare --json OLD --fail-on=medium NEW", "compare OLD --fail-on medium --json",
    "compare --fail-on medium --json"])
def test_json_and_the_order_of_arguments(pair, capsys, order):
    names = {"OLD": pair[0], "NEW": pair[1][:8]}
    assert main([names.get(word, word) for word in order.split()]) == 2
    data = json.loads(capsys.readouterr().out)
    assert (data["old"]["scan_id"], data["new"]["scan_id"], data["exit_code"]) == (*pair, 2)
    assert [item["title"] for item in data["fixed"]] == ["gone"]


def test_a_check_that_broke_is_not_a_clean_comparison(scan, capsys):
    scan({"sast.semgrep": (PASSED, [], []), "sca.osv": (PASSED, [], [])})
    scan({"sast.semgrep": (ERROR, [], []), "sca.osv": (PASSED, [], [])}, status="incomplete")
    assert main(["compare"]) == 1
    assert "sast.semgrep" in capsys.readouterr().out.splitlines()[-1]


def test_a_check_that_was_already_broken_does_not_fail_the_build(scan):
    steps = {"sast.semgrep": (ERROR, [], []), "sca.osv": (PASSED, [], [])}
    old, new = scan(steps, status="incomplete"), scan(steps, status="incomplete")
    assert main(["compare", old.scan_id, new.scan_id]) == 0


def test_nothing_to_compare_with(scan, capsys):
    only = scan({"sast.semgrep": (PASSED, [], [])})
    assert main(["compare"]) == 1 and "no earlier scan" in capsys.readouterr().err
    assert main(["compare", only.scan_id]) == 1
    assert main(["compare", "ffff"]) == 2
    running = scan({}, status="running")
    assert main(["compare", only.scan_id, running.scan_id]) == 1 and "has not ended" in capsys.readouterr().err


def test_a_finding_that_vanished_behind_a_new_gap_is_not_fixed(scan):
    old = scan({"sca.osv": (FAILED, [finding("a")], [], "Known gap")})
    new = scan({"sca.osv": (PASSED, [], [], "Known gap", "requirements.txt could not be read")})
    result = compare(new.store, old.scan_id, new.scan_id)
    assert not result.fixed and "0 fixed" in result.summary and "1 not checked again" in result.summary
    assert "requirements.txt" in result.not_checked_again[0].reason
    same = scan({"sca.osv": (PASSED, [], [], "Known gap")})
    assert titles(compare(new.store, old.scan_id, same.scan_id).fixed) == ["a"], "it was found despite this gap"


def test_a_finding_of_two_steps_is_fixed_only_if_both_ran(scan):
    old = scan({"sca.osv": (FAILED, [finding("a")], []), "sca.trivy": (FAILED, [finding("a")], [])})
    new = scan({"sca.osv": (PASSED, [], []), "sca.trivy": (ERROR, [], [])})
    result = compare(new.store, old.scan_id, new.scan_id)
    assert not result.fixed and "sca.trivy now" in result.not_checked_again[0].reason


@pytest.mark.parametrize("after", [
    [test_case("t", CaseStatus.PARTIAL)], [test_case("t"), test_case("t", CaseStatus.BLOCKED)], []])
def test_a_test_that_no_longer_passes_fully_is_named(scan, after):
    old = scan({"func.existing": (PASSED, [], [test_case("t")])})
    result = compare(old.store, old.scan_id, scan({"func.existing": (PASSED, [], after)}).scan_id)
    assert [item.title for item in result.not_run_again] == ["t"] and not result.stopped_passing
    assert "without a full result now: 1" in result.summary
