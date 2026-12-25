import json
import re

import pytest
from shrike_standards import matrix
from shrike_standards.matrix import Check, Item, Result, assess, standards

from shrike.catalog import BY_NAME, STEPS
from shrike.config import Config
from shrike.contracts import (
    CaseStatus,
    Finding,
    FindingStatus,
    ReportSection,
    Severity,
    StepResult,
    StepStatus,
    TestCase,
    fingerprint_of,
)
from shrike.orchestration import commands
from shrike.orchestration.runner import coverage_problems
from shrike.packages import ROOTS
from shrike.reporting import build
from shrike.spec import TYPES

DEEP = Config.model_validate({"scan": {"mode": "deep"}})
ITEMS = {item.id: item for standard in standards() for item in standard.items}


def finish(ctx, name, status=StepStatus.PASSED, **result):
    reason = result.pop("reason", "" if status in {"passed", "failed", "completed"} else "A reason")
    ctx.store.step_finished(ctx.scan_id, name, BY_NAME[name].agent,
                            StepResult(status=status, summary="Done", reason=reason, **result))


def finding(name="Problem", **changes):
    return Finding(**{"fingerprint": fingerprint_of(name, sorted(changes.items(), key=str)), "title": name,
                      "category": "SAST", "severity": Severity.HIGH, "scanner": "semgrep"} | changes)


def case(category, status=CaseStatus.PASSED, number=1):
    return TestCase(case_id=f"C-{category}-{number}", title="A test", category=category, status=status)


def rows(ctx):
    return {row.id: row for standard in assess(ctx.store, ctx.scan_id).standards for row in standard.items}


def results(ctx, *names):
    found = rows(ctx)
    return [found[name].result for name in names]


# --- the mapping ---------------------------------------------------------------------------------


def test_the_lists_are_complete():
    ids = {standard.id: [item.id for item in standard.items] for standard in standards()}
    assert ids["owasp-top10-2025"] == [f"A{n:02d}:2025" for n in range(1, 11)]
    assert ids["owasp-top10-2021"] == [f"A{n:02d}:2021" for n in range(1, 11)]
    assert ids["owasp-api-2023"] == [f"API{n}:2023" for n in range(1, 11)]
    assert ids["owasp-llm-2025"] == [f"LLM{n:02d}:2025" for n in range(1, 11)]
    assert ids["owasp-asvs-5.0.0"] == [f"V{n}" for n in range(1, 18)]
    assert len(ids["owasp-wstg-4.2"]) == 12 and len(set(ids["cwe-top25-2026"])) == 25
    assert len(ITEMS) == sum(map(len, ids.values()))


def test_the_mapping_names_only_steps_and_types_that_exist():
    for item in ITEMS.values():
        for check in item.checks:
            assert check.step in BY_NAME or check.type in TYPES, (item.id, check)
        assert not (item.person and item.full)
        # Without a step and without a person to ask, the text has to say that nothing exists.
        assert item.checks or item.person or "Shrike has no check for this" in item.missing, item.id


def test_every_label_that_shrike_gives_a_finding_belongs_somewhere():
    """If this fails, a check reports a new weakness: add it to the items in mapping.yaml where it belongs."""
    texts = [path.read_text(encoding="utf-8") for root in ROOTS if root.name != "shrike_standards"
             for pattern in ("*.py", "*.yaml") for path in root.rglob(pattern)]
    labels = {tag for text in texts for tag in re.findall(r"\b(?:A|API|LLM)\d{1,2}:20\d\d\b", text)}
    weaknesses = {int(number) for text in texts for number in re.findall(r"\bCWE-(\d+)\b", text)}
    assert labels and labels <= set(ITEMS)
    current = {tag for item in ITEMS.values() if item.id.endswith(":2025") for tag in item.tags}
    assert {label for label in labels if label.endswith(":2021")} <= current  # the 2025 edition has them all too
    code = "\n".join(texts).replace("_", "-")
    for item in ITEMS.values():
        assert all(f'"{rule.removeprefix("llm-")}"' in code for rule in item.rules), item.id
    assert weaknesses and weaknesses <= {number for item in ITEMS.values() for number in item.cwe}


def test_a_static_rule_exists_for_each_weakness_said_to_be_checked_by_patterns():
    rules = {int(number) for root in ROOTS for path in root.rglob("rules/sast/*.yaml")
             for number in re.findall(r"CWE-(\d+)", path.read_text(encoding="utf-8"))}
    for item in next(item for item in standards() if item.id.startswith("cwe")).items:
        if Check(step="sast.semgrep") in item.checks:
            assert rules & set(item.cwe), item.id


def test_nothing_claims_compliance():
    text = json.dumps([standard.model_dump() for standard in standards()]).lower()
    assert not re.search(r"complian|compliant|certif(ied|ication)|conform", text)
    assert "not an audit" in matrix.NOTE


# --- results -------------------------------------------------------------------------------------


@pytest.mark.parametrize("status", ["skipped", "blocked", "unsupported", "error"])
def test_a_step_that_did_not_run_counts_as_not_checked(make_ctx, status):
    ctx = make_ctx(config=DEEP)
    finish(ctx, "sast.semgrep", StepStatus(status), reason="It could not")
    finish(ctx, "infra.trivy", StepStatus(status), reason="It could not")
    found = rows(ctx)
    for name in ("A10:2021", "CWE-89", "IaC"):
        assert found[name].result is Result.NOT_CHECKED
        assert "It could not" in found[name].missing and found[name].checked_by == []
        assert found[name].basis == "Nothing"


def test_unfinished_steps_and_their_old_results_do_not_count(make_ctx):
    ctx = make_ctx(config=DEEP)
    finish(ctx, "infra.trivy")
    assert results(ctx, "IaC") == [Result.CLEAR]
    ctx.store.step_started(ctx.scan_id, "infra.trivy", "security", 2)
    assert results(ctx, "IaC") == [Result.NOT_CHECKED]


def test_no_issues_found_needs_every_step_without_gaps(make_ctx):
    ctx = make_ctx(config=DEEP)
    finish(ctx, "secrets.gitleaks")
    assert results(ctx, "Secrets") == [Result.PARTLY]
    assert "Secrets in git history" in rows(ctx)["Secrets"].missing
    finish(ctx, "secrets.history", coverage_gaps=["One branch was not read"])
    assert results(ctx, "Secrets") == [Result.PARTLY]
    finish(ctx, "secrets.history")
    assert results(ctx, "Secrets") == [Result.CLEAR]


def test_a_clean_run_of_everything_is_still_mostly_partial(make_ctx):
    ctx = make_ctx(config=DEEP)
    for spec in STEPS:
        if spec.phase in matrix.ASSESSING:
            finish(ctx, spec.name, metrics={"protected_endpoints_tried": 3, "openapi": "openapi.yaml"},
                   cases=[case(name) for name in ("unit", "integration", "api", "negative", "authentication", "ui",
                                                  "accessibility", "performance", "boundary")])
    assert {name for name, row in rows(ctx).items() if row.result is Result.CLEAR} == {"SCA", "Secrets", "IaC"}
    assert results(ctx, "A01:2025", "WSTG-BUSL", "CWE-416", "V10") == [
        Result.PARTLY, Result.PERSON, Result.NOT_CHECKED, Result.NOT_CHECKED]


def test_findings_are_placed_by_label_with_its_year_and_by_weakness(make_ctx):
    ctx = make_ctx(config=DEEP)
    finish(ctx, "sast.semgrep", StepStatus.FAILED, findings=[
        finding("Eval", cwe=["CWE-95"], owasp=["A03:2021 - Injection"]),
        finding("Prompt", category="AI", cwe=["CWE-1427"], owasp=["LLM01:2025 - Prompt Injection"])])
    finish(ctx, "dast.passive", StepStatus.FAILED, findings=[
        finding("Errors", category="DAST", cwe=["CWE-209"], owasp=["A05:2021 Security Misconfiguration"])])
    finish(ctx, "dast.zap", StepStatus.FAILED, findings=[finding("Frames", category="DAST", cwe=["CWE-1021"])])
    issues = {name for name, row in rows(ctx).items() if row.result is Result.ISSUES}
    assert {"A03:2021", "A05:2025", "CWE-94", "V1", "SAST", "LLM01:2025", "CWE-77", "A05:2021", "A02:2025", "A10:2025",
            "WSTG-ERRH", "V16", "CWE-200", "DAST", "WSTG-CLNT"} <= issues
    assert not {"A03:2025", "A01:2021", "A01:2025", "CWE-79", "LLM05:2025", "SCA", "A10:2021"} & issues


@pytest.mark.parametrize(("changes", "items"), [
    ({"category": "DAST", "cwe": ["CWE-306"], "owasp": ["A01:2021 Broken Access Control"]},  # a protected route answers anyone
     ["A01:2025", "API2:2023", "API5:2023", "WSTG-ATHZ", "V8", "CWE-306", "CWE-862", "CWE-284"]),
    ({"category": "API", "rule_id": "schema"}, ["Contract", "API", "V4"]),
    ({"category": "AI", "rule_id": "llm-prompt-injection", "cwe": ["CWE-1427"]}, ["LLM01:2025", "CWE-77"]),
    ({"category": "AI", "rule_id": "llm-data-exposure", "cwe": ["CWE-200"]}, ["LLM02:2025"]),
])
def test_a_finding_reaches_every_item_it_contradicts(make_ctx, changes, items):
    ctx = make_ctx(config=DEEP)
    finish(ctx, "dast.passive", StepStatus.FAILED, findings=[finding(**changes)],
           metrics={"protected_endpoints_tried": 1})
    assert results(ctx, *items) == [Result.ISSUES] * len(items)


def test_a_flaw_in_a_dependency_is_not_a_flaw_in_the_projects_own_code(make_ctx):
    ctx = make_ctx(config=DEEP)
    finish(ctx, "sca.osv", StepStatus.FAILED, findings=[finding(
        "Library", category="SCA", package="x", cwe=["CWE-79"], owasp=["A06:2021 - Vulnerable and Outdated Components"])])
    assert results(ctx, "SCA", "A06:2021", "A03:2025", "V15") == [Result.ISSUES] * 4
    assert results(ctx, "CWE-79", "A03:2021") == [Result.NOT_CHECKED] * 2


def test_false_positives_and_notes_are_not_issues(make_ctx):
    ctx = make_ctx(config=DEEP)
    finish(ctx, "infra.trivy", findings=[finding("Wrong", category="IAC", status=FindingStatus.FALSE_POSITIVE)])
    assert results(ctx, "IaC") == [Result.CLEAR]
    finish(ctx, "infra.trivy", findings=[finding("Note", category="IAC", severity=Severity.INFO)])
    row = rows(ctx)["IaC"]
    assert row.result is Result.PARTLY and "1 note for information" in row.basis


def test_kinds_of_tests_need_a_test_of_that_kind(make_ctx):
    ctx = make_ctx(config=DEEP)
    finish(ctx, "func.existing", cases=[case("unit"), case("integration", CaseStatus.SKIPPED)])
    assert results(ctx, "Unit", "Integration") == [Result.PARTLY, Result.NOT_CHECKED]
    assert "had no result about this" in rows(ctx)["Integration"].missing
    finish(ctx, "func.existing", StepStatus.FAILED, cases=[case("unit"), case("unit", CaseStatus.FAILED, 2)])
    row = rows(ctx)["Unit"]
    assert row.result is Result.ISSUES and "1 of 2 tests passed" in row.basis


def test_access_and_contract_checks_need_something_to_look_at(make_ctx):
    ctx = make_ctx(config=DEEP)
    finish(ctx, "dast.passive", metrics={"protected_endpoints_tried": 0})
    finish(ctx, "api.contract", metrics={"openapi": ""})
    assert results(ctx, "CWE-306", "V8", "A07:2021", "Contract") == [Result.NOT_CHECKED] * 4


def test_problems_reported_by_fuzzing_and_regression_steps_count(make_ctx):
    names = [step.name for step in STEPS if step.types & {"fuzz"}]
    ctx = make_ctx(config=DEEP)
    if not names:
        pytest.skip("No fuzzing step is installed")
    finish(ctx, names[0], StepStatus.FAILED)
    assert results(ctx, "Fuzz") == [Result.ISSUES]


def test_a_step_or_type_that_is_not_installed_is_not_checked(make_ctx, monkeypatch):
    monkeypatch.setattr(matrix, "STEPS", ())
    ctx = make_ctx(config=DEEP)
    scan = matrix._Scan(build(ctx.store, ctx.scan_id))
    row = scan.row(Item(id="X", title="X", missing="All", checks=[Check(step="gone.step"), Check(type="fuzz")]))
    assert row.result is Result.NOT_CHECKED
    assert "gone.step (not installed)" in row.missing and "not part of this installation" in row.missing


# --- the step, the report and the command --------------------------------------------------------


def run_step(ctx):
    result = BY_NAME[matrix.STEP].execute(ctx)
    ctx.store.step_finished(ctx.scan_id, matrix.STEP, "standards", result)
    return result


def test_a_scan_that_checked_nothing_does_not_look_checked(make_ctx):
    ctx = make_ctx()
    for spec in STEPS:
        if spec.name not in {matrix.STEP, "report"}:
            core = spec.section == "core"
            finish(ctx, spec.name, StepStatus.COMPLETED if core else StepStatus.SKIPPED)
    result = run_step(ctx)
    assert result.status is StepStatus.SKIPPED and result.reason
    assert coverage_problems(ctx.store, ctx.scan_id)
    data = build(ctx.store, ctx.scan_id)
    assert not data.complete and data.sections == []


def test_the_step_adds_its_tables_to_the_report(make_ctx):
    ctx = make_ctx()
    finish(ctx, "sast.semgrep")
    result = run_step(ctx)
    assert result.status is StepStatus.COMPLETED and not result.findings
    shown = build(ctx.store, ctx.scan_id).sections
    assert [item.title for item in shown] == ["Coverage of testing standards", "Kinds of testing", "OWASP Top 10 2025",
                                              "OWASP Top 10 2021", "OWASP API Security Top 10 2023",
                                              "OWASP Top 10 for LLM Applications 2025",
                                              "OWASP Web Security Testing Guide 4.2",
                                              "OWASP Application Security Verification Standard 5.0.0",
                                              "CWE Top 25 2026"]
    assert all(isinstance(item, ReportSection) and item.step == matrix.STEP for item in shown)
    assert "[REDACTED]" not in json.dumps([item.model_dump() for item in shown])


@pytest.mark.parametrize("reverse", [False, True])
def test_the_command_prints_json(make_ctx, capsys, reverse):
    ctx = make_ctx()
    finish(ctx, "sast.semgrep", StepStatus.FAILED, findings=[finding(cwe=["CWE-89"])])
    options = [ctx.scan_id[:8], "--json"]
    assert commands.run(["standards", *(reversed(options) if reverse else options)]) == 0
    data = json.loads(capsys.readouterr().out)
    items = {item["id"]: item for standard in data["standards"] for item in standard["items"]}
    assert data["scan_id"] == ctx.scan_id and data["note"] == matrix.NOTE
    assert items["CWE-89"]["result"] == "Issues found" and items["CWE-89"]["findings"] == ["SHRIKE-001"]


def test_the_command_prints_tables_and_works_without_the_project(make_ctx, capsys):
    ctx = make_ctx()
    finish(ctx, "sast.semgrep")
    ctx.target.rmdir()
    assert commands.run(["standards"]) == 0
    text = capsys.readouterr()
    assert "OWASP Top 10 2025" in text.out and "not an audit" in text.out and "has not ended" in text.err
    assert commands.run(["standards", "zzz"]) == 2
