"""Runs the target's own test suites in containers without network access."""

from __future__ import annotations

import re
import subprocess
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from shrike.context import StepContext
from shrike.contracts import (
    CaseStatus,
    Confidence,
    Evidence,
    Finding,
    FindingKind,
    FindingStatus,
    Severity,
    StepResult,
    StepStatus,
    TestCase,
    ToolOutcome,
    fingerprint_of,
)
from shrike.redaction import redact
from shrike.sandbox import tail
from shrike_tests import playwright_suites, runners, suite_coverage, toolchains
from shrike_tests.runners import InstallError, ReportError, Suite, TestReport
from shrike_tests.suite_coverage import Coverage

AGENT = "functional"
MAX_FINDINGS = 100


@dataclass
class SuiteResult:
    status: StepStatus
    reason: str = ""
    cases: list[TestCase] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)
    coverage: Coverage = field(default_factory=lambda: Coverage("the suite gave no result"))


def run(ctx: StepContext) -> StepResult:
    files, cut_short = runners.walk(ctx.target)
    python = runners.python_suites(ctx.target, files)
    node, node_gaps = runners.node_suites(ctx.target, files)
    compiled, compiled_gaps = toolchains.find(ctx.target, files)
    browser, browser_gaps = playwright_suites.find(ctx.target, files)
    suites = [*python, *node, *compiled, *browser]
    gaps = [*node_gaps, *compiled_gaps, *browser_gaps]
    if cut_short:
        gaps.append(f"Only the first {runners.MAX_FILES} files were searched for tests")
    if not suites:
        return _nothing_to_run(ctx, gaps)

    results: list[tuple[Suite, SuiteResult]] = []
    for suite in suites:
        results.append((suite, _run_suite(ctx, suite, files)))

    status, reason = _combine(results)
    cases = [case for _, result in results for case in result.cases]
    findings = [finding for _, result in results for finding in result.findings]
    gaps += [gap for _, result in results for gap in result.gaps]
    if len(findings) > MAX_FINDINGS:
        gaps.append(f"{len(findings) - MAX_FINDINGS} more failing tests are listed as test cases, not as findings")
        findings = findings[:MAX_FINDINGS]
    counts = Counter(case.status.value for case in cases)
    text = ", ".join(f"{number} {name}" for name, number in sorted(counts.items())) or "no results"
    measured = [(suite, result.coverage) for suite, result in results]
    if known := [f"{suite.title} {item.percent}%" for suite, item in measured if item.percent is not None]:
        text += f". Lines of code that ran: {', '.join(known[:5])}"
    for suite, item in measured:
        if item.percent is None:
            gaps.append(f"Code coverage of {suite.title} was not measured: {item.reason}")
        else:
            cases.append(_coverage_case(ctx, suite, item))
    return StepResult(status=status, reason=reason, findings=findings, cases=cases,
                      summary=f"Ran {len(suites)} test suite(s) in isolation: {text}",
                      coverage_gaps=list(dict.fromkeys(gaps)),
                      metrics={"suites": [{"suite": suite.title, "status": result.status.value,
                                           "cases": len(result.cases)} for suite, result in results],
                               "code_coverage": {suite.title: "not measured" if item.percent is None else f"{item.percent}%"
                                                 for suite, item in measured},
                               **{f"cases_{name}": number for name, number in counts.items()}})


def _coverage_case(ctx: StepContext, suite: Suite, item: Coverage) -> TestCase:
    """Marked as partial because no limit was applied: a percentage is neither a pass nor a fail."""
    worst = sorted(item.files, key=lambda file: file[1] - file[2])[:50]
    text = "\n".join(f"{covered}/{lines}  {path}" for path, covered, lines in worst if lines)
    evidence = ctx.evidence("coverage", f"Files of {suite.title} with the most lines that did not run",
                            f"func_existing/{suite.slug}/coverage.txt", runners.clean(f"lines run/all lines\n{text}\n"))
    return TestCase(case_id=_case_id(suite, "code coverage"), title=f"Code coverage of {suite.title}", category="coverage",
                    status=CaseStatus.PARTIAL, evidence=[evidence],
                    detail=f"For information, not judged: {item.percent}% of lines ran ({item.covered} of {item.lines}), "
                           f"measured by {item.tool}, {item.scope}")


def _nothing_to_run(ctx: StepContext, gaps: list[str]) -> StepResult:
    known = ctx.manifest().test_suites
    if gaps or known:
        gaps += [f"{item.name} ({item.file or 'unknown location'}) was discovered but could not be run"
                 for item in known]
        return StepResult(status=StepStatus.UNSUPPORTED, summary="No test suite that Shrike can run",
                          reason="Tests exist, but only for runners this version does not support",
                          coverage_gaps=list(dict.fromkeys(gaps)))
    return StepResult(status=StepStatus.SKIPPED, summary="The project has no tests", reason="No test suite was found",
                      coverage_gaps=["Existing behaviour is not covered by any test in the project"])


def _combine(results: list[tuple[Suite, SuiteResult]]) -> tuple[StepStatus, str]:
    """The least reassuring suite decides, so an import error is never hidden behind another suite's pass."""
    for status in (StepStatus.ERROR, StepStatus.FAILED, StepStatus.BLOCKED, StepStatus.PASSED):
        matching = [(suite, result) for suite, result in results if result.status is status]
        if matching:
            return status, "; ".join(f"{suite.title}: {result.reason}" for suite, result in matching if result.reason)
    return StepStatus.UNSUPPORTED, "; ".join(result.reason for _, result in results)


def _run_suite(ctx: StepContext, suite: Suite, files: list[str]) -> SuiteResult:
    compiled = suite.runner in toolchains.TOOLCHAINS
    if suite.runner == "playwright" and not playwright_suites.address(ctx):
        return SuiteResult(StepStatus.BLOCKED, "these tests need the running application, which this scan did not start",
                           gaps=[f"{suite.title} was not run"])
    if suite.ecosystem == "python":
        deps = runners.suite_dependencies(ctx.target, suite.home, files, suite.runner)
    elif compiled:
        deps = toolchains.dependencies(ctx.target, suite, files)
    else:
        deps = runners.node_dependencies(ctx.target, suite.home, files)
    try:
        folder = runners.install(ctx, AGENT, deps)
    except InstallError as error:
        return SuiteResult(StepStatus.BLOCKED if error.blocked else StepStatus.ERROR, redact(str(error)),
                           gaps=[*deps.gaps, f"{suite.title} was not run"])
    runner = playwright_suites if suite.runner == "playwright" else toolchains if compiled else runners
    outcome, output = runner.run_suite(ctx, AGENT, suite, folder)
    result = _assess(ctx, suite, outcome, output)
    if suite.runner == "playwright":
        result.gaps += [runners.clean(f"{suite.title}: {note}") for note in playwright_suites.notes(output)[0]]
    if result.status is not StepStatus.ERROR and result.cases:
        result.coverage = suite_coverage.measure(ctx, AGENT, suite, deps, folder, outcome)
    if runners.written(output, "project.log"):
        result.gaps.append(f"{suite.root} could not be installed as a package, so its tests ran from the source folder")
    result.gaps += deps.gaps
    return result


def _assess(ctx: StepContext, suite: Suite, outcome: ToolOutcome, output: Path) -> SuiteResult:
    compiled = suite.runner in toolchains.TOOLCHAINS
    log = tail(outcome.stdout_path, 40_000) + tail(outcome.stderr_path, 40_000)
    if compiled:
        log += toolchains.log(output)
    evidence = ctx.evidence("test_result", f"Output of {suite.title}", f"func_existing/{suite.slug}/output.txt",
                            runners.clean(log))

    def error(reason: str) -> SuiteResult:
        return SuiteResult(StepStatus.ERROR, runners.clean(reason, log), gaps=[f"{suite.title} gave no complete result"])

    if outcome.timed_out:
        return error("the tests did not finish in time")
    if outcome.truncated:
        return error("the tests produced too much output")
    if outcome.exit_code in {runners.SETUP_FAILED, 125}:
        return error(f"the container could not be prepared (exit code {outcome.exit_code})")
    if suite.runner == "npm":
        if outcome.exit_code:
            return error(f"npm test exited with code {outcome.exit_code} and its runner gives no readable report")
        case = TestCase(case_id=_case_id(suite, "npm test"), title=f"npm test in {suite.root}", category="unit",
                        status=CaseStatus.PARTIAL, detail="Exited with code 0, but the number of tests is unknown",
                        duration_ms=outcome.duration_s * 1000, evidence=[evidence])
        return SuiteResult(StepStatus.UNSUPPORTED, "the test runner gives no readable report", cases=[case],
                           gaps=[f"npm test in {suite.root} exited with code 0, but no test is known to have run"])
    try:
        if compiled:
            reports = toolchains.parse(suite, outcome.exit_code, output)
        elif suite.runner == "playwright":
            reports = playwright_suites.parse(runners.read_output(output, playwright_suites.REPORT))
        else:
            text = runners.read_output(output, runners.command_for(suite)[2])
            reports = runners.parse_jest(text) if suite.runner == "jest" else runners.parse_junit(text, suite)
    except ReportError as problem:
        if suite.runner == "playwright" and playwright_suites.notes(output)[1]:
            return SuiteResult(StepStatus.BLOCKED, "these tests need another browser than Chromium",
                               gaps=[f"{suite.title} was not run"])
        if suite.runner == "django" and runners.NO_NETWORK.search(log):
            return SuiteResult(StepStatus.BLOCKED, "the tests need the project's database or another service, which the "
                               "sandbox does not provide", gaps=[f"{suite.title} was not run"])
        last = next((line.strip() for line in reversed(log.splitlines()) if line.strip()), "no output")
        return error(f"{problem} (exit code {outcome.exit_code}: {last[:200]})")
    return _from_reports(ctx, suite, outcome, reports, log)


def _from_reports(ctx: StepContext, suite: Suite, outcome: ToolOutcome, reports: list[TestReport],
                  log: str) -> SuiteResult:
    result = SuiteResult(StepStatus.PASSED)
    empty = [report.name for report in reports if report.status == "empty"]
    if empty:
        result.gaps.append(f"No tests are registered in {runners.clean(', '.join(empty[:10]))}")
    broken: list[str] = []
    seen: Counter[tuple[str, str]] = Counter()
    for report in reports:
        if report.status == "empty":
            continue
        seen[report.group, report.name] += 1
        number = seen[report.group, report.name]
        identity = f"{report.group}\0{report.name}\0{number}"
        message = runners.clean(report.message, report.trace)[:1000]
        group = "" if report.group == "test" else f"{report.group} "
        title = runners.clean((group + report.name).strip(), report.trace)[:200]
        file, line = _location(ctx.target, suite, report)
        case = TestCase(case_id=_case_id(suite, identity), title=title, category=_category(report, file),
                        status=CaseStatus.PASSED, detail=message,
                        duration_ms=None if report.seconds is None else round(report.seconds * 1000, 3))
        result.cases.append(case)
        if report.status == "skipped":
            case.status = CaseStatus.SKIPPED
        elif report.status == "collection":
            case.status = CaseStatus.BLOCKED
            case.detail = _cause(report, log)
            broken.append(f"{file or title} ({case.detail})")
            case.evidence = [_trace(ctx, suite, case, report)]
        elif report.status == "failed" and runners.NO_NETWORK.search(message):
            case.status = CaseStatus.BLOCKED
            result.gaps.append(f"{title} needs a network service that the sandbox does not provide")
        elif report.status == "failed" and runners.NO_BROWSER.search(message):
            case.status = CaseStatus.BLOCKED
            result.gaps.append(f"{title} starts its own browser, which the test container does not have")
        elif report.status == "failed" and suite.runner == "playwright" and playwright_suites.PICTURES.search(message):
            case.status = CaseStatus.BLOCKED
            result.gaps.append(f"{title} compares pictures, which look different on every computer")
        elif report.status == "flaky":
            case.status = CaseStatus.PARTIAL
        elif report.status == "failed":
            case.status = CaseStatus.FAILED
            case.evidence = [_trace(ctx, suite, case, report)]
            result.findings.append(_finding(suite, case, identity, file, line, message))

    counts = Counter(case.status for case in result.cases)
    if broken:
        result.status = StepStatus.ERROR
        result.reason = redact(f"{len(broken)} test file(s) could not be loaded or crashed: {'; '.join(broken[:5])}")
    elif suite.runner == "pytest" and outcome.exit_code in {2, 3, 4}:
        result.status, result.reason = StepStatus.ERROR, f"pytest stopped early with exit code {outcome.exit_code}"
    elif not result.cases:
        result.status, result.reason = StepStatus.ERROR, "test files exist but no tests were collected"
    elif counts[CaseStatus.SKIPPED] == len(result.cases):
        result.status, result.reason = StepStatus.ERROR, "every test was skipped, so nothing was checked"
    elif counts[CaseStatus.FAILED]:
        result.status = StepStatus.FAILED
    elif counts[CaseStatus.BLOCKED]:
        result.status = StepStatus.BLOCKED
        result.reason = f"{counts[CaseStatus.BLOCKED]} test(s) need something that the sandbox does not provide"
    elif outcome.exit_code:
        result.status = StepStatus.ERROR
        result.reason = (f"the runner exited with code {outcome.exit_code} although no test failed, for example "
                         "because of a coverage threshold or a crash after the tests")
    if result.status is StepStatus.ERROR:
        result.gaps.append(f"{suite.title} gave no complete result")
    return result


def _cause(report: TestReport, log: str) -> str:
    """The error line of a load failure; the report's own message only says that loading failed."""
    text = log if report.message == "test failed" else report.trace  # Node prints the reason but does not report it
    lines = [re.sub(r"^E\s+", "", line).strip() for line in text.splitlines() if line.strip()]
    errors = [line for line in lines if re.match(r"[\w.]*(?:Error|Exception|Exit)\b|Cannot find ", line)]
    return runners.clean((errors or [report.message])[-1], report.trace)[:300]


def _case_id(suite: Suite, identity: str) -> str:
    return f"TEST-{fingerprint_of(suite.runner, suite.root, identity)[:10]}"


def _category(report: TestReport, file: str | None) -> str:
    words = f"{report.marker} {file or report.group}".lower()
    if re.search(r"e2e|end[_-]to[_-]end", words):
        return "e2e"
    return "integration" if re.search(r"integration|(?:^|[/.])integ(?:[/.]|$)", words) else "unit"


def _location(target: Path, suite: Suite, report: TestReport) -> tuple[str | None, int | None]:
    """A path that really exists in the project. The report was written by untrusted code."""
    places: list[tuple[str, int | None]] = [(report.file, report.line)] if report.line else []
    for match in re.finditer(r"([\w./@-]+\.\w+):(\d+)", report.trace):
        if "node_modules/" not in match.group(1):
            places.append((match.group(1), int(match.group(2))))
    places += [(report.file, None), (report.group, None)]
    prefix = f"{runners.WORK}/"
    candidates = [(path.removeprefix(prefix) if path.startswith(prefix) else runners.join(suite.root, path), line)
                  for path, line in places if path]
    for path, line in candidates:
        if runners.has_file(target, path):
            return path, line
    return None, None


def _trace(ctx: StepContext, suite: Suite, case: TestCase, report: TestReport) -> Evidence:
    chain = toolchains.TOOLCHAINS.get(suite.runner)
    command = chain.test if chain else "playwright test" if suite.runner == "playwright" else \
        subprocess.list2cmdline(runners.command_for(suite)[0])
    text = f"{suite.title}\n$ {command}\n\n{case.title}\n{report.message}\n\n{report.trace[-20_000:]}\n"
    return ctx.evidence("stack_trace", f"Stack trace of {case.title}",
                        f"func_existing/{suite.slug}/{case.case_id}.txt", runners.clean(text))


def _finding(suite: Suite, case: TestCase, identity: str, file: str | None, line: int | None,
             message: str) -> Finding:
    browser = suite.runner == "playwright"
    return Finding(
        fingerprint=fingerprint_of("func.existing", suite.runner, suite.root, identity),
        kind=FindingKind.FUNCTIONAL, category="FUNCTIONAL", title=f"Failing test: {case.title}",
        severity=Severity.MEDIUM, status=FindingStatus.VERIFIED,
        # Accounts, test data and other servers that a browser test expects may be missing in the sandbox.
        confidence=Confidence.MEDIUM if browser else Confidence.HIGH,
        status_reason="Observed: the project's own test failed " + (
            "in Chromium against the sandboxed application" if browser else
            "in an isolated container without network access"),
        scanner=suite.runner, rule_id="failing-test", file=file, line=line,
        impact=f"Behaviour that the project itself specifies does not hold: {message[:300] or 'no message'}",
        recommendation="Run this test locally, then fix the code, or the test if the expected behaviour has changed.",
        evidence=case.evidence)
