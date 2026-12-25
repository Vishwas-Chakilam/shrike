import base64
import csv
import hashlib
import io
import json
import re
import sys
from html.parser import HTMLParser
from pathlib import Path

import pytest
import typer
from PIL import Image
from pypdf import PdfReader

from shrike.catalog import STEPS, exclusion
from shrike.config import Config, load
from shrike.contracts import (
    CaseStatus,
    Dependency,
    Endpoint,
    Evidence,
    Finding,
    FindingKind,
    FindingStatus,
    Located,
    Manifest,
    ReportSection,
    Requirement,
    RequirementSet,
    Severity,
    StepResult,
    StepStatus,
    TestCase,
    Threat,
    ThreatModel,
    TraceMatrix,
    TraceRow,
    fingerprint_of,
)
from shrike.orchestration.commands import app
from shrike.orchestration.runner import coverage_problems
from shrike.reporting import RenderError, ReportData, build, pdf, render
from shrike.reporting.export import to_sarif
from shrike.reporting.text import clean, csv_cell
from shrike.steps import report as report_step

ROOT = Path(__file__).resolve().parent.parent
ALL = ("json", "sarif", "csv", "html", "pdf")
DEEP = Config.model_validate({"scan": {"mode": "deep"}})


def finding(name="Shell command built from user input", **changes) -> Finding:
    values = {"fingerprint": fingerprint_of(name, sorted(changes.items(), key=str)), "category": "SAST", "title": name,
              "severity": Severity.HIGH, "scanner": "semgrep", "rule_id": "python.shell", "file": "src/app.py",
              "line": 12, "recommendation": "Pass an argument list."} | changes
    return Finding(**values)


def finish(ctx, name, status=StepStatus.PASSED, attempt=1, **result) -> None:
    agent = next(step.agent for step in STEPS if step.name == name)
    ctx.store.step_started(ctx.scan_id, name, agent, attempt)
    ctx.store.step_finished(ctx.scan_id, name, agent, StepResult(status=status, summary=result.pop("summary", "Done"),
                                                                **result))


def screenshot(ctx, name="evidence/home.png", size=(900, 500)) -> Evidence:
    path = ctx.run_dir / name
    path.parent.mkdir(parents=True, exist_ok=True)
    picture = Image.new("RGB", size, "#dfe7f2")
    picture.paste("#31527a", (0, 0, size[0], size[1] // 8))
    picture.save(path)
    return Evidence(kind="screenshot", summary="Login page at 900 pixels", artifact=name)


def seed(ctx) -> None:
    """A realistic scan with a step in every status."""
    ctx.save("manifest", Manifest(
        target=str(ctx.target), files_total=148, languages={"Python": 61, "TypeScript": 40}, app_types=["web", "api"],
        frameworks=[Located(name="FastAPI", file="src/main.py", line=4)], package_managers=["pip", "npm"],
        dependencies=[Dependency(name="requests", version="2.19.0", ecosystem="PyPI", manifest="requirements.txt")],
        endpoints=[Endpoint(method="POST", path="/login", file="src/auth.py", line=20, auth_hint="public"),
                   Endpoint(method="GET", path="/orders/{id}", file="src/orders.py", line=8)],
        data_stores=[Located(name="PostgreSQL", file="src/db.py", line=3)], dockerfiles=["Dockerfile"],
        architecture_mermaid="flowchart LR\n  Browser --> API\n  API --> PostgreSQL"))
    ctx.save("threat_model", ThreatModel(
        assets=["Customer accounts", "Order history"], trust_boundaries=["Internet to API"],
        data_flows=["Browser to API over HTTPS"], threats=[Threat(
            threat_id="T-1", stride="Spoofing", title="Stolen session cookie", asset="Customer accounts",
            boundary="Internet to API", description="A stolen cookie could be reused until it expires.",
            mitigations=["Set Secure and HttpOnly", "Expire idle sessions"], source="rule")]))
    ctx.save("trace", TraceMatrix(rows=[
        TraceRow(requirement_id="R-1", text="Customers can sign in", origin="supplied", case_ids=["F-1"],
                 result="passed"),
        TraceRow(requirement_id="R-2", text="Orders are visible only to their owner", origin="supplied",
                 result="not_tested", note="Needs two test accounts")]))
    finish(ctx, "discover", StepStatus.COMPLETED, summary="148 files, web and api")
    finish(ctx, "sast.builtin")
    log = ctx.evidence("scanner_output", "Semgrep match", "semgrep-1.txt", "src/app.py:12 subprocess.run(cmd)")
    finish(ctx, "sast.semgrep", StepStatus.FAILED, summary="2 findings", findings=[
        finding(severity=Severity.CRITICAL, status=FindingStatus.VERIFIED, cwe=["CWE-78"], owasp=["A03:2021"],
                impact="Someone could run commands on the server.", evidence=[log],
                status_reason="The input reaches the call in the source."),
        finding("Weak hash in a test helper", severity=Severity.LOW, status=FindingStatus.FALSE_POSITIVE,
                file="tests/util.py", rule_id="python.md5", status_reason="Used only to name temporary files.")],
        coverage_gaps=["1 file was larger than 5 MB: assets/data.py"])
    finish(ctx, "secrets.gitleaks")
    packages = {"category": "SCA", "package": "requests", "package_version": "2.19.0", "fixed_version": "2.20.0",
                "file": "requirements.txt", "line": None, "recommendation": "Upgrade requests to 2.20.0."}
    finish(ctx, "sca.osv", StepStatus.FAILED, summary="1 vulnerable package", findings=[
        finding("requests can leak credentials on redirect", scanner="osv-scanner", rule_id="CVE-2018-18074",
                advisory="CVE-2018-18074", cvss=7.5, status=FindingStatus.VERIFIED, **packages)])
    finish(ctx, "sca.trivy", StepStatus.ERROR, summary="No result", reason="trivy timed out after 1800 s", attempt=3)
    finish(ctx, "infra.trivy")
    finish(ctx, "ai.review", StepStatus.SKIPPED, summary="Not needed", reason="No AI features were found")
    finish(ctx, "threat.model", StepStatus.COMPLETED)
    finish(ctx, "brd.extract", StepStatus.COMPLETED)
    finish(ctx, "plan", StepStatus.COMPLETED)
    finish(ctx, "env.provision", StepStatus.COMPLETED)
    finish(ctx, "func.existing", StepStatus.FAILED, summary="1 of 2 tests failed", cases=[
        TestCase(case_id="F-1", title="Sign in with a valid account", category="e2e", status=CaseStatus.PASSED,
                 duration_ms=420, requirement_ids=["R-1"]),
        TestCase(case_id="F-2", title="Order total includes tax", category="unit", status=CaseStatus.FAILED,
                 detail="expected 12.10, got 11.00")],
        findings=[finding("Order total leaves out tax", kind=FindingKind.FUNCTIONAL, category="FUNCTIONAL",
                          severity=Severity.HIGH, cvss=9.9, scanner="pytest", rule_id="", file="src/orders.py", line=44,
                          recommendation="Add tax before rounding.")])
    finish(ctx, "dast.passive", StepStatus.FAILED, findings=[
        finding("Content-Security-Policy header is missing", scanner="shrike-http", category="DAST",
                rule_id="csp-missing", severity=Severity.MEDIUM, file=None, line=None, url="http://app:8000/",
                recommendation="Send a Content-Security-Policy header.")])
    finish(ctx, "dast.zap", StepStatus.BLOCKED, summary="Not run", reason="The user denied external_target")
    finish(ctx, "ui.browser", summary="2 pages checked", cases=[
        TestCase(case_id="U-1", title="Login page loads", category="ui", status=CaseStatus.PASSED,
                 evidence=[screenshot(ctx)])])
    finish(ctx, "desktop.smoke", StepStatus.UNSUPPORTED, summary="Not run", reason="Not a desktop application")
    finish(ctx, "perf.load", metrics={"requests": 500, "p95_ms": 182}, cases=[
        TestCase(case_id="P-1", title="p95 below 500 ms", category="performance", status=CaseStatus.PASSED,
                 detail="182 ms over 500 requests")])
    ctx.store.step_started(ctx.scan_id, "verify", "verification")
    ctx.store.step_started(ctx.scan_id, "report", "reporting")
    audit = ctx.store.audit
    audit(ctx.scan_id, "security", "tool.finished", {"tool": "semgrep", "exit_code": 0, "duration_s": 14.2,
                                                     "timed_out": False, "truncated": False, "cancelled": False})
    audit(ctx.scan_id, "security", "tool.finished", {"tool": "trivy", "exit_code": -1, "duration_s": 1800.4,
                                                     "timed_out": True, "truncated": False, "cancelled": False})
    audit(ctx.scan_id, "security", "policy.deny", {"tool": "curl", "args": [], "reason": "Tool is not allowed"})
    audit(ctx.scan_id, "security", "policy.deny", {"action": "external_target", "reason": "Denied by the user"})
    ctx.store.request_approval(ctx.scan_id, "d1", "external_target", "security", "Scan https://staging.example.test")
    ctx.store.answer_approval(ctx.scan_id, "d1", False, "Not this week")
    ctx.store.record_llm(ctx.scan_id, "threat_modeling", "example-model", 1200, 300, None, True, 2.5)


def read(paths) -> dict[str, str]:
    return {path.suffix[1:]: path.read_bytes().decode("utf-8", "replace") for path in paths}


def pdf_text(path) -> str:
    return re.sub(r"\s+", " ", " ".join(page.extract_text() for page in PdfReader(path).pages))


class Page(HTMLParser):
    """Collects what a browser would see as tags, so escaped text is not mistaken for markup."""

    def __init__(self, text):
        super().__init__()
        self.tags, self.attributes, self.text = [], [], ""
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        self.attributes += [(tag, name, value or "") for name, value in attrs]

    def handle_data(self, data):
        self.text += data


HOSTILE = {
    "script": "<script>alert(1)</script>",
    "style": "</style><img src=x onerror=alert(1)>",
    "attribute": "\" onmouseover=\"alert(1)",
    "template": "{{ 1234*1234 }}{% raw %}",
    "formula": "=cmd|' /C calc'!A0",
    "rtl": "invoice\u202egnp.exe",
    "control": "bell\x07 escape\x1b[31m null\x00 separator\u2028",
    "markup": "<b>bold <para> & </font> &#x41;",
    "scripts": "\u4f60\u597d \u0645\u0631\u062d\u0628\u0627 \U0001f468\u200d\U0001f4bb \U000e0041 e\u0301",
    "long": "A" * 50_000,
    "lines": "x\n" * 20_000,
    "wide": "W" * 5_000,
}


@pytest.fixture
def full(make_ctx):
    ctx = make_ctx({"app.py": "print()"}, config=DEEP, options={"brd": "requirements.pdf"})
    seed(ctx)
    return ctx


def test_every_format_has_every_section_and_leads_with_incomplete_coverage(full):
    paths = render(full.store, full.scan_id, ALL)
    assert [path.name for path in paths] == [f"report.{name}" for name in ALL]
    assert paths[0].parent == full.run_dir / "report"
    page, text = Page(read(paths)["html"]).text, pdf_text(paths[-1])
    for number, title in enumerate((
            "Executive summary", "Assessment scope", "Application architecture", "Assessment methodology",
            "Threat model", "Security posture", "Vulnerability findings", "Functional test results",
            "Nonfunctional test results", "Business requirements traceability", "Screenshots and supporting evidence",
            "Dependency vulnerability inventory", "Remediation recommendations", "Assessment limitations",
            "Blocked and skipped tests", "Execution statistics and LLM expenditure"), 1):
        assert f"{number}. {title}" in page
        assert f"{number}. {title}" in text
    first = PdfReader(paths[-1]).pages[0].extract_text()
    assert "This assessment is incomplete" in first
    assert "OWASP ZAP baseline: blocked" in re.sub(r"\s+", " ", first)
    assert page.index("This assessment is incomplete") < page.index("Executive summary")
    assert len(PdfReader(paths[-1]).outline) > 16


def test_coverage_accounts_for_every_step_except_the_report_itself(full):
    data = build(full.store, full.scan_id)
    assert [item.name for item in data.coverage] == [step.name for step in STEPS if step.name != "report"]
    steps = {item.name: item for item in data.coverage}
    assert steps["verify"].status == "running"
    assert steps["func.generated"].status == "not_run"
    assert all(item.reason for item in data.coverage if not item.ran)
    assert not data.complete
    assert any("Trivy" in reason for reason in data.incomplete_reasons)
    assert any("Desktop" in reason for reason in data.not_checked)


def test_a_rerun_does_not_show_the_previous_attempts_result(full):
    full.store.step_started(full.scan_id, "secrets.gitleaks", "security", 2)  # it passed before
    step = next(item for item in build(full.store, full.scan_id).coverage if item.name == "secrets.gitleaks")
    assert (step.status, step.ran, step.summary) == ("running", False, "")


def test_deliberate_skips_do_not_make_a_scan_incomplete_but_are_still_listed(make_ctx):
    config = Config.model_validate({"scan": {"mode": "quick", "only": ["sast"]}})
    ctx = make_ctx(config=config)
    for step in STEPS:
        if step.name in {"discover", "plan", "verify"} or step.name.startswith("sast"):
            finish(ctx, step.name)
    data = build(ctx.store, ctx.scan_id)
    assert data.complete
    assert "Secret scanning" in " ".join(data.executive_summary)
    assert any(item.name == "secrets.gitleaks" and item.reason == "Not selected by --only" for item in data.not_run())


@pytest.mark.parametrize("scan", [{"stop_after": "static"}, {"types": ["sast"]}, {"only": ["sast"]}])
def test_a_scan_narrowed_by_the_user_does_not_look_like_a_full_one(make_ctx, scan):
    config = Config.model_validate({"scan": {"mode": "standard", **scan}})
    ctx = make_ctx(config=config)
    for step in STEPS:
        if step.name != "report" and not exclusion(step, config.scan):
            finish(ctx, step.name)
    data = build(ctx.store, ctx.scan_id)
    assert data.complete and data.limited
    paths = render(ctx.store, ctx.scan_id, ALL)
    page, first = Page(read(paths)["html"]).text, PdfReader(paths[-1]).pages[0].extract_text()
    for text in (page, first):
        assert "This scan was limited on purpose" in text and "Every step in scope ran" not in text
    assert json.loads(read(paths)["sarif"])["runs"][0]["properties"]["limited"] == data.limited


def test_only_steps_that_examine_the_project_count_as_an_assessment(make_ctx):
    ctx = make_ctx(config=Config.model_validate({"scan": {"mode": "quick"}}))
    for step in STEPS:
        if step.phase in {"discover", "verify"}:
            finish(ctx, step.name)
    assert not build(ctx.store, ctx.scan_id).complete


def test_a_cancelled_scan_lists_its_unrun_steps_as_incomplete(make_ctx):
    ctx = make_ctx()
    finish(ctx, "sast.builtin")
    finish(ctx, "sast.semgrep", StepStatus.SKIPPED, reason="The scan was cancelled")
    ctx.store.set_scan_status(ctx.scan_id, "cancelled")
    data = build(ctx.store, ctx.scan_id)
    assert not data.complete
    assert any("Semgrep" in reason for reason in data.incomplete_reasons)
    assert not data.not_checked


def test_checks_skipped_because_the_app_did_not_start_keep_their_real_reason(make_ctx):
    ctx = make_ctx()
    finish(ctx, "env.provision", StepStatus.BLOCKED, reason="The build was denied")
    finish(ctx, "dast.zap", StepStatus.SKIPPED, reason="env.provision did not start the application")
    page = Page(read(render(ctx.store, ctx.scan_id, ["html"]))["html"]).text
    assert "Isolated environment: blocked. The build was denied" in page
    assert "OWASP ZAP baseline: skipped. env.provision did not start the application" in page
    assert "nothing to check" not in page


def test_a_scan_where_nothing_ran_never_looks_clean(make_ctx):
    ctx = make_ctx()
    paths = render(ctx.store, ctx.scan_id, ALL)
    data = json.loads(read(paths)["json"])
    assert data["complete"] is False
    summary = " ".join(data["executive_summary"])
    assert "says nothing about security" in summary
    assert "No functional or quality test produced a result" in summary
    assert "No LLM calls were made" in pdf_text(paths[-1])


def test_defects_never_carry_cvss_and_false_positives_are_kept_apart(full):
    data = build(full.store, full.scan_id)
    defect = data.select(FindingKind.FUNCTIONAL)[0]
    assert (defect.cvss, defect.priority) == (None, "P2 (fix before release)")
    assert [item.title for item in data.false_positives] == ["Weak hash in a test helper"]
    assert data.severity_counts["verified"] == {"critical": 1, "high": 1, "medium": 0, "low": 0, "info": 0}
    assert "9.9" not in " ".join(read(render(full.store, full.scan_id, ("json", "sarif", "csv", "html"))).values())


def test_an_answering_mcp_tool_is_not_counted_as_a_passed_test(make_ctx):
    ctx = make_ctx()
    assert next(item for item in build(ctx.store, ctx.scan_id).coverage if item.name == "ext.mcp").status == "not_run"
    finish(ctx, "ext.mcp", StepStatus.COMPLETED, cases=[
        TestCase(case_id="MCP-1", title="demo: lookup", category="integration", status=CaseStatus.PASSED)])
    data = build(ctx.store, ctx.scan_id)
    summary = " ".join(data.executive_summary)
    assert "No functional or quality test produced a result" in summary
    assert "says nothing about security" in summary
    paths = render(ctx.store, ctx.scan_id, ["html", "pdf"])
    assert "Configured MCP tools" in Page(read(paths)["html"]).text
    assert "MCP-1: demo: lookup" in pdf_text(paths[-1])


def test_unused_mcp_support_is_not_presented_as_a_gap(make_ctx):
    ctx = make_ctx()
    finish(ctx, "ext.mcp", StepStatus.SKIPPED, reason="No MCP server is configured")
    assert not build(ctx.store, ctx.scan_id).not_checked


def test_impossible_cvss_scores_are_dropped(make_ctx):
    ctx = make_ctx()
    finish(ctx, "sca.osv", StepStatus.FAILED, findings=[finding("a", cvss=11), finding("b", cvss=-1),
                                                        finding("c", cvss=9.8)])
    assert sorted((item.title, item.cvss) for item in build(ctx.store, ctx.scan_id).findings) == [
        ("a", None), ("b", None), ("c", 9.8)]


def test_llm_cost_is_unknown_without_prices_and_exact_with_them(full):
    stats = build(full.store, full.scan_id).statistics
    assert stats.llm_cost_usd is None
    assert stats.llm_cost.startswith("Unknown")
    assert "$0" not in stats.llm_cost
    full.store.record_llm(full.scan_id, "coordinator", "example-model", 10, 5, 0.25, True, 1)
    assert "$0.2500" in build(full.store, full.scan_id).statistics.llm_cost


def test_statistics_come_from_the_audit_log(full):
    stats = build(full.store, full.scan_id).statistics
    tools = {item.tool: item for item in stats.tools}
    assert (tools["trivy"].timeouts, tools["trivy"].nonzero_exits, tools["semgrep"].runs) == (1, 0, 1)
    assert [(item.what, item.by_user) for item in stats.denials] == [("curl", False), ("external_target", True)]
    assert (stats.retries, stats.approvals[0].status, stats.approvals[0].note) == (2, "denied", "Not this week")


def test_json_round_trips_through_the_published_model(full):
    text = read(render(full.store, full.scan_id, ["json"]))["json"]
    data = ReportData.model_validate_json(text)
    assert data.schema_version == "2.1"
    assert len(data.findings) == 4
    assert text.isascii()


def test_sarif_structure(full):
    run = json.loads(read(render(full.store, full.scan_id, ["sarif"]))["sarif"])["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    assert len({rule["id"] for rule in rules}) == len(rules)
    results = {item["properties"]["findingId"]: item for item in run["results"]}
    assert all(rules[item["ruleIndex"]]["id"] == item["ruleId"] for item in results.values())
    assert all(item["partialFingerprints"]["shrike/v1"] for item in results.values())
    severity = {rule["id"]: rule["properties"].get("security-severity") for rule in rules}
    assert severity["osv-scanner/CVE-2018-18074"] == "7.5"
    assert severity["semgrep/python.shell"] == "9.5"
    assert severity["pytest/FUNCTIONAL"] is None
    rejected = [item for item in results.values() if "suppressions" in item]
    assert [item["suppressions"][0]["justification"] for item in rejected] == ["Used only to name temporary files."]
    web = next(item for item in results.values() if item["ruleId"].startswith("shrike-http"))
    assert web["locations"][0]["logicalLocations"][0]["fullyQualifiedName"] == "http://app:8000/"
    assert "region" not in web["locations"][0]["physicalLocation"]
    invocation = run["invocations"][0]
    assert invocation["executionSuccessful"] is False
    levels = {note["descriptor"]["id"]: note["level"] for note in invocation["toolExecutionNotifications"]}
    assert (levels["shrike/dast.zap"], levels["shrike/desktop.smoke"]) == ("error", "warning")
    declared = {item["id"] for item in run["tool"]["driver"]["notifications"]}
    assert set(levels) <= declared


@pytest.mark.parametrize(("path", "uri"), [
    ("src/a b#1.py", "src/a%20b%231.py"), ("//evil.test/x", "evil.test/x"), ("../../etc/passwd", "etc/passwd"),
    ("javascript:alert(1)", "javascript%3Aalert%281%29"), ("..", "./"), ("dir\\file.py", "dir/file.py")])
def test_sarif_paths_stay_relative(make_ctx, path, uri):
    ctx = make_ctx()
    finish(ctx, "sast.semgrep", StepStatus.FAILED, findings=[finding(file=path, line=0)])
    location = json.loads(to_sarif(build(ctx.store, ctx.scan_id)))["runs"][0]["results"][0]["locations"][0]
    assert location["physicalLocation"] == {"artifactLocation": {"uri": uri, "uriBaseId": "SRCROOT"}}


def hostile_scan(ctx, text: str) -> None:
    ctx.save("manifest", Manifest(target=text, languages={text: 1}, frameworks=[Located(name=text, detail=text)],
                                  architecture_mermaid=text, blockers=[text],
                                  endpoints=[Endpoint(method=text, path=text, file=text)]))
    ctx.save("threat_model", ThreatModel(assets=[text], threats=[Threat(
        threat_id=text, stride=text, title=text, asset=text, description=text, mitigations=[text], source=text)]))
    ctx.save("trace", TraceMatrix(rows=[TraceRow(requirement_id=text, text=text, origin=text, result=text,
                                                 case_ids=[text], note=text)]))
    proof = Evidence(kind=text, summary=text, artifact=text)
    fields = {name: text for name in ("title", "category", "scanner", "rule_id", "file", "url", "package", "advisory",
                                      "package_version", "fixed_version", "impact", "recommendation", "status_reason")}
    items = [Finding(fingerprint=fingerprint_of(text, kind, status), kind=kind, status=status, severity=Severity.HIGH,
                     cwe=[text], owasp=[text], evidence=[proof], **fields)
             for kind in FindingKind for status in FindingStatus]
    case = TestCase(case_id=text, title=text, category=text, status=CaseStatus.FAILED, detail=text, evidence=[proof])
    finish(ctx, "sast.semgrep", StepStatus.FAILED, summary=text, findings=items, coverage_gaps=[text])
    finish(ctx, "func.existing", StepStatus.FAILED, cases=[case])
    finish(ctx, "perf.load", metrics={text: text, "nested": {text: [text]}}, cases=[case])
    finish(ctx, "dast.zap", StepStatus.ERROR, reason=text, artifacts=[text, f"{text}.png"])
    ctx.save("sections/sast.semgrep/one", ReportSection(title=text, introduction=text, columns=[text] * 8,
                                                        rows=[[text] * 8] * 2, note=text))
    ctx.store.request_approval(ctx.scan_id, "d", text, text, text)
    ctx.store.audit(ctx.scan_id, text, "policy.deny", {"tool": text, "reason": text})
    ctx.store.record_llm(ctx.scan_id, text, text, 1, 1, None, False, 1)


@pytest.mark.parametrize("name", HOSTILE)
def test_hostile_text_in_every_field(make_ctx, name):
    ctx = make_ctx(config=DEEP)
    hostile_scan(ctx, HOSTILE[name])
    paths = render(ctx.store, ctx.scan_id, ALL)  # must not raise in any format
    files = read(paths)

    page = Page(files["html"])
    assert not {"script", "iframe", "object", "link", "form", "base", "svg"} & set(page.tags)
    assert page.tags.count("style") == 1
    assert "img" not in page.tags
    assert not [item for item in page.attributes if item[1].startswith("on") or item[1] == "style"]
    assert all(value.startswith(("#s", "../evidence/")) for _, key, value in page.attributes if key == "href")
    assert "1522756" not in page.text

    for row in csv.reader(io.StringIO(files["csv"], newline="")):
        assert not [cell for cell in row if cell.lstrip().startswith(("=", "+", "-", "@"))]
        assert all(len(cell) <= 32_000 for cell in row)
    json.loads(files["json"])
    json.loads(files["sarif"])
    assert len(PdfReader(paths[-1]).pages) >= 3
    for character in "\u202e\x07\x1b\x00\u2028\U000e0041":
        assert character not in "".join(files[name] for name in ("json", "sarif", "csv", "html"))


def test_direction_overrides_are_made_visible():
    assert clean("invoice\u202egnp.exe") == "invoice[U+202E]gnp.exe"


def test_secrets_are_masked_even_when_split_by_hidden_characters(make_ctx):
    secret = "AKIA" + "Q7RSTUVWX2345678"
    ctx = make_ctx()
    finish(ctx, "sast.semgrep", StepStatus.FAILED, findings=[
        finding(f"Key {secret}", impact=f"{secret[:8]}\u200b{secret[8:]}", file=f"src/{secret}/a.py")],
        metrics={"db_password": "hunter2hunter2"})
    paths = render(ctx.store, ctx.scan_id, ALL)
    everything = "".join(read(paths).values()) + pdf_text(paths[-1])
    assert secret not in everything
    assert secret[8:] not in everything
    assert "hunter2hunter2" not in everything
    assert "[REDACTED]" in everything


@pytest.mark.parametrize("cell", ["=1+1", " =1", "+1", "-1", "@SUM(A1)", "\t=1", "\r=1", "\uff1d1"])
def test_spreadsheet_formulas_are_neutralised(cell):
    assert csv_cell(cell).startswith("'")


def test_html_is_self_contained_with_a_policy_that_matches_its_style(full):
    text = read(render(full.store, full.scan_id, ["html"]))["html"]
    page = Page(text)
    policy = next(value for tag, name, value in page.attributes if name == "content" and "default-src" in value)
    style = re.search(r"<style>(.*?)</style>", text, re.DOTALL)[1]
    digest = base64.b64encode(hashlib.sha256(style.encode()).digest()).decode()
    assert f"style-src 'sha256-{digest}'" in policy
    assert "default-src 'none'" in policy
    assert "unsafe" not in policy
    assert text.index("Content-Security-Policy") < text.index("<style>")
    assert all(value.startswith("data:image/png;base64,") for _, name, value in page.attributes if name == "src")
    assert ("a", "href", "../evidence/semgrep-1.txt") in page.attributes


def test_only_safe_artifacts_are_embedded_or_linked(make_ctx, tmp_path):
    ctx = make_ctx()
    outside = tmp_path / "outside.png"
    Image.new("RGB", (5, 5)).save(outside)
    (ctx.run_dir / "evidence").mkdir()
    (ctx.run_dir / "logs").mkdir()
    (ctx.run_dir / "logs" / "raw.txt").write_text("raw")
    (ctx.run_dir / "evidence" / "page.html").write_text("<script></script>")
    (ctx.run_dir / "evidence" / "fake.png").write_text("not an image")
    (ctx.run_dir / "evidence" / "huge.png").write_bytes(b"0" * (4 * 1024 * 1024))
    good = screenshot(ctx)
    names = [str(outside), "../../../outside.png", "evidence/fake.png", "evidence/huge.png", "evidence/none.png"]
    proofs = [Evidence(kind="screenshot", summary="s", artifact=name) for name in names] + [good]
    proofs += [Evidence(kind="scanner_output", summary="t", artifact=name)
               for name in ("logs/raw.txt", "evidence/page.html", "../../shrike.db")]
    finish(ctx, "sast.semgrep", StepStatus.FAILED, findings=[finding(evidence=proofs)])
    data = build(ctx.store, ctx.scan_id)
    assert [shot.artifact for shot in data.screenshots] == ["evidence/home.png"]
    assert sum("was not embedded" in line for line in data.limitations) == len(names)
    page = Page(read(render(ctx.store, ctx.scan_id, ["html"]))["html"])
    assert page.tags.count("img") == 1
    assert not [value for _, name, value in page.attributes if name == "href" and not value.startswith("#s")]


def test_evidence_can_be_left_out(make_ctx):
    ctx = make_ctx(config=Config.model_validate({"report": {"include_evidence": False}}))
    finish(ctx, "sast.semgrep", StepStatus.FAILED, findings=[finding(evidence=[screenshot(ctx)])])
    data = build(ctx.store, ctx.scan_id)
    assert not data.screenshots
    assert not data.findings[0].evidence
    assert any("include_evidence" in line for line in data.limitations)


def test_hundreds_of_findings_render_and_any_cut_is_stated(make_ctx, monkeypatch):
    monkeypatch.setattr(pdf, "MAX_FINDINGS", 250)
    ctx = make_ctx()
    finish(ctx, "sast.semgrep", StepStatus.FAILED, findings=[
        finding(f"Problem {number}", impact="Long text. " * 200, file=f"src/{'deep/' * 40}{number}.py",
                recommendation=f"Fix {number}") for number in range(300)])
    paths = render(ctx.store, ctx.scan_id, ["html", "pdf"])
    assert read(paths)["html"].count('<article class="finding">') == 300
    assert "50 more findings not shown here" in pdf_text(paths[-1])


def test_pdf_works_without_system_fonts_and_shows_missing_characters(full, monkeypatch):
    monkeypatch.setattr(pdf, "system_fonts", lambda: ())
    finish(full, "infra.trivy", StepStatus.FAILED, findings=[finding("Caf\u00e9 \u4f60")])
    text = pdf_text(render(full.store, full.scan_id, ["pdf"])[0])
    assert "Caf\u00e9 [U+4F60]" in text


def table(title="Extra table", rows=(("Alpha", "One"), ("Beta", "Two")), **changes) -> ReportSection:
    return ReportSection(title=title, columns=["Name", "Value"], rows=[list(row) for row in rows], **changes)


def test_a_step_can_add_sections_to_the_report(full):
    full.save("sections/infra.trivy/b", table("Second table", ()))
    full.save("sections/infra.trivy/a", table("First table", introduction="Why it matters", note="A last remark"))
    paths = render(full.store, full.scan_id, ALL)
    files = read(paths)
    page, text = Page(files["html"]), pdf_text(paths[-1])
    for shown in (page.text, text):
        assert "17. Additional results" in shown
        assert shown.index("First table") < shown.index("Why it matters") < shown.index("Alpha")
        assert shown.index("Alpha") < shown.index("A last remark") < shown.index("Second table")
        assert "This table is empty" in shown
    assert ("a", "href", "#s17") in page.attributes
    saved = json.loads(files["json"])["sections"]
    assert [(item["step"], item["title"]) for item in saved] == [
        ("infra.trivy", "First table"), ("infra.trivy", "Second table")]
    assert saved[0]["rows"] == [["Alpha", "One"], ["Beta", "Two"]]


def test_sections_of_a_step_that_did_not_finish_are_left_out(full):
    for name in ("sca.trivy", "ai.review", "verify", "func.generated"):  # error, skipped, running, not run
        full.save(f"sections/{name}/a", table())
    (full.run_dir / "state" / "sections" / "elsewhere").mkdir()
    full.save("sections/elsewhere/a", table())
    assert build(full.store, full.scan_id).sections == []
    page = Page(read(render(full.store, full.scan_id, ["html"]))["html"])
    assert "Additional results" not in page.text


def test_sections_are_limited_and_every_cut_is_stated(full, monkeypatch):
    monkeypatch.setattr("shrike.reporting.model.MAX_SECTION_BYTES", 20_000)
    monkeypatch.setattr("shrike.reporting.model.MAX_SECTIONS", 3)
    full.save("sections/infra.trivy/a", table(rows=[("x", str(number)) for number in range(502)], note="Remark"))
    full.save("sections/infra.trivy/b", table(rows=[("x" * 30_000, "y")]))
    full.store.save_text(full.scan_id, "state/sections/infra.trivy/c.json", "{broken")
    full.save("sections/infra.trivy/d", table())
    data = build(full.store, full.scan_id)
    section, = data.sections
    assert len(section.rows) == 500 and section.note == "2 more rows left out of this report. Remark"
    limits = " ".join(data.limitations)
    assert "section b is too large" in limits and "section c is too large or could not be read" in limits
    assert "1 more section left out" in limits


@pytest.mark.parametrize("rows", [[["one"]], [["one", "two"], ["one", "two", "three"]]])
def test_a_section_with_uneven_rows_is_refused(rows):
    with pytest.raises(ValueError, match="one cell per column"):
        table(rows=rows)


def test_a_section_with_long_words_and_many_columns_fits_the_page(make_ctx):
    ctx = make_ctx()
    finish(ctx, "infra.trivy")
    ctx.save("sections/infra.trivy/a", ReportSection(
        title="Wide", columns=[f"Column {number}" for number in range(8)],
        rows=[["w" * 5000, "", "\n" * 3000, "a b " * 2000, "1", "2", "3", "4"]] * 40))
    path, = render(ctx.store, ctx.scan_id, ["pdf"])
    assert "Wide" in pdf_text(path)


def test_corrupt_state_is_reported_not_hidden(full):
    (full.run_dir / "state" / "threat_model.json").write_text("{broken")
    data = build(full.store, full.scan_id)
    assert data.threat_model is None
    assert any("threat model could not be read" in line for line in data.limitations)


def test_requirements_without_a_trace_are_shown_as_not_tested(make_ctx):
    ctx = make_ctx()
    ctx.save("requirements", RequirementSet(requirements=[Requirement(requirement_id="R-1", text="x",
                                                                      origin="supplied")]))
    assert [row.result for row in build(ctx.store, ctx.scan_id).traceability] == ["not_tested"]


def test_report_step_lists_its_files(full):
    result = report_step.run(full)
    assert result.status is StepStatus.COMPLETED
    assert result.artifacts == ["report/report.json", "report/report.sarif", "report/report.html", "report/report.pdf"]


def test_a_project_cannot_switch_its_report_off(make_ctx):
    ctx = make_ctx(config=Config.model_validate({"report": {"formats": []}}))
    result = report_step.run(ctx)
    assert result.status is StepStatus.COMPLETED
    assert "report/report.html" in result.artifacts


def test_one_broken_format_does_not_cost_the_others(full, monkeypatch):
    def broken(*_args):
        raise RuntimeError("layout failed")

    monkeypatch.setattr("shrike.reporting.to_pdf", broken)
    result = report_step.run(full)
    assert result.status is StepStatus.ERROR
    assert "layout failed" in result.reason
    assert "report/report.html" in result.artifacts
    with pytest.raises(RenderError):
        render(full.store, full.scan_id, ["pdf"])
    assert not list((full.run_dir / "report").glob("*.tmp"))


def test_render_refuses_linked_directories(full, tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    linked = tmp_path / "linked"
    if sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(str(real), str(linked))  # needs no special privilege, unlike a symbolic link
    else:
        linked.symlink_to(real, target_is_directory=True)
    with pytest.raises(OSError, match="link"):
        render(full.store, full.scan_id, ["json"], linked)


def test_render_rejects_an_unknown_format(full):
    with pytest.raises(ValueError, match="docx"):
        render(full.store, full.scan_id, ["docx"])


def test_example_configurations_load(monkeypatch, tmp_path):
    monkeypatch.setenv("SHRIKE_HOME", str(tmp_path / "home"))
    settings, warnings = load(explicit=ROOT / "examples" / "user-config.yaml")
    assert settings.mcp["license-check"].calls[0].tool == "check_licenses"
    assert not warnings
    (tmp_path / "shrike.yaml").write_text((ROOT / "examples" / "project-shrike.yaml").read_text(encoding="utf-8"))
    settings, warnings = load(tmp_path)
    assert settings.project.name == "my-application"
    assert not warnings


@pytest.mark.parametrize("name", ["README.md", "docs/usage.md", "packages/ci/shrike_ci/pipelines/github.yaml"])
def test_documented_commands_exist(name):
    group = typer.main.get_command(app)
    text = (ROOT / name).read_text(encoding="utf-8")
    lines = re.findall(r"^(?:\s*(?:- )?run: )?\s*(?:uv run )?(shrike [a-z][^#\n]*(?:\n\s+--[^\n]+)*)", text, re.MULTILINE)
    assert lines
    for line in lines:
        command = group
        for word in line.split()[1:]:
            if word.startswith("--"):
                assert word in {option for item in command.params for option in item.opts}, line
            elif word in getattr(command, "commands", {}):
                command = command.commands[word]
        assert command is not group, line


def test_exported_reports_do_not_link_back_into_the_run_directory(full, tmp_path):
    paths = render(full.store, full.scan_id, ["html"], tmp_path / "exported")
    assert paths == [tmp_path / "exported" / "report.html"]
    assert "../evidence/" not in read(paths)["html"]


def test_skills_given_to_the_model_are_named(make_ctx):
    ctx = make_ctx()
    ctx.store.audit(ctx.scan_id, "security", "llm.skills", {"used": [{"name": "flask-review", "source": "built-in"}]})
    assert build(ctx.store, ctx.scan_id).statistics.skills == ["flask-review (built-in)"]
    assert "flask-review (built-in)" in Page(read(render(ctx.store, ctx.scan_id, ["html"]))["html"]).text


def test_a_check_added_to_shrike_later_does_not_make_an_old_scan_incomplete(make_ctx):
    ctx = make_ctx(config=Config.model_validate({"scan": {"mode": "quick"}}))
    late = "sca.osv"
    for step in STEPS:
        if step.name not in {"report", late} and not exclusion(step, ctx.config.scan):
            finish(ctx, step.name)
    ctx.store.set_scan_status(ctx.scan_id, "running")
    assert not build(ctx.store, ctx.scan_id).complete
    assert late in dict(coverage_problems(ctx.store, ctx.scan_id, ignore="report"))
    ctx.store.set_scan_status(ctx.scan_id, "completed")
    data = build(ctx.store, ctx.scan_id)
    assert data.complete and any(item.name == late and "after the scan" in item.reason for item in data.not_run())
    assert not coverage_problems(ctx.store, ctx.scan_id)
