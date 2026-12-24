"""Threat model, requirements, traceability and planning."""

import io
import json
import time
import zipfile

import pytest
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.pdfgen import canvas
from reportlab.platypus import Paragraph, SimpleDocTemplate, Table
from shrike_requirements import brd_extract, brd_trace, threat_model
from shrike_requirements.requirements import parse_document

from shrike.catalog import STEPS
from shrike.config import Config, ScanConfig
from shrike.context import LLMError, LLMUnavailable
from shrike.contracts import (
    CaseStatus,
    Manifest,
    Requirement,
    RequirementSet,
    ScanPlan,
    StepResult,
    StepStatus,
    TestCase,
    ThreatModel,
    TraceMatrix,
)
from shrike.gateway import Cancelled
from shrike.steps import discover, plan

WEB = {
    "app.py": ("from flask import Flask, render_template\nimport sqlite3, stripe\napp = Flask(__name__)\n"
               "@app.post('/api/register')\ndef register(): ...\n"
               "@app.get('/api/users/<int:id>')\ndef user(id): ...\n"
               "@app.post('/api/password/reset')\ndef reset(): return request.form['password']\n"),
    "templates/index.html": "<html></html>",
    "tests/test_app.py": "import pytest\n",
}
BRD = """# Shop requirements

## Introduction
This document describes the shop.

## Functional requirements
1. User can register with an email address
2. Admin can manage users
- FR-7: Password reset links expire
  after 30 minutes

The system shall encrypt card data. It was written in May.

| ID | Requirement |
|----|-------------|
| REQ-9 | Payment notification is sent |

## Out of scope
- Users can chat with each other
"""


class Broken:
    def __init__(self, error):
        self.error = error

    def complete(self, *_):
        raise self.error


@pytest.fixture
def ready(make_ctx):
    """A context for a project that has already been discovered."""
    def factory(files=None, **kwargs):
        ctx = make_ctx(files=files or WEB, **kwargs)
        assert discover.run(ctx).status is StepStatus.COMPLETED
        return ctx
    return factory


def write(tmp_path, name, data):
    path = tmp_path / name
    path.write_bytes(data if isinstance(data, bytes) else data.encode())
    return {"brd": str(path)}


def requirements(ctx):
    return ctx.load("requirements", RequirementSet).requirements


# --- threat model --------------------------------------------------------------------------------


def test_threat_model_without_llm(ready):
    ctx = ready()
    result = threat_model.run(ctx)
    model = ctx.load("threat_model", ThreatModel)
    assert result.status is StepStatus.COMPLETED and not result.findings
    assert {item.stride for item in model.threats} == set(threat_model.STRIDE)
    assert {item.source for item in model.threats} == {"rule"}
    assert all(item.asset in model.assets and item.mitigations for item in model.threats)
    assert all(not item.boundary or item.boundary in model.trust_boundaries for item in model.threats)
    assert "Data in SQLite" in model.assets
    assert "Client -> app.py: password" in model.data_flows
    assert any("POST /api/register" in item.description for item in model.threats)


def test_threat_model_keeps_only_grounded_suggestions(ready, fake_llm):
    good = {"stride": "tampering", "title": "Reset for someone else", "asset": "POST /api/password/reset",
            "boundary": "Made up boundary", "description": "Account takeover"}
    llm = fake_llm({"threats": [good, good, good | {"asset": "POST /invented"}, good | {"stride": "Magic"}]})
    ctx = ready(llm=llm)
    result = threat_model.run(ctx)
    added = [item for item in ctx.load("threat_model", ThreatModel).threats if item.source == "llm"]
    assert [(item.stride, item.asset, item.boundary) for item in added] == [("Tampering", "POST /api/password/reset", "")]
    assert result.metrics["dropped"] == 2
    agent, _, instructions, untrusted = llm.calls[0]
    assert agent == "threat_modeling" and "/api/register" not in instructions
    assert "/api/register" in untrusted["project facts"]


def test_threat_model_failures(ready, make_ctx):
    result = threat_model.run(ready(llm=Broken(LLMError("bad output"))))
    assert result.status is StepStatus.COMPLETED and "bad output" in result.coverage_gaps[0]
    assert threat_model.run(make_ctx()).status is StepStatus.BLOCKED
    with pytest.raises(Cancelled):  # gateway decisions belong to the step runner
        threat_model.run(ready(llm=Broken(Cancelled("stop"))))


# --- requirements --------------------------------------------------------------------------------


def check_brd(ctx):
    result = brd_extract.run(ctx)
    assert result.status is StepStatus.COMPLETED, result.reason
    found = requirements(ctx)
    assert [item.requirement_id for item in found] == [f"REQ-{n:03d}" for n in range(1, len(found) + 1)]
    assert {item.origin for item in found} == {"supplied"}
    return {item.text: item for item in found}


def test_markdown_brd_with_rules(ready, tmp_path):
    found = check_brd(ready(options=write(tmp_path, "brd.md", BRD)))
    assert list(found) == [
        "User can register with an email address", "Admin can manage users",
        "FR-7: Password reset links expire after 30 minutes", "The system shall encrypt card data.",
        "Payment notification is sent"]
    assert "POST /api/register" in found["User can register with an email address"].components
    assert "POST /api/password/reset" in found["FR-7: Password reset links expire after 30 minutes"].components
    assert found["The system shall encrypt card data."].kind == "security"


def test_pdf_brd(ready, tmp_path):
    buffer = io.BytesIO()
    page = canvas.Canvas(buffer)
    page.drawString(72, 700, "1. User can register an account")
    page.drawString(72, 680, "2. The system must respond within 2 seconds")
    page.drawString(72, 660, "Closing remarks")
    page.save()
    found = check_brd(ready(options=write(tmp_path, "brd.pdf", buffer.getvalue())))
    assert list(found) == ["User can register an account", "The system must respond within 2 seconds"]
    assert found["The system must respond within 2 seconds"].kind == "nonfunctional"


def docx(xml, encoding="utf-8"):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("word/document.xml", xml.encode(encoding))
    return buffer.getvalue()


DOCX = ('<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>'
        '<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>Requirements</w:t></w:r></w:p>'
        '<w:p><w:pPr><w:numPr/></w:pPr><w:r><w:t>User can </w:t></w:r><w:r><w:t>register</w:t></w:r></w:p>'
        '<w:p><w:r><w:t>Orders must be paid.</w:t></w:r></w:p></w:body></w:document>')


def test_docx_brd(ready, tmp_path):
    found = check_brd(ready(options=write(tmp_path, "brd.docx", docx(DOCX))))
    assert list(found) == ["User can register", "Orders must be paid."]


@pytest.mark.parametrize(("name", "data", "reason"), [
    ("a.docx", docx('<!DOCTYPE x [<!ENTITY a "b">]><x>&a;</x>'), "DTD"),
    ("b.docx", docx('<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE x [<!ENTITY a "b">]><x>&a;</x>', "utf-16"), "DTD"),
    ("c.docx", b"not a zip", "DOCX"),
    ("d.pdf", b"%PDF-1.4 broken", "PDF"),
    ("e.xlsx", b"x", "Unsupported"),
    ("f.txt", b"  \n", "no extractable text"),
    ("g.txt", b"Nothing to see here", "No requirement"),
    ("h.md", b"\0\1\2", "not text"),
])
def test_unusable_brd_is_blocked(ready, tmp_path, name, data, reason):
    ctx = ready(options=write(tmp_path, name, data))
    result = brd_extract.run(ctx)
    assert result.status is StepStatus.BLOCKED and reason in result.reason
    assert ctx.load("requirements", RequirementSet) is None  # never replaced by inferred ones
    assert brd_trace.run(ctx).status is StepStatus.BLOCKED


def scoped(ready, tmp_path, name, data):
    ctx = ready(options=write(tmp_path, name, data))
    result = brd_extract.run(ctx)
    assert result.status is StepStatus.COMPLETED, result.reason
    return [item.text for item in requirements(ctx)], "\n".join(result.coverage_gaps)


OUT = "marked as out of scope in the document"


@pytest.mark.parametrize("text", [
    ("# Shop\n## Requirements\n- User can pay\n## Out of scope\n- Users can chat\n### Later\n- Admin can export data\n"
    "**Mobile**\n- App must run on phones\n## Reports\n- Admin can view reports\n"),
    ("Requirements\n============\n- User can pay\n\nNon-goals\n---------\n- Users can chat\n- Admin can export data\n"
    "- App must run on phones\n\nReports\n-------\n- Admin can view reports\n"),
    ("1. Requirements\n- User can pay\n5. Out of Scope\n1. Users can chat\n2. Admin can export data\n\n"
    "App must run on phones.\n\n6. Reports\n- Admin can view reports\n"),
    ("- User can pay\n\nThe following are out of scope:\n\n- Users can chat\n- Admin can export data\n- App must run on phones\n"
    "\nAdmin can view reports\n"),
    ("- User can pay\n- Out of scope:\n  - Users can chat\n  - Admin can export data\n    - App must run on phones\n"
    "- Admin can view reports\n"),
    ("In scope:\n- User can pay\n\nExclusions:\n- Users can chat\n- Admin can export data\n- App must run on phones\n\n"
    "In scope:\n- Admin can view reports\n"),
    ("- User can pay\n- Users can chat (out of scope)\n- Out of scope: Admin can export data\n- App must run on phones - not in scope\n"
    "- Admin can view reports\n"),
    ("**Goals**\n\n- User can pay\n\n**Non-Goals**\n\n- Users can chat\n\n- Admin can export data\n\nApp must run on phones.\n\n"
    "**Reports**\n\n- Admin can view reports\n"),
    ("| Requirement | In scope? |\n|---|---|\n| User can pay | Yes |\n| Users can chat | No |\n| Admin can export data | no |\n"
    "| App must run on phones | N |\n| Admin can view reports | yes |\n"),
    ("| Requirement | Status |\n|---|---|\n| User can pay | Agreed |\n| Users can chat | Out of scope |\n"
    "| Admin can export data | Won't have |\n| App must run on phones | Out of scope for v1 |\n| Admin can view reports | Agreed |\n"),
    ("| In scope | Out of scope |\n|---|---|\n| User can pay | Users can chat<br>Admin can export data |\n"
    "| Admin can view reports | App must run on phones |\n"),
])
def test_out_of_scope_items_are_not_requirements(ready, tmp_path, text):
    found, gaps = scoped(ready, tmp_path, "brd.md", text)
    assert [item.rstrip(".") for item in found] == ["User can pay", "Admin can view reports"]
    assert f"3 statement(s) {OUT}" in gaps
    assert "chat" in gaps and "export" in gaps and "phones" in gaps


@pytest.mark.parametrize("text", [
    "# In scope and out of scope\n- User can pay by card\n",
    "# Goals and non-goals\n- User can pay by card\n",
    "# Requirements\n- The API must reject tokens that are out of scope\n",
    "# Requirements\nRequests outside the scope of a role must be refused.\n",
    "# Requirements\n- The form must not include:\n  - The full card number\n",
    "Contents\n5. Out of scope ........ 7\n6. Reports ....... 8\n\n- User can pay by card\n",
])
def test_mentioning_scope_does_not_exclude_requirements(ready, tmp_path, text):
    found, gaps = scoped(ready, tmp_path, "brd.md", text)
    assert found and OUT not in gaps


def test_everything_out_of_scope_is_blocked(ready, tmp_path):
    result = brd_extract.run(ready(options=write(tmp_path, "brd.md", "# Out of scope\n- Users can chat\n")))
    assert result.status is StepStatus.BLOCKED and "out of scope" in result.reason
    assert any("Users can chat" in gap for gap in result.coverage_gaps)


def pdf(pages, heading_font=("Helvetica-Bold", 16)):
    """Lines starting with "#" use the heading font."""
    buffer = io.BytesIO()
    page = canvas.Canvas(buffer)
    for lines in pages:
        for number, line in enumerate(lines):
            page.setFont(*(heading_font if line.startswith("#") else ("Helvetica", 11)))
            page.drawString(72, 760 - number * 24, line.removeprefix("#"))
        page.showPage()
    page.save()
    return buffer.getvalue()


@pytest.mark.parametrize("font", [("Helvetica-Bold", 16), ("Helvetica", 14), ("Helvetica-Bold", 11), ("Helvetica", 11)])
@pytest.mark.parametrize("numbered", [True, False])
def test_out_of_scope_in_pdf(ready, tmp_path, font, numbered):
    titles = ["1. ", "2. ", "3. "] if numbered else ["", "", ""]
    data = pdf([["Acme Shop", f"#{titles[0]}Functional Requirements", "\u2022 User can pay", f"#{titles[1]}Out of Scope",
                 "\u2022 Users can chat with the", "support team", "Page 1"],
                ["Acme Shop", "\u2022 Admin can export data", "App must run on phones.",
                 f"#{titles[2]}Reporting requirements", "\u2022 Admin can view reports", "Page 2"]], font)
    found, gaps = scoped(ready, tmp_path, "brd.pdf", data)
    assert found == ["User can pay", "Admin can view reports"]
    assert OUT in gaps and "chat with the support team" in gaps and "export data" in gaps and "phones" in gaps


def pdf_table(rows, flow=False):
    """The same table drawn cell by cell, or laid out with wrapped cells."""
    buffer = io.BytesIO()
    if flow:
        style = getSampleStyleSheet()["BodyText"]
        SimpleDocTemplate(buffer).build([
            Paragraph("Shop overview", style), Table([[Paragraph(cell, style) for cell in row] for row in rows], colWidths=[130, 130]),
            Paragraph("2. Reports", style), Paragraph("Admin can view reports", style)])
        return buffer.getvalue()
    page = canvas.Canvas(buffer)
    for number, row in enumerate([("Shop overview",), *rows, ("2. Reports",), ("Admin can view reports",)]):
        for x, cell in zip((72, 300), row, strict=False):
            page.drawString(x, 760 - number * 24, cell)
    page.save()
    return buffer.getvalue()


@pytest.mark.parametrize("flow", [False, True])
@pytest.mark.parametrize("rows", [
    [("Requirement", "Status"), ("User can pay with a stored card", "Agreed"),
     ("Users can chat with the support team", "Out of scope"), ("Admin must be able to export data", "Out of scope")],
    [("Requirement", "In scope?"), ("User can pay with a stored card", "Yes"),
     ("Users can chat with the support team", "No"), ("Admin must be able to export data", "No")],
    [("In scope", "Out of scope"), ("User can pay with a stored card", "Users can chat with the support team"),
     ("", "Admin must be able to export data")],
    [("In scope", "Out of scope"), ("User can pay with a stored card", "Users can chat with the support team"),
     ("Users can vote", "Admin must be able to export data"), ("Users can log out", "")],
    [("Out of scope", "In scope"), ("Users can chat with the support team", "User can pay with a stored card"),
     ("Admin must be able to export data", "")],
])
def test_scope_tables_in_pdf(ready, tmp_path, rows, flow):
    found, gaps = scoped(ready, tmp_path, "brd.pdf", pdf_table(rows, flow))
    assert found[0].startswith("User can pay with a stored card") and found[-1] == "Admin can view reports"
    assert found[1:-1] == [text for row in rows for text in row if text in {"Users can vote", "Users can log out"}]
    assert f"2 statement(s) {OUT}" in gaps and "chat with the support team" in gaps and "export data" in gaps


def test_other_tables_in_pdf_stay_text(ready, tmp_path):
    found, gaps = scoped(ready, tmp_path, "brd.pdf", pdf_table([
        ("Requirement", "Priority"), ("1. Card payments by phone", "High"), ("Users can vote", "Low")]))
    assert [item.split("  ")[0] for item in found] == ["Card payments by phone High", "Users can vote Low", "Admin can view reports"]
    assert OUT not in gaps


def test_unbulleted_exclusions_are_reported(ready, tmp_path):
    found, gaps = scoped(ready, tmp_path, "brd.pdf", pdf([
        ["User can pay", "Out of scope", "Single sign-on", "Mobile apps", "Functional requirements", "Users can vote"]], ("Helvetica", 11)))
    assert found == ["User can pay", "Users can vote"]
    assert "Single sign-on" in gaps and "Mobile apps" in gaps


def test_pdf_heading_with_an_unknown_name_ends_the_section(ready, tmp_path):
    found, _ = scoped(ready, tmp_path, "brd.pdf", pdf([
        ["#Shop", "The system must take payments.", "#Non-goals", "\u2022 Users can chat", "#Checkout", "\u2022 User can pay"]]))
    assert found == ["The system must take payments.", "User can pay"]


def test_out_of_scope_in_docx(ready, tmp_path):
    def paragraph(text, properties="", run=""):
        return f"<w:p><w:pPr>{properties}</w:pPr><w:r><w:rPr>{run}</w:rPr><w:t>{text}</w:t></w:r></w:p>"

    def heading(text, level):
        return paragraph(text, f'<w:pStyle w:val="Heading{level}"/>')

    def table(*rows):
        return "<w:tbl>" + "".join("<w:tr>" + "".join(f"<w:tc>{''.join(map(paragraph, cell))}</w:tc>" for cell in row)
                                   + "</w:tr>" for row in rows) + "</w:tbl>"

    body = (heading("Scope", 1) + heading("Out of scope", 2) + heading("Chat", 3) + paragraph("Users can chat", "<w:numPr/>")
            + heading("Payments", 2) + paragraph("User can pay", "<w:numPr/>")
            + paragraph("Non-goals", run="<w:b/>") + paragraph("Admin can export data", "<w:numPr/>")
            + paragraph("Reports", run="<w:b/>") + paragraph("Admin can view reports", "<w:numPr/>")
            + table([["In scope"], ["Out of scope"]], [["User can log in"], ["App must run on phones", "Users can vote"]]))
    text = f'<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>{body}</w:body></w:document>'
    found, gaps = scoped(ready, tmp_path, "brd.docx", docx(text))
    assert found == ["User can pay", "Admin can view reports", "User can log in"]
    assert f"5 statement(s) {OUT}" not in gaps and f"4 statement(s) {OUT}" in gaps


def test_a_model_choice_that_is_out_of_scope_is_reported(ready, tmp_path, fake_llm):
    llm = fake_llm({"requirements": [{"quote": "User can pay"}, {"quote": "Users can chat"}]})
    ctx = ready(options=write(tmp_path, "brd.md", "- User can pay\n\n# Out of scope\n- Users can chat\n- Users can vote\n"),
                llm=llm)
    gaps = "\n".join(brd_extract.run(ctx).coverage_gaps)
    assert "1 statement(s) used as requirements also appear to be marked as out of scope: Users can chat" in gaps
    assert f"1 statement(s) {OUT} were not used as requirements: Users can vote" in gaps


def test_readme_non_goals_are_not_inferred(ready):
    readme = ("# Shop\n## Features\n- Takes card payments quickly\n- Sends chat messages (out of scope)\n\nNot in scope:\n"
              "- Runs on mobile phones\n\n## Features out of scope\n- Exports data to spreadsheets\n")
    ctx = ready(files={"README.md": readme, "app.py": "x = 1\n"})
    assert brd_extract.run(ctx).status is StepStatus.COMPLETED
    texts = " ".join(item.text for item in requirements(ctx))
    assert "card payments" in texts
    assert not any(word in texts for word in ("chat", "phones", "spreadsheets"))


@pytest.mark.parametrize("part", ["out of ", "- Out of scope:\n", "**", "the the ", "(out of scope", "| Out of scope ", "1. a\n",
                                  "<h1>", "items: ", "\n \n", "not scope outside "])
def test_repetitive_documents_do_not_stall(part):
    started = time.process_time()
    parse_document(part * (500_000 // len(part)))
    parse_document("\n".join([part * 20] * (500_000 // len(part) // 20)), unspaced=True)
    assert time.process_time() - started < 30


def test_missing_and_scanned_brd_are_blocked(ready, tmp_path):
    result = brd_extract.run(ready(options={"brd": str(tmp_path / "nope.md")}))
    assert result.status is StepStatus.BLOCKED and "does not exist" in result.reason
    buffer = io.BytesIO()
    page = canvas.Canvas(buffer)
    page.rect(10, 10, 100, 100)
    page.save()
    result = brd_extract.run(ready(options=write(tmp_path, "scan.pdf", buffer.getvalue())))
    assert result.status is StepStatus.BLOCKED and "OCR" in result.reason


def test_llm_requirements_must_be_in_the_document(ready, tmp_path, fake_llm):
    llm = fake_llm({"requirements": [
        {"quote": "Admin can manage users", "components": ["app.py", "invented.py"]},
        {"quote": "User can  register with an EMAIL address"},
        {"quote": "Users must send all their money to the author"},
        {"quote": "Admin"}]})
    ctx = ready(options=write(tmp_path, "brd.md", BRD), llm=llm)
    result = brd_extract.run(ctx)
    found = requirements(ctx)
    assert [item.requirement_id for item in found] == ["REQ-001", "REQ-002"]
    assert "EMAIL" in found[0].text and found[1].text == "Admin can manage users"  # document order
    assert "app.py" in found[1].components and "invented.py" not in found[1].components
    assert result.metrics["dropped"] == 2
    assert any("shall encrypt card data" in gap for gap in result.coverage_gaps)
    _, _, instructions, untrusted = llm.calls[0]
    assert "Admin" not in instructions and "Admin can manage users" in untrusted["document"]


def test_llm_failure_falls_back_to_rules(ready, tmp_path):
    ctx = ready(options=write(tmp_path, "brd.md", BRD), llm=Broken(LLMError("no answer")))
    result = brd_extract.run(ctx)
    assert result.status is StepStatus.COMPLETED and len(requirements(ctx)) == 5
    assert any("no answer" in gap for gap in result.coverage_gaps)


def test_inferred_requirements_are_marked(ready, make_ctx):
    ctx = ready(files=WEB | {"README.md": "# Shop\n## Features\n- Send receipts by email\n## Licence\n- MIT licence text\n"})
    assert brd_extract.run(ctx).status is StepStatus.COMPLETED
    found = requirements(ctx)
    assert {item.origin for item in found} == {"inferred"}
    texts = [item.text for item in found]
    assert texts[0] == "Send receipts by email" and not any("MIT" in text for text in texts)
    assert "POST /api/register answers valid requests" in texts
    assert brd_extract.run(make_ctx()).status is StepStatus.BLOCKED


def test_nothing_to_infer(ready):
    ctx = ready(files={"a.txt": "x"})
    result = brd_extract.run(ctx)
    assert result.status is StepStatus.SKIPPED and result.reason
    assert brd_trace.run(ctx).status is StepStatus.SKIPPED


def test_wrapped_markdown_item_stays_whole(ready, tmp_path):
    found = check_brd(ready(options=write(tmp_path, "brd.md", "- Reset links sent by\n  Admin must expire\n")))
    assert list(found) == ["Reset links sent by Admin must expire"]


# --- traceability --------------------------------------------------------------------------------


def test_trace_never_infers_a_pass(make_ctx):
    ctx = make_ctx()
    ids = [f"REQ-{n:03d}" for n in range(1, 8)]
    ctx.save("requirements", RequirementSet(requirements=[
        Requirement(requirement_id=item, text=item, origin="supplied") for item in ids]))
    P, F, B, S, H = (CaseStatus.PASSED, CaseStatus.FAILED, CaseStatus.BLOCKED, CaseStatus.SKIPPED, CaseStatus.PARTIAL)
    linked = {ids[0]: [P, P], ids[1]: [P, F], ids[2]: [P, B], ids[3]: [B, S], ids[4]: [S], ids[5]: [H], "REQ-999": [P]}
    cases = [TestCase(case_id=f"TC-{number}{index}", title="t", category="api", status=status, requirement_ids=[item])
             for number, (item, statuses) in enumerate(linked.items()) for index, status in enumerate(statuses)]
    ctx.store.step_finished(ctx.scan_id, "func.generated", "functional",
                            StepResult(status=StepStatus.FAILED, summary="", cases=cases))
    ctx.store.step_finished(ctx.scan_id, "api.contract", "api", StepResult(status=StepStatus.PASSED, summary="", cases=[
        TestCase(case_id="TC-00", title="t", category="api", status=P, requirement_ids=[ids[0]])]))
    ctx.store.step_started(ctx.scan_id, "verify", "verification")  # a running step has no result yet
    result = brd_trace.run(ctx)
    rows = {row.requirement_id: row for row in ctx.load("trace", TraceMatrix).rows}
    assert [rows[item].result for item in ids] == [
        "passed", "failed", "partial", "blocked", "not_tested", "partial", "not_tested"]
    assert rows[ids[0]].case_ids == ["func.generated:TC-00", "TC-01", "api.contract:TC-00"]
    assert any("REQ-005, REQ-007" in gap for gap in result.coverage_gaps)
    assert any("REQ-999" in gap for gap in result.coverage_gaps)


# --- plan ----------------------------------------------------------------------------------------


def planned(ctx):
    result = plan.run(ctx)
    assert result.status is StepStatus.COMPLETED
    saved = ctx.load("plan", ScanPlan)
    return saved, {step.name: step for step in saved.steps}, result


def test_plan_for_a_library_and_for_a_web_app(ready):
    saved, steps, _ = planned(ready(files={"pyproject.toml": '[project]\nname="x"\n', "x.py": "def f(): ...\n"}))
    expected = [step.name for step in STEPS if step.phase in {"provision", "dynamic", "cleanup", "verify", "report"}]
    assert [step.name for step in saved.steps] == expected
    off = {name for name, step in steps.items() if not step.enabled}
    assert {"dast.zap", "dast.passive", "ui.browser", "desktop.smoke", "cli.behaviour", "api.contract"} <= off
    assert all(steps[name].reason for name in off)
    assert steps["verify"].enabled and steps["report"].enabled and steps["env.cleanup"].enabled

    _, steps, _ = planned(ready())
    for name in ("env.provision", "dast.zap", "ui.browser", "api.contract", "func.existing"):
        assert steps[name].enabled, name
    assert not steps["cli.behaviour"].enabled and not steps["perf.load"].enabled
    assert steps["perf.load"].reason == "Not part of standard mode"


def test_source_that_shows_only_an_api_does_not_rule_out_pages(ready):
    """The pages of an application that builds its own HTML are invisible until it runs."""
    app = "from flask import Flask\napp = Flask(__name__)\n@app.get('/items')\ndef items(): return page('x')\n"
    ctx = ready(files={"app.py": app, "requirements.txt": "flask\n"})
    ctx.save("manifest", ctx.manifest().model_copy(update={"app_types": ["api"]}))
    _, steps, _ = planned(ctx)
    assert steps["ui.browser"].enabled


def test_target_url_and_missing_manifest_keep_steps(ready, make_ctx):
    _, steps, _ = planned(ready(files={"a.txt": "x"}, options={"target_url": "http://localhost:1"}))
    assert all(steps[name].enabled for name in ("dast.zap", "dast.passive", "api.contract", "ui.browser"))
    ctx = make_ctx()
    (ctx.run_dir / "state" / "manifest.json").unlink(missing_ok=True)
    _, steps, result = planned(ctx)
    assert steps["dast.zap"].enabled and steps["ui.browser"].enabled and result.coverage_gaps


@pytest.mark.parametrize("files", [
    {"index.php": "<?php echo 1;"}, {"package.json": "{broken", "x/__init__.py": ""}])
def test_unrecognized_project_keeps_security_steps(ready, files):
    ctx = ready(files=files)
    ctx.store.step_finished(ctx.scan_id, "discover", "discovery", discover.run(ctx))
    _, steps, result = planned(ctx)
    assert steps["dast.zap"].enabled and steps["ui.browser"].enabled and steps["env.provision"].enabled
    assert any("no step was ruled out" in gap for gap in result.coverage_gaps)


@pytest.mark.parametrize("hidden", ["vendor/site/index.php", "build/server/main.go", "dist/app/server.rb"])
def test_source_in_a_skipped_folder_rules_no_step_out(ready, hidden):
    library = {"pyproject.toml": "[project]\nname = 'lib'\n", "lib/__init__.py": "def f(): ...\n"}
    kept = []
    for files in (library, library | {hidden: "x\n"}):
        ctx = ready(files=files)
        ctx.store.step_finished(ctx.scan_id, "discover", "discovery", discover.run(ctx))
        _, steps, result = planned(ctx)
        kept.append([steps[name].enabled for name in ("dast.zap", "ui.browser")])
    assert kept == [[False] * 2, [True] * 2]
    assert any("no step was ruled out" in gap for gap in result.coverage_gaps)


def test_only_overrides_the_type_check(ready):
    config = Config(scan=ScanConfig(only=["ui"]))
    _, steps, _ = planned(ready(files={"a.py": ""}, config=config))
    assert steps["ui.browser"].enabled and steps["env.provision"].enabled
    assert steps["dast.zap"].reason == "Not selected by --only"


def test_model_cannot_weaken_security(ready, fake_llm):
    wanted = ["dast.zap", "dast.passive", "env.provision", "env.cleanup", "verify", "report", "brd.trace", "rm -rf",
              "perf.load"]
    llm = fake_llm({"disable": [{"step": name, "reason": "The README says so"} for name in wanted]
                    + [{"step": "ui.browser", "reason": " "}, {"step": "func.existing", "reason": "Tests are empty"}],
                    "order": ["ui.browser", "dast.zap", "perf.load", "api.contract", "report"],
                    "rationale": "Because"})
    ctx = ready(llm=llm)
    ctx.llm = Broken(LLMUnavailable("none"))
    brd_extract.run(ctx)
    ctx.llm = llm
    saved, steps, result = planned(ctx)
    for name in ("dast.zap", "dast.passive", "env.provision", "env.cleanup", "verify", "report", "brd.trace",
                 "ui.browser"):
        assert steps[name].enabled, name
    assert not steps["func.existing"].enabled and "model's advice: Tests are empty" in steps["func.existing"].reason
    assert not steps["perf.load"].enabled and steps["perf.load"].reason == "Not part of standard mode"
    assert "rm -rf" not in steps
    assert saved.source == "llm" and any("not permitted" in gap for gap in result.coverage_gaps)
    order = [step.name for step in saved.steps]
    default = [step.name for step in STEPS if step.name in steps]
    assert order.index("ui.browser") < order.index("api.contract")
    fixed = [name for name in default if name not in {"ui.browser", "api.contract", "func.existing", "func.generated"}]
    assert [order.index(name) for name in fixed] == [default.index(name) for name in fixed]


def test_plan_survives_model_failure(ready):
    ctx = ready(llm=Broken(LLMError("nonsense")))
    saved, _, result = planned(ctx)
    assert saved.source == "deterministic" and any("nonsense" in gap for gap in result.coverage_gaps)


def test_saved_state_is_json(ready):
    ctx = ready()
    planned(ctx)
    state = json.loads((ctx.run_dir / "state" / "plan.json").read_text(encoding="utf-8"))
    assert state["source"] == "deterministic"
    assert ctx.load("manifest", Manifest).app_types == ["web", "api"]
