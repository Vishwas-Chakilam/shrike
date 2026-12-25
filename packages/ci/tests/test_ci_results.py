import re

import pytest
from shrike_ci import summary
from shrike_ci.command import app
from shrike_ci.gate import judge
from typer.testing import CliRunner

from shrike import catalog
from shrike.config import Config, ScanConfig
from shrike.contracts import (
    Finding,
    FindingKind,
    FindingStatus,
    Severity,
    StepResult,
    StepStatus,
    fingerprint_of,
)
from shrike.orchestration.runner import exit_code

PASSED, FAILED, ERROR, SKIPPED = StepStatus.PASSED, StepStatus.FAILED, StepStatus.ERROR, StepStatus.SKIPPED
HOSTILE = ("@everyone <img src=x onerror=alert(1)> [click](https://evil.example) `|` #12 GH-34 !56 www.evil.example "
           "org/repo#7 a@b.example\n\n# Heading\n- [x] done | $x$ \\| **bold** ##vso[task.setvariable variable=A]b")


def finding(name, severity=Severity.HIGH, **changes):
    return Finding(**{"fingerprint": fingerprint_of(name), "category": "SAST", "title": name, "severity": severity,
                      "scanner": "semgrep", "file": "app.py", "line": 3} | changes)


@pytest.fixture
def scan(make_ctx):
    """scan([findings], {"sast.semgrep": status}) -> context of an ended quick scan in which the other steps passed"""
    def factory(findings=(), steps=None, status="completed", leave_open=False, **settings):
        ctx = make_ctx(config=Config(scan=ScanConfig(**{"mode": "quick"} | settings)))
        for spec in catalog.STEPS:
            if catalog.exclusion(spec, ctx.config.scan) or (leave_open and spec.name == "report"):
                continue
            result = (steps or {}).get(spec.name, PASSED)
            ran = result in {PASSED, FAILED}
            ctx.store.step_finished(ctx.scan_id, spec.name, spec.agent, StepResult(
                status=result, summary="", reason="" if ran else HOSTILE,
                findings=list(findings) if spec.name == "sast.semgrep" else []))
        ctx.store.set_scan_status(ctx.scan_id, status)
        return ctx
    return factory


def run(*arguments):
    return CliRunner().invoke(app, [str(item) for item in arguments])


# --- gate ----------------------------------------------------------------------------------------


CASES = {
    "clean": ({}, 0, 0),
    "low": ({"findings": [finding("a", Severity.LOW)]}, 0, 0),
    "high": ({"findings": [finding("a")]}, 2, 2),
    "false positive": ({"findings": [finding("a", status=FindingStatus.FALSE_POSITIVE)]}, 0, 0),
    "functional": ({"findings": [finding("a", kind=FindingKind.FUNCTIONAL)]}, 2, 2),
    "broken step": ({"steps": {"sca.osv": ERROR}, "status": "incomplete"}, 1, 0),
    "broken step and high": ({"steps": {"sca.osv": ERROR}, "findings": [finding("a")], "status": "incomplete"}, 1, 2),
    "stopped early": ({"stop_after": "discover"}, 1, 1),
    "nothing ran": ({"steps": {spec.name: ERROR for spec in catalog.STEPS if spec.phase == "static"},
                     "status": "incomplete"}, 1, 1),
    "cancelled": ({"status": "cancelled"}, 130, 130),
    "running": ({"status": "running", "leave_open": True}, 1, 1),
    "error": ({"status": "error"}, 1, 1),
}


@pytest.mark.parametrize(("setup", "strict", "relaxed"), CASES.values(), ids=CASES)
def test_gate_codes(scan, setup, strict, relaxed):
    ctx = scan(**setup)
    assert exit_code(ctx.store, ctx.scan_id, Severity.HIGH) == strict
    assert judge(ctx.store, ctx.scan_id, Severity.HIGH).code == strict
    assert judge(ctx.store, ctx.scan_id, Severity.HIGH, allow_incomplete=True).code == relaxed
    assert run("gate").exit_code == strict and run("gate", "--allow-incomplete").exit_code == relaxed


@pytest.mark.parametrize(("setup", "strict", "relaxed"), CASES.values(), ids=CASES)
def test_an_empty_baseline_changes_nothing(scan, setup, strict, relaxed):
    old, new = scan(), scan(**setup)
    assert judge(new.store, new.scan_id, Severity.HIGH, old.scan_id).code == strict
    assert judge(new.store, new.scan_id, Severity.HIGH, old.scan_id, True).code == relaxed


def test_a_narrowed_scan_needs_permission_to_pass(scan):
    ctx = scan(mode="standard", stop_after="static")
    assert judge(ctx.store, ctx.scan_id, Severity.HIGH).code == 3
    assert judge(ctx.store, ctx.scan_id, Severity.HIGH, allow_incomplete=True).code == 0
    result = run("gate", "--allow-incomplete")
    assert "Not checked" in result.stdout and "not everything was checked" in result.stdout


@pytest.mark.parametrize(("before", "code"), [
    ([finding("a")], 0),
    ([finding("b")], 2),
    ([finding("a", Severity.LOW)], 2),  # it was not severe enough to be noticed then
    ([finding("a", status=FindingStatus.FALSE_POSITIVE)], 2),
])
def test_new_only(scan, before, code):
    old, new = scan(before), scan([finding("a")])
    assert judge(new.store, new.scan_id, Severity.HIGH, old.scan_id).code == code
    result = run("gate", new.scan_id, "--new-only", "--baseline", old.scan_id)
    assert result.exit_code == code and f"had them too: {int(code == 0)}." in result.stdout


def test_a_baseline_must_be_of_the_same_project_and_application(scan, tmp_path):
    old, new = scan([finding("a")]), scan([finding("a")])
    ask = ("gate", new.scan_id, "--new-only", "--baseline", old.scan_id)
    assert run(*ask).exit_code == 0
    with old.store._db() as db:
        db.execute("UPDATE scans SET created=(SELECT MIN(created) FROM scans)")  # both in the same second
    assert run(*ask).exit_code == 0
    assert run("gate", old.scan_id, "--new-only", "--baseline", new.scan_id).exit_code == 2, "the later one is no baseline"
    with old.store._db() as db:
        db.execute("UPDATE scans SET target=? WHERE scan_id=?", (str(tmp_path / "elsewhere"), old.scan_id))
    assert run(*ask).exit_code == 2 and run(*ask, "--moved").exit_code == 0
    with old.store._db() as db:
        db.execute("UPDATE scans SET options=? WHERE scan_id=?", ('{"target_url": "https://a.example"}', old.scan_id))
    assert run(*ask, "--moved").exit_code == 2


def test_required_checks(scan):
    ended = scan(steps={"sca.osv": StepStatus.SKIPPED})
    assert run("gate").exit_code == 0 and run("gate", "--require", "sast").exit_code == 0
    result = run("gate", "--require", "sca", "--allow-incomplete")
    assert result.exit_code == 1 and "sca.osv, which is required: skipped" in result.stdout
    assert run("gate", ended.scan_id, "--require", "func.existing").exit_code == 1
    assert run("gate", "--require", "nonsense").exit_code == 2


def test_gate_refuses_unclear_questions(scan):
    old = scan()
    unfinished = scan(status="running", leave_open=True)
    new = scan()
    assert run("gate", "--new-only").exit_code == 2
    assert run("gate", "--baseline", old.scan_id).exit_code == 2
    assert run("gate", new.scan_id, "--new-only", "--baseline", new.scan_id).exit_code == 2
    assert run("gate", new.scan_id, "--new-only", "--baseline", unfinished.scan_id).exit_code == 2
    assert run("gate", "zzz").exit_code == 2


def test_no_scan_is_not_a_pass(make_ctx, tmp_path, monkeypatch):
    monkeypatch.setenv("SHRIKE_HOME", str(tmp_path / "empty"))
    assert run("gate").exit_code == 1 and run("summary").exit_code == 1


# --- summary -------------------------------------------------------------------------------------


def test_untrusted_text_stays_text(scan):
    ctx = scan([finding(HOSTILE, file="a|`b`/@team/<b>.py")], {"sca.osv": ERROR}, "incomplete")
    text = summary.markdown(ctx.store, ctx.scan_id)
    allowed = re.sub(r"</?code>|&#\d+;", "", text.replace("&#8203;", "-"))
    assert not re.search(r"[<>\[\]`@\\$!]|://|www\.|GH-\d|#\d|##vso", allowed)
    assert "&#64;&#8203;everyone" in text and "&#64;&#8203;team" in text
    assert not [line for line in text.splitlines() if line.startswith(("# ", "- [", "<"))]
    row = next(line for line in text.splitlines() if "everyone" in line and line.startswith("|"))
    assert row.count("|") == 6


def test_a_renderer_sees_only_our_own_structure(scan):
    markdown_it = pytest.importorskip("markdown_it")
    ctx = scan([finding(HOSTILE, file="a|`b`/@team/<b>.py")], {"sca.osv": ERROR}, "incomplete")
    html = markdown_it.MarkdownIt("commonmark").enable("table").render(summary.markdown(ctx.store, ctx.scan_id))
    assert set(re.findall(r"<(\w+)", html)) == {"h2", "h3", "p", "strong", "table", "thead", "tbody", "tr", "th", "td",
                                                "code", "ul", "li"}
    assert html.count("<strong>") == 1 and html.count("<h2>") == 1 and html.count("<td") == 10


def test_nothing_that_starts_a_mention_or_link_survives_decoding():
    from html import unescape
    shown = unescape(summary.escaped(HOSTILE, 1000))
    assert not re.search(r"@\w|#\w|!\w|\$\w|://|www\.|GH-\d", shown)
    assert "\n" not in shown and "@\u200beveryone" in shown


@pytest.mark.parametrize(("setup", "word"), [
    ("clean", "**Passed.**"), ("high", "**Failed.** 1 finding "), ("broken step", "**Incomplete.**"),
    ("cancelled", "**Cancelled.**"), ("running", "**Not finished.**"), ("error", "**Not finished.**")])
def test_the_result(scan, setup, word):
    ctx = scan(**CASES[setup][0])
    text = summary.markdown(ctx.store, ctx.scan_id)
    assert word in text and text.count("**") == 2


def test_what_was_not_tested_is_named(scan):
    ctx = scan(steps={"sca.osv": ERROR, "iac.trivy": SKIPPED}, status="incomplete", functional=False, offline=True)
    untested = summary.markdown(ctx.store, ctx.scan_id).split("### Not tested")[1]
    assert f"- {catalog.BY_NAME['sca.osv'].title}: error." in untested
    assert "Turned off in the configuration: functional" in untested and "Left out by the mode" in untested
    assert "- Offline: " in untested


def test_the_size_is_bounded_and_what_is_left_out_is_counted(scan):
    many = [finding(f"{number} " + "@" * 5000, Severity.LOW, file="<" * 5000) for number in range(300)]
    ctx = scan([*many, finding("the worst", Severity.CRITICAL)], {"sca.osv": ERROR}, "incomplete")
    text = summary.markdown(ctx.store, ctx.scan_id)
    shown = [line for line in text.splitlines() if line.startswith(("| low", "| critical"))]
    assert len(text) < 60_000 and "the worst" in shown[0]
    assert f"{301 - len(shown)} more findings in the full report" in text and "### Not tested" in text


def test_secrets_do_not_reach_the_summary(scan):
    secret = "ghp_" + "a1B2" * 9
    ctx = scan([finding(f"Token {secret}")])
    assert secret not in summary.markdown(ctx.store, ctx.scan_id)


def test_output_file(scan, tmp_path, monkeypatch):
    scan([finding("a")])
    out = tmp_path / "summary.md"
    assert run("summary", "--output", out).exit_code == 0 and out.read_bytes().startswith(b"## Shrike")
    assert run("summary", "--output", out).exit_code == 1
    assert run("summary", "--output", out, "--force").exit_code == 0 and out.read_bytes().count(b"## Shrike") == 1
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(out))
    assert run("summary", "--output", out).exit_code == 0 and out.read_bytes().count(b"## Shrike") == 2
    assert run("summary", "--output", tmp_path).exit_code == 2
    assert run("summary", "--output", tmp_path / "no" / "x.md").exit_code == 1
    assert run("summary").stdout.startswith("## Shrike")


def test_the_command_is_registered(scan):
    from shrike.cli import main
    scan([finding("a")])
    assert main(["ci", "gate", "--fail-on", "critical"]) == 0 and main(["ci", "gate"]) == 2
