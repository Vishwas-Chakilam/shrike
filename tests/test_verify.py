import json
import sys
import time

import pytest

from shrike.context import LLMBudgetExceeded
from shrike.contracts import (
    Confidence,
    Finding,
    FindingKind,
    FindingStatus,
    Severity,
    StepResult,
    StepStatus,
    fingerprint_of,
)
from shrike.steps import verify

APP = "import subprocess\n\n\ndef run(name):\n    subprocess.run(name, shell=True)\n# subprocess.run(x, shell=True)\n"


def finding(scanner="semgrep", line=5, **extra):
    values = {"category": "SAST", "title": "Shell", "severity": Severity.HIGH, "scanner": scanner, "file": "app.py",
              "line": line, "cwe": ["CWE-78"], "rule_id": "r"} | extra
    return Finding(fingerprint=fingerprint_of(scanner, line, json.dumps(extra, default=str, sort_keys=True)), **values)


def execute(ctx, *findings, step="sast"):
    ctx.store.step_finished(ctx.scan_id, step, "security", StepResult(
        status=StepStatus.FAILED, summary="x", findings=list(findings)))
    result = verify.run(ctx)
    assert result.findings == [] and result.status is StepStatus.COMPLETED
    return {item.fingerprint: item for item in ctx.store.findings(ctx.scan_id)}


def only(ctx, item):
    return execute(ctx, item)[item.fingerprint]


def test_single_static_hit_stays_unverified(make_ctx):
    result = only(make_ctx({"app.py": APP}), finding(status=FindingStatus.VERIFIED))
    assert result.status is FindingStatus.UNVERIFIED and "only semgrep" in result.status_reason


def test_two_scanners_agreeing_verify_each_other(make_ctx):
    items = [finding(cwe=["CWE-78: OS Command Injection"]), finding("shrike-builtin", 6)]
    results = execute(make_ctx({"app.py": APP + "x = 1\n"}), *items)
    first = results[items[0].fingerprint]
    assert first.status is FindingStatus.VERIFIED and "CWE-78" in first.status_reason


@pytest.mark.parametrize("other", [
    {"scanner": "semgrep-pro"}, {"scanner": "trivy", "line": 1}, {"scanner": "trivy", "cwe": ["CWE-79"]},
    {"scanner": "trivy", "cwe": []}, {"scanner": "shrike-llm"}, {"scanner": "trivy", "file": "other.py"},
])
def test_weak_agreement_is_not_enough(make_ctx, other):
    item = finding()
    results = execute(make_ctx({"app.py": APP, "other.py": APP}), item, finding(**other))
    assert results[item.fingerprint].status is FindingStatus.UNVERIFIED


@pytest.mark.parametrize(("place", "reason"), [
    ({"line": 99}, "does not exist"), ({"file": "gone.py"}, "cannot be read"),
    ({"file": "../../secret.txt"}, "cannot be read"), ({"file": None}, "names no file"),
])
def test_bad_location_is_not_verified_but_kept(make_ctx, place, reason):
    items = [finding(**place), finding("trivy", **place)]
    results = execute(make_ctx({"app.py": APP}), *items)
    assert len(results) == 2
    for result in results.values():
        assert result.status is FindingStatus.UNVERIFIED and reason in result.status_reason


def test_link_out_of_the_target_is_not_read(make_ctx, tmp_path):
    ctx = make_ctx({"app.py": APP})
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside" / "app.py").write_text(APP)
    if sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(str(tmp_path / "outside"), str(ctx.target / "link"))
    else:
        (ctx.target / "link").symlink_to(tmp_path / "outside")
    assert "cannot be read" in only(ctx, finding(file="link/app.py")).status_reason


LOCKFILES = {
    "package-lock.json": json.dumps({"packages": {"": {}, "node_modules/x/node_modules/lodash": {"version": "4.17.20"}}}),
    "npm-shrinkwrap.json": json.dumps({"dependencies": {"x": {"version": "1", "dependencies": {
        "lodash": {"version": "4.17.20"}}}}}),
    "yarn.lock": 'x@1:\n  version "1"\n\nlodash@^4.17.0, lodash@^4.17.20:\n  version "4.17.20"\n',
    "pnpm-lock.yaml": "packages:\n\n  lodash@4.17.20:\n    resolution: {}\n",
    "requirements.txt": "a>=1\nLodash==4.17.20 ; python_version > '3'\n",
    "poetry.lock": '[[package]]\nname = "lodash"\nversion = "4.17.20"\n',
    "Pipfile.lock": json.dumps({"default": {"lodash": {"version": "==4.17.20"}}}),
    "composer.lock": json.dumps({"packages": [{"name": "lodash", "version": "v4.17.20"}]}),
    "Gemfile.lock": "GEM\n  specs:\n    lodash (4.17.20)\n      x (>= 1)\n",
}


def dependency(name, **extra):
    return finding("osv-scanner", None, category="SCA", file=name, cwe=[], package="lodash",
                   package_version="4.17.20", **{"advisory": "GHSA-x", **extra})


@pytest.mark.parametrize("name", LOCKFILES)
def test_pinned_version_with_advisory_is_verified(make_ctx, name):
    result = only(make_ctx({name: LOCKFILES[name]}), dependency(name))
    assert result.status is FindingStatus.VERIFIED and "reachable was not assessed" in result.status_reason


@pytest.mark.parametrize(("name", "text", "pair"), [
    ("yarn.lock", '"@babel/core@^7.0.0":\n  version "7.1.0"\n', ("@babel/core", "7.1.0")),
    ("yarn.lock", '"@babel/core@npm:^7.0.0":\n  version: 7.1.0\n', ("@babel/core", "7.1.0")),
    ("pnpm-lock.yaml", "  '@babel/core@7.1.0':\n", ("@babel/core", "7.1.0")),
    ("go.mod", "require (\n\tgolang.org/x/net v0.1.0\n)\n", ("golang.org/x/net", "0.1.0")),
])
def test_scoped_and_go_packages(name, text, pair):
    assert verify.pinned(name, text) == {pair}


def test_unknown_lockfile_format(make_ctx):
    result = only(make_ctx({"go.sum": "lodash v4.17.20 h1:x\n"}), dependency("go.sum"))
    assert result.status is FindingStatus.UNVERIFIED and "not a lockfile format" in result.status_reason


def test_finding_with_any_model_evidence_corroborates_nothing(make_ctx):
    ctx = make_ctx({"app.py": APP})
    notes = [ctx.evidence("source", "code", "s.txt", "x"), ctx.evidence("llm_reasoning", "why", "l.txt", "x")]
    item = finding()
    results = execute(ctx, item, finding("shrike-ai", evidence=notes))
    assert all(result.status is FindingStatus.UNVERIFIED for result in results.values())


@pytest.mark.parametrize(("name", "text", "extra"), [
    ("requirements.txt", "lodash>=4.17.20\n", {}), ("requirements.txt", "lodash==4.17.21\nother==4.17.20\n", {}),
    ("package.json", '{"dependencies": {"lodash": "4.17.20"}}', {}), ("package-lock.json", "{broken", {}),
    ("requirements.txt", "lodash==4.17.20\n", {"advisory": None}),
])
def test_unpinned_dependency_is_unverified(make_ctx, name, text, extra):
    assert only(make_ctx({name: text}), dependency(name, **extra)).status is FindingStatus.UNVERIFIED


def observed(ctx, **extra):
    evidence = ctx.evidence("http", "GET / -> 500", "x.txt", "500")
    return finding("shrike-dast", None, category="API", file=None, url="http://app/", cwe=[], evidence=[evidence],
                   **extra)


def test_observed_behaviour_is_verified_only_with_intact_evidence(make_ctx):
    ctx = make_ctx()
    assert only(ctx, observed(ctx)).status is FindingStatus.VERIFIED
    assert only(ctx, observed(ctx, confidence=Confidence.LOW)).status is FindingStatus.UNVERIFIED
    assert only(ctx, observed(ctx, rule_id="llm-expectation")).status is FindingStatus.UNVERIFIED
    tampered = observed(ctx)
    (ctx.run_dir / "evidence" / "x.txt").write_text("200")
    assert only(ctx, tampered).status is FindingStatus.UNVERIFIED


def test_functional_finding_from_a_test_run(make_ctx):
    ctx = make_ctx()
    evidence = ctx.evidence("test_result", "1 failed", "t.txt", "assert")
    item = finding("pytest", None, category="TESTS", kind=FindingKind.FUNCTIONAL, file=None, evidence=[evidence])
    assert only(ctx, item).status is FindingStatus.VERIFIED


# --- model review --------------------------------------------------------------------------------


def review(identifier="SHRIKE-001", **extra):
    return {"items": [{"finding_id": identifier, "impact": "Commands run", "recommendation": "Use a list",
                       "reasoning": "because", **extra}]}


def test_model_annotates_but_cannot_change_severity_or_verify(make_ctx, fake_llm):
    ctx = make_ctx({"app.py": APP}, llm=fake_llm(review()))
    result = only(ctx, finding())
    assert (result.impact, result.recommendation) == ("Commands run", "Use a list")
    assert result.status is FindingStatus.UNVERIFIED and result.severity is Severity.HIGH
    assert [item.kind for item in result.evidence] == ["llm_reasoning"]
    agent, _, instructions, untrusted = ctx.llm.calls[0]
    assert agent == "verification" and "shell=True" in untrusted["SHRIKE-001"] and "shell=True" not in instructions


@pytest.mark.parametrize("line", [5, 6])
def test_claimed_false_positive_only_lowers_confidence(make_ctx, fake_llm, line):
    ctx = make_ctx({"app.py": APP}, llm=fake_llm(review(false_positive=True)))  # line 6 really is a comment
    result = only(ctx, finding(line=line, confidence=Confidence.HIGH))
    assert result.status is FindingStatus.UNVERIFIED and result.confidence is Confidence.MEDIUM
    assert "a person has to decide" in result.status_reason


def test_model_cannot_weaken_a_verified_finding(make_ctx, fake_llm):
    ctx = make_ctx({"requirements.txt": "lodash==4.17.20\n"}, llm=fake_llm(review(false_positive=True)))
    result = only(ctx, dependency("requirements.txt", confidence=Confidence.HIGH))
    assert result.status is FindingStatus.VERIFIED and result.confidence is Confidence.HIGH
    assert "ignored" in result.evidence[-1].summary


def test_comment_is_not_verified_by_agreement(make_ctx):
    item = finding(line=6)
    result = execute(make_ctx({"app.py": APP}), item, finding("trivy", 6))[item.fingerprint]
    assert result.status is FindingStatus.UNVERIFIED and "only a comment" in result.status_reason


@pytest.mark.parametrize(("text", "line", "expected"), [
    ("x = 1\n  # note\n", 2, True), ('x = """\n# text\n"""\n', 2, False), ("x = 1  # note\n", 1, False),
    ("# coding: raw_unicode_escape\n# \\u000aeval(x)\n", 2, False), ("# a\nx = (\n", 1, False),
])
def test_python_comment_lines(make_ctx, text, line, expected):
    source = verify.Source(make_ctx({"app.py": text}).target)
    assert verify.comment_only(finding(line=line), source) is expected
    assert not verify.comment_only(finding(line=line, category="SECRETS"), source)


HOSTILE = {
    "pnpm-lock.yaml": ["\n" * 1_000_000 + "x", " " * 1_000_000, " @" + "a" * 1_000_000, " a/" * 330_000, "  '@a/" * 170_000],
    "requirements.txt": ["\n" * 1_000_000 + "!", "a[" * 500_000, "a[\n" * 330_000, "a==" + "1" * 1_000_000 + "*",
                         "a" * 1_000_000, "a==1" + " " * 1_000_000 + "x"],
    "go.mod": ["\n" * 1_000_000 + "x", "a." * 500_000, "require " * 120_000, "a.b" + " " * 1_000_000],
    "Gemfile.lock": ["\n" * 1_000_000, "    a (" * 140_000, "    " + "a" * 1_000_000, "    a (" + "1" * 1_000_000],
    "yarn.lock": ["\n" * 1_000_000, "a@1," * 125_000 + "b@1:\n" + '  version "1"\n' * 35_000, " " * 1_000_000,
                  "  version " + " " * 1_000_000],
    "poetry.lock": ["[[package]]\n" * 80_000, "[[package]]\nname" + " " * 1_000_000, '[[package]]\nname = "' + "a" * 1_000_000,
                    "a." * 500_000 + "a = 1", "[" * 1_000_000],
    "package-lock.json": ['{"packages": ' + "[" * 1_000_000, '{"dependencies":{"a":' * 48_000],
}


@pytest.mark.parametrize("name", HOSTILE)
def test_hostile_lockfiles_do_not_stall(name):
    for text in HOSTILE[name]:
        started = time.monotonic()
        verify.pinned(name, text)
        assert time.monotonic() - started < 8, text[:40]


def test_hostile_source_does_not_stall(make_ctx, fake_llm):
    begin = "-----BEGIN " + "PRIVATE KEY-----"
    ctx = make_ctx({"app.py": f"{begin}\n" * 36_000, "b.py": "# x\n" * 250_000}, llm=fake_llm(*[{"items": []}] * 5))
    started = time.monotonic()
    execute(ctx, *[finding(line=number, file=name) for number in range(1, 60) for name in ("app.py", "b.py")])
    assert time.monotonic() - started < 20


def test_secret_source_is_not_sent(make_ctx, fake_llm):
    ctx = make_ctx({"app.py": "x = 'odd-looking-credential'\n"}, llm=fake_llm(review()))
    only(ctx, finding("gitleaks", 1, category="SECRETS"))
    assert "odd-looking" not in str(ctx.llm.calls)


@pytest.mark.parametrize("line", [2, 16])
@pytest.mark.parametrize("closed", [True, False])
def test_private_key_near_a_finding_is_not_sent(make_ctx, fake_llm, line, closed):
    body = [f"MIIE{number:02d}" + "aB3/" * 15 for number in range(30)]
    end = "-----END RSA " + "PRIVATE KEY-----" if closed else ""
    text = "\n".join(['KEY = """', "-----BEGIN RSA " + "PRIVATE KEY-----", *body, end, '"""'])
    ctx = make_ctx({"app.py": text}, llm=fake_llm(review()))
    only(ctx, finding(line=line))
    sent = str(ctx.llm.calls)
    assert "REDACTED" in sent and not any(part[:12] in sent for part in body)


def test_invented_and_repeated_ids_are_ignored(make_ctx, fake_llm):
    items = review("SHRIKE-999")["items"] + review()["items"] + review(false_positive=True)["items"]
    ctx = make_ctx({"app.py": APP}, llm=fake_llm({"items": items}))
    result = only(ctx, finding())
    assert len(result.evidence) == 1 and result.confidence is Confidence.MEDIUM


def test_running_twice_gives_the_same_result(make_ctx, fake_llm):
    answer = review(false_positive=True)
    ctx = make_ctx({"app.py": APP}, llm=fake_llm(answer, answer))
    first = only(ctx, finding(confidence=Confidence.HIGH))
    verify.run(ctx)
    assert ctx.store.findings(ctx.scan_id) == [first]


def test_exhausted_budget_keeps_deterministic_results(make_ctx):
    class Broke:
        def complete(self, *args):
            raise LLMBudgetExceeded("cap reached")

    ctx = make_ctx({"requirements.txt": "lodash==4.17.20\n"}, llm=Broke())
    assert only(ctx, dependency("requirements.txt")).status is FindingStatus.VERIFIED
    assert "cap reached" in verify.run(ctx).coverage_gaps[0]


def test_a_run_time_finding_keeps_the_reason_its_step_gave(make_ctx):
    ctx = make_ctx({"app.py": APP})
    unsure = finding(scanner="shrike-access", category="API", file=None, line=None, confidence="low",
                     status=FindingStatus.UNVERIFIED, status_reason="Sharing may be intended")
    assert (only(ctx, unsure).status, only(ctx, unsure).status_reason) == (FindingStatus.UNVERIFIED, "Sharing may be intended")
