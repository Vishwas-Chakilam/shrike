import hashlib
import os
import time
from pathlib import Path

import pytest
from shrike_tests import (
    cli_behaviour,
    desktop_smoke,
    func_existing,
    perf_load,
    playwright_suites,
    runners,
    toolchains,
)
from shrike_tests.runners import ReportError, Suite

from shrike.config import Config, SandboxConfig, ScanConfig, SecurityConfig
from shrike.contracts import Action, AppRuntime, CaseStatus, Endpoint, Manifest, StepStatus
from shrike.gateway import ApprovalRequired, Denied
from shrike.sandbox import Sandbox, cleanup

docker = pytest.mark.docker


def tree_hash(root: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(root.rglob("*")):
        digest.update(path.relative_to(root).as_posix().encode())
        if path.is_file():
            digest.update(path.read_bytes())
    return digest.hexdigest()


@pytest.fixture
def project(make_ctx):
    """A context whose containers are removed and whose source is proven unchanged afterwards."""
    made = []

    def factory(files, **kwargs):
        ctx = make_ctx(files, **kwargs)
        made.append((ctx, tree_hash(ctx.target)))
        return ctx

    yield factory
    for ctx, before in made:
        cleanup(ctx.gateway)
        assert tree_hash(ctx.target) == before, "the source tree was modified"


def approve(ctx, step):
    """Drive the real approval loop: ask, answer, run again from the start."""
    asked = []
    while True:
        try:
            return step.run(ctx), asked
        except ApprovalRequired as pause:
            asked.append(pause)
            assert len(asked) < 5, "the same request must not be asked twice"
            assert ctx.store.answer_approval(ctx.scan_id, pause.decision.request_digest, True)


# --- detection and dependencies --------------------------------------------------------------------


def test_python_dependencies_come_from_every_declaration(make_ctx):
    ctx = make_ctx({
        "pyproject.toml": '[project]\nname="demo"\ndependencies=["requests>=2"]\n'
                          '[project.optional-dependencies]\ntest=["pytest>=8","demo[x]"]\ndocs=["sphinx"]\n',
        "requirements.txt": "flask==3.0 \\\n  --hash=sha256:abc\n-r more.txt\n--index-url https://evil.example\n-e .\n",
        "more.txt": "click # comment\ngit+https://example.com/x.git\n"})
    files, _ = runners.walk(ctx.target)
    deps = runners.python_dependencies(ctx.target, ".", files, ["pytest"])
    lines = deps.files["requirements.txt"].splitlines()
    assert {"requests>=2", "pytest>=8", "flask==3.0", "click"} <= set(lines)
    assert not any("sphinx" in line or "evil" in line or "demo" in line for line in lines)
    assert deps.runtime and any("hashes" in gap for gap in deps.gaps) and any("--index-url" in g for g in deps.gaps)


@pytest.mark.parametrize(("spec", "expected"), [
    ("^1.2.3", ">=1.2.3,<2"), ("^0.3.1", ">=0.3.1,<0.4"), ("~1.4", ">=1.4,<1.5"), ("*", ""), ("1.0", "==1.0"),
    (">=1,<3", ">=1,<3"), ("~=1.4", "~=1.4")])
def test_poetry_versions(spec, expected):
    assert runners._version_table({"python": "^3.9", "lib": spec}, "x", []) == [f"lib{expected}"]


def test_no_dependencies_means_no_install(make_ctx):
    ctx = make_ctx({"test_a.py": "import unittest\nclass T(unittest.TestCase):\n    def test_a(self): pass\n",
                    "package.json": '{"scripts": {"test": "node --test"}}'})
    files, _ = runners.walk(ctx.target)
    assert not runners.python_dependencies(ctx.target, ".", files).needed
    assert not runners.node_dependencies(ctx.target, ".", files).needed


@pytest.mark.parametrize("path", ["//server/share/x.txt", "\\\\server\\share\\x.txt", "C:/Windows/win.ini", "/etc/passwd",
                                  "../secret.txt", "a/../../secret.txt", "a\0b", ""])
def test_paths_from_the_project_cannot_leave_it(make_ctx, monkeypatch, path):
    ctx = make_ctx({"a/x.txt": "x"})
    (ctx.target.parent / "secret.txt").write_text("secret")
    monkeypatch.setattr(Path, "lstat", lambda self: pytest.fail(f"touched {self}"))
    assert runners.locate(ctx.target, path) is None and runners.read_text(ctx.target, path) == ""


def test_requirement_and_cargo_files_cannot_name_outside_paths(make_ctx):
    ctx = make_ctx({"requirements.txt": "-r //server/share/x.txt\n-r ../secret.txt\nflask\n",
                    "Cargo.toml": '[package]\nname="x"\n[[bin]]\nname="b"\npath="C:/evil.rs"\n'
                                  '[[test]]\nname="../../t"\n', "src/lib.rs": "#[test]\nfn a() {}\n"})
    (ctx.target.parent / "secret.txt").write_text("django\n")
    files = runners.walk(ctx.target)[0]
    assert "django" not in runners.python_dependencies(ctx.target, ".", files).names
    [suite] = toolchains.find(ctx.target, files)[0]
    assert set(toolchains.dependencies(ctx.target, suite, files).files) == {
        "Cargo.toml", "src/lib.rs", "src/main.rs", "build.rs"}


def test_links_in_the_project_are_not_followed(make_ctx, tmp_path):
    ctx = make_ctx({"a.py": ""})
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "x.txt").write_text("host file")
    if os.name == "nt":
        import _winapi
        _winapi.CreateJunction(str(outside), str(ctx.target / "link"))
    else:
        os.symlink(outside, ctx.target / "link")
    assert (ctx.target / "link" / "x.txt").read_text() == "host file"
    assert runners.read_text(ctx.target, "link/x.txt") == "" and runners.walk(ctx.target)[0] == ["a.py"]


def test_npmrc_never_reaches_the_networked_container(make_ctx):
    ctx = make_ctx({"package.json": '{"dependencies": {"left-pad": "1"}}', ".npmrc": "x", "index.js": "x"})
    deps = runners.node_dependencies(ctx.target, ".", runners.walk(ctx.target)[0])
    assert set(deps.files) == {"package.json"} and any(".npmrc" in gap for gap in deps.gaps)


def test_suites_are_detected_per_project(make_ctx):
    ctx = make_ctx({
        "pyproject.toml": "[project]\nname='a'\n", "tests/test_a.py": "def test_a(): pass\n",
        "svc/setup.py": "", "svc/test_b.py": "import unittest\nclass B(unittest.TestCase): pass\n",
        "web/package.json": '{"scripts": {"test": "jest --verbose"}}', "web/a.test.js": "",
        "lib/package.json": '{"scripts": {"test": "echo \\"Error: no test specified\\" && exit 1"}}',
        "ui/package.json": '{"scripts": {"test": "playwright test"}}',
        "node_modules/x/package.json": '{"scripts": {"test": "mocha"}}'})
    files, _ = runners.walk(ctx.target)
    python = runners.python_suites(ctx.target, files)
    node, _ = runners.node_suites(ctx.target, files)
    assert [(s.runner, s.root, s.ignore) for s in python] == [("pytest", ".", ["svc"]), ("unittest", "svc", [])]
    assert [(s.runner, s.root) for s in node] == [("jest", "web")]
    [browser], _ = playwright_suites.find(ctx.target, files)
    assert (browser.runner, browser.root) == ("playwright", "ui")


@pytest.mark.parametrize(("files", "status"), [
    ({"app.py": "x = 1\n"}, StepStatus.SKIPPED), ({"tests/ATest.php": "<?php"}, StepStatus.UNSUPPORTED),
    ({"main_test.go": "package main\n"}, StepStatus.UNSUPPORTED),
    ({"src/test/java/ATest.java": "class ATest {}"}, StepStatus.UNSUPPORTED),
    ({"A.Tests.csproj": "<Project/>"}, StepStatus.UNSUPPORTED)])
def test_without_runnable_tests_nothing_passes(make_ctx, files, status):
    result = func_existing.run(make_ctx(files))
    assert result.status is status and result.reason and result.coverage_gaps


# --- reading reports -------------------------------------------------------------------------------

NODE = Suite("node", "node:test", ".", ["a.test.js"])


def test_dtd_is_refused():
    bomb = '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><testsuite><testcase name="&a;"/></testsuite>'
    with pytest.raises(ReportError, match="DTD"):
        runners.parse_xml(bomb)
    assert runners.parse_xml("<a><![CDATA[<!DOCTYPE html>]]></a>").text == "<!DOCTYPE html>"


def test_node_file_entries_are_not_tests():
    text = ('<testsuites><testcase name="a.test.js" classname="test"/>'
            '<testcase name="real" classname="test"/></testsuites>')
    assert [r.status for r in runners.parse_junit(text, NODE)] == ["empty", "passed"]


def test_hostile_output_files_are_refused(tmp_path):
    with pytest.raises(ReportError, match="did not write"):
        runners.read_output(tmp_path, "junit.xml")
    (tmp_path / "junit.xml").mkdir()
    with pytest.raises(ReportError, match="regular"):
        runners.read_output(tmp_path, "junit.xml")
    (tmp_path / "secret").write_text("host file")
    try:
        os.symlink(tmp_path / "secret", tmp_path / "link.xml")
    except OSError:
        return  # Windows without the symlink privilege
    with pytest.raises(ReportError, match="regular"):
        runners.read_output(tmp_path, "link.xml")


def test_jest_load_failures_are_not_test_failures():
    text = ('{"testResults": [{"name": "/tmp/work/a.test.js", "status": "failed", "assertionResults": [], '
            '"message": "Cannot find module"}, {"name": "/tmp/work/b.test.js", "status": "passed", '
            '"assertionResults": [{"fullName": "b works", "status": "passed"}]}]}')
    assert [(r.status, r.file) for r in runners.parse_jest(text)] == [("collection", "a.test.js"),
                                                                       ("passed", "b.test.js")]


# --- real containers -------------------------------------------------------------------------------

NO_NETWORK_TEST = """
import os, socket, pytest

def test_adds():
    assert 1 + 1 == 2

def test_wrong():
    password = "%s"
    assert password == "", f'password = "{password}"'

def test_sandbox_has_no_network():
    with pytest.raises(OSError):
        socket.create_connection(("1.1.1.1", 443), timeout=3)

def test_source_is_a_private_copy():
    open("scratch.txt", "w").write("x")
    with pytest.raises(OSError):
        open("/src/scratch.txt", "w")

def test_needs_a_service():
    socket.create_connection(("db.internal", 5432), timeout=3)
"""


@docker
def test_pytest_suite_with_failures(project):
    fake = "hunter2" + "hunter2"
    ctx = project({"tests/test_app.py": NO_NETWORK_TEST % fake, "requirements.txt": "iniconfig\n",
                   "tests/test_marked.py": "import pytest, iniconfig\n@pytest.mark.integration\ndef test_m(): pass\n"})
    result, asked = approve(ctx, func_existing)
    assert [pause.decision.action.value for pause in asked] == ["install_dependencies"]
    assert "iniconfig" in asked[0].summary and "pytest" in asked[0].summary
    assert result.metrics["code_coverage"] == {"pytest in .": "not measured"}  # there is no code besides the tests
    status = {case.title.rsplit(" ", 1)[-1]: case.status for case in result.cases}
    assert status == {"test_adds": CaseStatus.PASSED, "test_wrong": CaseStatus.FAILED, "test_m": CaseStatus.PASSED,
                      "test_sandbox_has_no_network": CaseStatus.PASSED, "test_needs_a_service": CaseStatus.BLOCKED,
                      "test_source_is_a_private_copy": CaseStatus.PASSED}, result
    assert result.status is StepStatus.FAILED
    [finding] = result.findings
    assert (finding.file, finding.kind.value, finding.cvss) == ("tests/test_app.py", "functional", None)
    assert finding.line == 7
    assert {case.category for case in result.cases} == {"unit", "integration"}
    stored = "".join(path.read_text("utf-8") for path in (ctx.run_dir / "evidence").rglob("*.txt"))
    assert "test_wrong" in stored and fake not in stored and fake not in result.model_dump_json()


@docker
def test_import_error_is_an_error(project):
    ctx = project({"tests/test_ok.py": "def test_ok(): pass\n", "tests/test_bad.py": "import nope\ndef test_x(): pass\n"})
    result, _ = approve(ctx, func_existing)
    assert result.status is StepStatus.ERROR and "nope" in result.reason
    assert CaseStatus.PASSED in {case.status for case in result.cases} and not result.findings


@docker
@pytest.mark.parametrize(("body", "status", "words"), [
    ("def test_a(self): pass\n    def test_b(self): self.assertEqual(1, 2)", StepStatus.FAILED, ""),
    ("def test_a(self): pass", StepStatus.PASSED, ""),
    ("@unittest.skip('later')\n    def test_a(self): pass", StepStatus.ERROR, "skipped"),
    ("value = 1", StepStatus.ERROR, "no tests"),
    ("import missing_module", StepStatus.ERROR, "missing_module"),
])
def test_unittest_needs_no_install(project, body, status, words):
    ctx = project({"tests/test_u.py": f"import unittest\nclass T(unittest.TestCase):\n    {body}\n"})
    result = func_existing.run(ctx)  # raises if it wrongly asks to install something
    assert result.status is status and words in result.reason, result
    assert len(result.findings) == (status is StepStatus.FAILED)


@docker
def test_node_suite(project):
    source = ("const {test} = require('node:test'); const assert = require('assert'); const net = require('net');\n"
              "test('adds', () => assert.equal(2, 2));\ntest('is wrong', () => assert.equal(1, 2));\n"
              "test('no network', () => new Promise((ok, no) => net.connect(443, '1.1.1.1')\n"
              "  .on('error', ok).on('connect', () => no(new Error('reached the internet')))));\n")
    ctx = project({"package.json": '{"name": "n", "scripts": {"test": "node --test"}}',
                   "test/a.test.js": source})
    result = func_existing.run(ctx)
    status = {case.title: case.status.value for case in result.cases}
    assert status == {"adds": "passed", "is wrong": "failed", "no network": "passed"}, result
    assert result.status is StepStatus.FAILED
    assert (result.findings[0].file, result.findings[0].line) == ("test/a.test.js", 3)


@docker
@pytest.mark.parametrize(("source", "words"), [
    ("require('nope')", "Cannot find module 'nope'"), ("console.log('no tests here')", "no tests were collected")])
def test_node_files_without_results_are_errors(project, source, words):
    ctx = project({"package.json": '{"scripts": {"test": "node --test"}}', "a.test.js": source})
    result = func_existing.run(ctx)
    assert result.status is StepStatus.ERROR and words in result.reason, result


@docker
def test_refused_install_blocks_the_step(project):
    ctx = project({"test_a.py": "def test_a(): pass\n"})
    with pytest.raises(ApprovalRequired) as pause:
        func_existing.run(ctx)
    assert ctx.store.answer_approval(ctx.scan_id, pause.value.decision.request_digest, False)
    with pytest.raises(Denied):
        func_existing.run(ctx)


# --- command-line programs -------------------------------------------------------------------------

GOOD_CLI = """
import argparse
parser = argparse.ArgumentParser(prog="good")
parser.add_argument("--version", action="version", version="good 1.0")
parser.add_argument("name", nargs="?", default="world")
def main():
    print("hello", len(parser.parse_args().name))
"""
BAD_CLI = """
import sys, time
def main():
    if "--help" in sys.argv:
        sys.exit(3)
    if len(sys.argv) == 1:
        time.sleep(60)
    if sys.argv[1].startswith("A"):
        raise ValueError("too long")
    print("fine")
"""


def scripts(name, module):
    return f'[project]\nname = "{name}"\nversion = "1"\n[project.scripts]\n{name} = "{module}:main"\n'


def outcomes(result):
    return {case.title.split(": ", 1)[1]: case.status.value for case in result.cases}


def test_cli_detection(make_ctx):
    ctx = make_ctx({"a/pyproject.toml": scripts("good", "good.cli"), "a/src/good/cli.py": GOOD_CLI,
                    "b/tool.py": "import argparse\nif __name__ == '__main__':\n    pass\n",
                    "c/package.json": '{"name": "@x/n", "bin": "./n.js"}', "c/n.js": "",
                    "d/package.json": '{"bin": {"built": "dist/x.js", "evil": "../../x.js"}}'})
    commands, gaps = cli_behaviour.find_commands(ctx, runners.walk(ctx.target)[0])
    assert [(c.name, c.root, c.file) for c in commands] == [
        ("good", "a", "a/src/good/cli.py"), ("n", "c", "c/n.js"), ("python b/tool.py", ".", "b/tool.py")]
    assert len(gaps) == 2 and all("does not exist" in gap for gap in gaps)
    assert cli_behaviour.run(make_ctx({}, target=ctx.target / "c" / "none")).status is StepStatus.SKIPPED


@docker
def test_good_and_bad_python_cli(project, tmp_path):
    (tmp_path / "bad").mkdir()
    good = cli_behaviour.run(project({"pyproject.toml": scripts("good", "good"), "good.py": GOOD_CLI}))
    assert good.status is StepStatus.PASSED and set(outcomes(good).values()) == {"passed"}, good
    bad = cli_behaviour.run(project({"pyproject.toml": scripts("bad", "bad"), "bad.py": BAD_CLI},
                                    target=tmp_path / "bad"))
    assert bad.status is StepStatus.FAILED
    assert {finding.rule_id for finding in bad.findings} == {"cli-help", "cli-empty", "cli-unknown", "cli-long"}, bad
    text = " ".join(finding.title for finding in bad.findings)
    assert "code 3" in text and "does not finish" in text and "ValueError: too long" in text
    assert outcomes(bad)["A Unicode argument is handled"] == "passed"


@docker
def test_node_cli(project):
    source = "const {parseArgs} = require('util');\nparseArgs({options: {help: {type: 'boolean'}}});\nconsole.log('ok');\n"
    result = cli_behaviour.run(project({"package.json": '{"name": "n", "bin": "n.js"}', "n.js": source}))
    assert result.status is StepStatus.FAILED
    assert outcomes(result)["--help explains the program"] == "passed"
    assert outcomes(result)["An unknown flag is rejected"] == "failed"  # an uncaught exception, not a message


@docker
def test_cli_that_cannot_start_is_an_error(project):
    result = cli_behaviour.run(project({"pyproject.toml": scripts("x", "x"), "x.py": "import missing_module\n"}))
    assert result.status is StepStatus.ERROR and "missing_module" in result.reason and not result.findings


# --- performance -----------------------------------------------------------------------------------

SERVER = """
import threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
active, kept, lock, count = [0], [], threading.Lock(), [0]
class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        code = 200
        count[0] += 1
        if self.path == "/private":
            code = 401
        elif self.path == "/fragile":
            active[0] += 1
            time.sleep(0.05)
            code = 500 if active[0] > 2 else 200
            active[0] -= 1
        elif self.path == "/leaky":
            kept.append(bytearray(b"x" * 3_000_000))
            time.sleep(count[0] * 0.01)
        body = b"ok"
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        if self.path not in ("/", "/private", "/fragile", "/leaky"):
            print("UNEXPECTED", self.path, flush=True)
    def log_message(self, *args):
        print("HIT", self.path, flush=True)
# The default queue of 5 drops connections at the concurrency used here, and each then waits a second to retry.
ThreadingHTTPServer.request_queue_size = 128
ThreadingHTTPServer(("", 8000), Handler).serve_forever()
"""


def serve(ctx, paths):
    """Start the target's own server the way env.provision does, and describe it to the step."""
    box = Sandbox(ctx.gateway, "environment")
    box.ensure_image(runners.PYTHON_IMAGE)
    box.ensure_network()
    started = box.run("app", runners.PYTHON_IMAGE, ["python", "/src/server.py"], "Start the test server",
                      network="app", alias="app", detach=True, mounts=[(ctx.target, "/src", True)])
    assert started.exit_code == 0
    ctx.save("app_runtime", AppRuntime(network=box.network, containers=[box.name("app")], health_path="/",
                                       base_url="http://app:8000"))
    ctx.save("manifest", Manifest(target="x", app_types=["api"], endpoints=[
        Endpoint(method="GET", path=path, file="server.py") for path in paths]))
    time.sleep(1.5)
    return box


def test_performance_needs_a_running_application(make_ctx):
    ctx = make_ctx({"a.py": ""})
    assert perf_load.run(ctx).status is StepStatus.SKIPPED
    ctx.save("manifest", Manifest(target="x", app_types=["web"]))
    assert perf_load.run(ctx).status is StepStatus.BLOCKED


def test_load_test_is_never_run_without_approval(make_ctx):
    ctx = make_ctx({"a.py": ""}, config=Config(scan=ScanConfig(mode="deep")))
    ctx.save("app_runtime", AppRuntime(network=ctx.gateway.network, base_url="http://app:8000"))
    with pytest.raises(ApprovalRequired) as pause:
        perf_load.run(ctx)
    assert pause.value.decision.action.value == "load_test"
    assert "at most 500 GET requests" in pause.value.summary and "at most 20 at the same time" in pause.value.summary
    assert "200 of these requests are an endurance run" in pause.value.summary
    assert "300 more seconds" in pause.value.summary


@docker
def test_healthy_server_within_limits(project, monkeypatch):
    monkeypatch.setattr(perf_load, "ENDURANCE_SECONDS", 15)
    limits = SandboxConfig(max_load_requests=120, max_load_concurrency=8)
    ctx = project({"server.py": SERVER}, config=Config(scan=ScanConfig(mode="deep"), sandbox=limits))
    box = serve(ctx, ["/", "/private", "/items/{id}", "/logout"])
    result, asked = approve(ctx, perf_load)
    assert result.status is StepStatus.PASSED and len(asked) == 1, result
    hits = [line for line in box.logs("app", 1000).splitlines() if line.startswith("HIT")]
    assert len(hits) == result.metrics["requests_sent"] <= 120
    assert set(hits) == {"HIT /", "HIT /private"} and any("/private" in gap for gap in result.coverage_gaps)
    assert [stage["concurrency"] for stage in result.metrics["stages"]] == [2, 4, 8]
    assert result.metrics["endurance"]["seconds"] > 10
    assert {item["when"] for item in result.metrics["resources"]} >= {"before", "after", "endurance"}
    assert any("not production" in gap for gap in result.coverage_gaps)


@docker
def test_server_that_fails_under_load(project):
    ctx = project({"server.py": SERVER})
    serve(ctx, ["/fragile"])
    result, _ = approve(ctx, perf_load)
    assert result.status is StepStatus.FAILED
    [finding] = [item for item in result.findings if item.rule_id == "errors-under-load"]
    assert finding.kind.value == "nonfunctional" and "Threshold" in finding.impact
    assert result.metrics["baseline"]["errors"] == 0


@docker
def test_endurance_finds_a_leak_and_drift(project, monkeypatch):
    monkeypatch.setattr(perf_load, "ENDURANCE_SECONDS", 45)
    limits = SandboxConfig(max_load_requests=100, max_load_concurrency=2)
    ctx = project({"server.py": SERVER}, config=Config(scan=ScanConfig(mode="deep"), sandbox=limits))
    serve(ctx, ["/leaky"])
    result, _ = approve(ctx, perf_load)
    rules = {finding.rule_id for finding in result.findings}
    assert result.status is StepStatus.FAILED and "memory-leak:-app" in rules, result


# --- desktop applications --------------------------------------------------------------------------

def test_electron_settings(make_ctx):
    main = ("const {BrowserWindow} = require('electron');\n"
            "// nodeIntegration: true in a comment is not a finding\n"
            "const a = new BrowserWindow({webPreferences: {nodeIntegration: true, contextIsolation: false}});\n"
            "a.loadURL('http://example.com/app'); a.loadURL('http://localhost:3000');\n")
    ctx = make_ctx({"package.json": '{"devDependencies": {"electron": "^30.0.0"}}', "main.js": main})
    result = desktop_smoke.run(ctx)
    assert result.status is StepStatus.FAILED
    assert {(f.rule_id, f.line) for f in result.findings} == {
        ("electron-node-integration", 3), ("electron-context-isolation", 3), ("electron-plain-http", 4)}
    assert any("not started" in gap for gap in result.coverage_gaps)


@pytest.mark.parametrize(("version", "expected"), [
    ("^30.0.0", set()), ("11.2.0", {"electron-context-isolation", "electron-sandbox"}), ("latest", set())])
def test_electron_defaults_depend_on_the_version(make_ctx, version, expected):
    ctx = make_ctx({"package.json": '{"devDependencies": {"electron": "VERSION"}}'.replace("VERSION", version),
                    "main.js": "const {BrowserWindow} = require('electron');\nnew BrowserWindow({width: 5});\n"})
    result = desktop_smoke.run(ctx)
    assert {finding.rule_id for finding in result.findings} == expected
    assert result.status is (StepStatus.FAILED if expected else StepStatus.COMPLETED), "reading is not a pass"


@pytest.mark.parametrize(("files", "status"), [
    ({"app.py": "print(1)\n"}, StepStatus.SKIPPED),
    ({"src-tauri/tauri.conf.json": "{}"}, StepStatus.UNSUPPORTED),
    ({"a.csproj": "<Project><UseWPF>true</UseWPF></Project>"}, StepStatus.UNSUPPORTED),
    ({"ui.py": "import tkinter\n"}, StepStatus.UNSUPPORTED)])
def test_desktop_that_cannot_run_is_not_a_pass(make_ctx, files, status):
    result = desktop_smoke.run(make_ctx(files))
    assert result.status is status and result.reason


TK = "import tkinter as tk\nroot = tk.Tk()\nroot.title('Demo window')\ntk.Label(root, text='hi', padx=90, pady=50).pack()\n"


@docker
def test_tkinter_program(project, tmp_path):
    """The environment agent, which may build images, builds it here, because the desktop agent may not yet."""
    (tmp_path / "broken").mkdir()
    allowed = Config(security=SecurityConfig(pre_approved=[Action.BUILD_IMAGE]))
    good = project({"main.py": TK + "root.mainloop()\n"}, config=allowed)
    broken = project({"main.py": TK + "raise RuntimeError('no settings file')\nroot.mainloop()\n"}, config=allowed,
                     target=tmp_path / "broken")
    for ctx in (good, broken):
        desktop_smoke.build_image(ctx, "environment", "Tkinter", runners.python_dependencies(ctx.target, ".", []))
    result = desktop_smoke.run(good)
    assert result.status is StepStatus.PASSED and "Demo window" in result.cases[0].detail, result
    [picture] = [item for item in result.cases[0].evidence if item.kind == "screenshot"]
    assert (good.run_dir / picture.artifact).read_bytes().startswith(b"\x89PNG")
    result = desktop_smoke.run(broken)
    assert result.status is StepStatus.FAILED and "no settings file" in result.findings[0].impact, result


def test_desktop_image_is_never_built_without_permission(make_ctx):
    ctx = make_ctx({"main.py": TK + "root.mainloop()\n"})
    with pytest.raises((Denied, ApprovalRequired)):
        desktop_smoke.run(ctx)


# --- compiled ecosystems and Ruby ------------------------------------------------------------------

POM = """<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>
<groupId>demo</groupId><artifactId>demo</artifactId><version>1</version>
<properties><maven.compiler.release>21</maven.compiler.release>
<project.build.sourceEncoding>UTF-8</project.build.sourceEncoding></properties>
<dependencies><dependency><groupId>org.junit.jupiter</groupId><artifactId>junit-jupiter</artifactId>
<version>5.11.4</version><scope>test</scope></dependency></dependencies>
<build><plugins><plugin><artifactId>maven-surefire-plugin</artifactId><version>3.5.2</version></plugin></plugins></build>
</project>"""
JAVA_TEST = """package demo;
import org.junit.jupiter.api.*;
import java.net.*;
class CalcTest {
  @Test void adds() { Assertions.assertEquals(2, Calc.add(1, 1)); }
  @Test void wrong() {
    Assertions.assertEquals(3, Calc.add(1, 1));
  }
  @Test void offline() {
    Assertions.assertThrows(Exception.class, () -> new Socket().connect(new InetSocketAddress("1.1.1.1", 443), 3000));
  }
}
"""
JAVA = {"src/main/java/demo/Calc.java": "package demo;\nclass Calc { static int add(int a, int b) { return a + b; } }\n",
        "src/test/java/demo/CalcTest.java": JAVA_TEST}
RUST_TESTS = """
pub fn add(a: i32, b: i32) -> i32 { a + b }
#[cfg(test)]
mod tests {
    #[test]
    fn adds() { assert_eq!(super::add(1, 1), 2); }
    #[test]
    fn wrong() {
        assert_eq!(super::add(1, 1), 3);
    }
    #[test]
    fn offline() {
        let address = "1.1.1.1:443".parse().unwrap();
        assert!(std::net::TcpStream::connect_timeout(&address, std::time::Duration::from_secs(3)).is_err());
    }
}
"""
GO_TEST = """package calc
import ("net"; "testing"; "time"; "github.com/google/uuid")
func TestAdds(t *testing.T) { if Add(1, 1) != 2 || uuid.NewString() == "" { t.Fatal("bad sum") } }
func TestTable(t *testing.T) {
  t.Run("fine", func(t *testing.T) {})
  t.Run("wrong", func(t *testing.T) {
    t.Errorf("got %d", Add(1, 1))
  })
}
func TestOffline(t *testing.T) {
  if _, err := net.DialTimeout("tcp", "1.1.1.1:443", 3*time.Second); err == nil { t.Fatal("reached the internet") }
}
"""
RSPEC = """require "socket"
RSpec.describe "calc" do
  it("adds") { expect(1 + 1).to eq 2 }
  it "is wrong" do
    expect(1 + 1).to eq 3
  end
  it("is offline") { expect { Socket.tcp("1.1.1.1", 443, connect_timeout: 3) }.to raise_error(SystemCallError) }
end
"""
MINITEST = """require "minitest"
class CalcTest < Minitest::Test
  def test_adds = assert_equal(2, 1 + 1)
  def test_wrong
    assert_equal 3, 1 + 1
  end
end
"""
XUNIT = """using System; using System.Net.Sockets; using Xunit;
public class CalcTest {
  [Fact] public void Adds() { Assert.Equal(2, 1 + 1); }
  [Fact] public void Wrong() {
    Assert.Equal(3, 1 + 1);
  }
  [Fact] public void Offline() { Assert.ThrowsAny<Exception>(() => new TcpClient("1.1.1.1", 443)); }
}
"""
CSPROJ = """<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net9.0</TargetFramework></PropertyGroup><ItemGroup>
<PackageReference Include="Microsoft.NET.Test.Sdk" Version="17.12.0" /><PackageReference Include="xunit" Version="2.9.2" />
<PackageReference Include="xunit.runner.visualstudio" Version="2.8.2" /></ItemGroup></Project>"""
GO_MOD = "module example.com/demo\n\ngo 1.22\n\nrequire github.com/google/uuid v1.6.0\n"
GO_SUM = ("github.com/google/uuid v1.6.0 h1:NIvaJDMOsjHA8n1jAhLSgzrAzy1Hgr+hNrb57e+94F0=\n"
          "github.com/google/uuid v1.6.0/go.mod h1:TIyPZe4MgqvfeYDBFedMoGGpEw/LqOeaOT+nhxU+yHo=\n")
# files of a project with one passing, one failing and (mostly) one no-network test; file and line of the failure
ECOSYSTEMS = {
    "go": ({"go.mod": GO_MOD, "go.sum": GO_SUM, "calc/calc.go": "package calc\nfunc Add(a, b int) int { return a + b }\n",
            "calc/calc_test.go": GO_TEST}, "calc/calc_test.go", 7, 4),
    "rust": ({"Cargo.toml": '[package]\nname = "demo"\nversion = "0.1.0"\nedition = "2021"\n[dependencies]\nitoa = "1"\n',
              "src/lib.rs": RUST_TESTS, "tests/api.rs": "#[test]\nfn api() { assert_eq!(demo::add(1, 2), 3); }\n"},
             "src/lib.rs", 9, 4),
    "maven": ({"pom.xml": POM, "target/surefire-reports/TEST-old.xml": "<testsuite><testcase name='stale'/></testsuite>",
               **JAVA}, "src/test/java/demo/CalcTest.java", 7, 3),
    "gradle": ({"settings.gradle": "rootProject.name = 'demo'\n",
                "build.gradle": "plugins { id 'java' }\nrepositories { mavenCentral() }\ndependencies {\n"
                                "  testImplementation 'org.junit.jupiter:junit-jupiter:5.11.4'\n"
                                "  testRuntimeOnly 'org.junit.platform:junit-platform-launcher'\n}\n"
                                "test { useJUnitPlatform() }\n", **JAVA}, "src/test/java/demo/CalcTest.java", 7, 3),
    "rspec": ({"Gemfile": "source 'https://rubygems.org'\ngem 'rspec'\n", "spec/calc_spec.rb": RSPEC},
              "spec/calc_spec.rb", 4, 3),
    "minitest": ({"test/calc_test.rb": MINITEST}, "test/calc_test.rb", 4, 2),
    "dotnet": ({"Calc.Tests/Calc.Tests.csproj": CSPROJ, "Calc.Tests/CalcTest.cs": XUNIT},
               "Calc.Tests/CalcTest.cs", 5, 3),
}


@docker
@pytest.mark.parametrize("name", ECOSYSTEMS)
def test_other_ecosystems(project, name):
    files, file, line, total = ECOSYSTEMS[name]
    ctx = project(files)
    result, asked = approve(ctx, func_existing)
    assert result.status is StepStatus.FAILED, result
    assert len(result.cases) == total and len(result.findings) == 1, result
    assert (result.findings[0].file, result.findings[0].line) == (file, line), result
    assert sum(case.status is CaseStatus.PASSED for case in result.cases) == total - 1
    assert {pause.decision.action.value for pause in asked} <= {"pull_image", "install_dependencies"}


BROKEN = {
    "go": {"go.mod": "module example.com/x\n\ngo 1.22\n", "x_test.go": "package x\nfunc TestA(t *testing.T) {}\n"},
    "rust": {"Cargo.toml": '[package]\nname = "x"\nversion = "0.1.0"\n', "src/lib.rs": "#[test]\nfn a() { nope(); }\n"},
    "minitest": {"test/a_test.rb": "require 'missing_library'\n"},
    "maven": {**ECOSYSTEMS["maven"][0], "src/main/java/demo/Calc.java": "class Calc { nope }\n"},
    "gradle": {**ECOSYSTEMS["gradle"][0], "src/main/java/demo/Calc.java": "class Calc { nope }\n"},
    "dotnet": {**ECOSYSTEMS["dotnet"][0], "Calc.Tests/CalcTest.cs": "class Broken { nope }\n"},
}


@docker
@pytest.mark.parametrize("name", BROKEN)
def test_a_broken_build_is_an_error(project, name):
    ctx = project(BROKEN[name], config=Config(security=SecurityConfig(pre_approved=[Action.PULL_IMAGE])))
    result, asked = approve(ctx, func_existing)
    assert len(asked) == (name in {"maven", "gradle", "dotnet"}), "only a needed download may be asked for"
    assert result.status is StepStatus.ERROR and result.reason and not result.findings, result


def test_networked_container_sees_manifests_only(make_ctx):
    ctx = make_ctx({**ECOSYSTEMS["rust"][0], "gradle.properties": "version=1\nnexusPassword=x\n", "build.gradle": "",
                    "src/test/java/ATest.java": "class ATest {}\n"})
    files = runners.walk(ctx.target)[0]
    suites, _ = toolchains.find(ctx.target, files)
    staged = {suite.runner: toolchains.dependencies(ctx.target, suite, files).files for suite in suites}
    assert staged["cargo"]["src/lib.rs"] == "" and staged["cargo"]["Cargo.toml"]
    assert staged["gradle"]["gradle.properties"] == "version=1\n"
    assert "src/test/java/ATest.java" not in staged["gradle"]


@pytest.mark.parametrize(("name", "words"), [("gradle", "Gradle build scripts"), ("rspec", "Gemfile"),
                                             ("maven", "plugins"), ("dotnet", "MSBuild"), ("go", "")])
def test_approval_says_when_project_build_code_runs_online(make_ctx, monkeypatch, name, words):
    monkeypatch.setattr(Sandbox, "ensure_image", lambda self, image: None)
    monkeypatch.setattr(Sandbox, "docker", record := Recorder())
    with pytest.raises(ApprovalRequired):
        func_existing.run(make_ctx(ECOSYSTEMS[name][0]))
    [purpose] = record.downloads
    assert words in purpose and ("with internet access" in purpose) == bool(words)


class Recorder:
    """Stands in for docker: remembers the purpose of a networked run, which is what the user is asked to approve."""

    def __init__(self):
        self.downloads = []

    def __call__(self, args, purpose, *_):
        if args[0] == "run":
            self.downloads.append(purpose)
            raise ApprovalRequired(None, purpose)
