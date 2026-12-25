"""Django, code coverage, Playwright suites and subcommands of command-line programs."""

import json
import time

import pytest
from shrike_tests import cli_behaviour, func_existing, playwright_suites, runners, suite_coverage, toolchains
from shrike_tests.runners import ReportError, Suite

from shrike.config import Config, SecurityConfig
from shrike.contracts import Action, AppRuntime, CaseStatus, Confidence, Manifest, StepStatus
from shrike.sandbox import Sandbox, cleanup

docker = pytest.mark.docker
APPROVED = Config(security=SecurityConfig(pre_approved=[Action.INSTALL_DEPENDENCIES]))


@pytest.fixture
def project(make_ctx):
    made = []

    def factory(files, **kwargs):
        made.append(make_ctx(files, config=APPROVED, **kwargs))
        return made[-1]

    yield factory
    for ctx in made:
        cleanup(ctx.gateway)


def statuses(result):
    return {case.title: case.status.value for case in result.cases if case.category != "coverage"}


def find_python(ctx):
    return [(s.runner, s.root, s.home) for s in runners.python_suites(ctx.target, runners.walk(ctx.target)[0])]


# --- Django ----------------------------------------------------------------------------------------

SETTINGS = """SECRET_KEY = "x"
INSTALLED_APPS = ["django.contrib.contenttypes", "django.contrib.auth", "shop"]
DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": "db.sqlite3"}}
ROOT_URLCONF = "site_settings"
urlpatterns = []
"""
MANAGE = """import os, sys
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "site_settings")
from django.core.management import execute_from_command_line
execute_from_command_line(sys.argv)
"""
DJANGO = {
    "requirements.txt": "django>=5,<6\n", "site/manage.py": MANAGE, "site/site_settings.py": SETTINGS,
    "site/shop/__init__.py": "", "site/shop/prices.py": "def total(items):\n    if not items:\n        return 0\n"
                                                        "    return sum(items)\n",
    "site/shop/tests.py": "from django.contrib.auth.models import User\nfrom django.test import TestCase\n"
                          "from shop.prices import total\n\nclass ShopTest(TestCase):\n"
                          "    def test_total(self):\n        self.assertEqual(total([1, 2]), 3)\n"
                          "    def test_database(self):\n        User.objects.create(username='a')\n"
                          "        self.assertEqual(User.objects.count(), 1)\n"
                          "    def test_wrong(self):\n        self.assertEqual(total([1]), 2)\n"}


def test_django_is_detected_where_manage_py_is(make_ctx, tmp_path):
    assert find_python(make_ctx(DJANGO)) == [("django", "site", ".")]
    (tmp_path / "b").mkdir()
    with_plugin = {**DJANGO, "pytest.ini": "[pytest]\n", "requirements.txt": "django\npytest-django\n"}
    assert find_python(make_ctx(with_plugin, target=tmp_path / "b")) == [("pytest", ".", ".")]
    (tmp_path / "c").mkdir()
    without = {**DJANGO, "pytest.ini": "[pytest]\n"}
    assert find_python(make_ctx(without, target=tmp_path / "c")) == [("django", "site", ".")]


@docker
def test_django_suite(project):
    result = func_existing.run(project(DJANGO))
    assert result.status is StepStatus.FAILED, result
    assert {title.rsplit(" ", 1)[-1]: status for title, status in statuses(result).items()} == {
        "test_total": "passed", "test_database": "passed", "test_wrong": "failed"}
    assert (result.findings[0].file, result.findings[0].line) == ("site/shop/tests.py", 11)
    [case] = [case for case in result.cases if case.category == "coverage"]
    assert case.status is CaseStatus.PARTIAL and "coverage.py" in case.detail
    assert 0 < float(result.metrics["code_coverage"]["django in site"].rstrip("%")) < 100


@docker
@pytest.mark.parametrize(("change", "status", "words"), [
    ({"site/shop/tests.py": "from django.test import TestCase\nimport nope\n"}, StepStatus.ERROR, "nope"),
    ({"site/site_settings.py": SETTINGS.replace(
        '"django.db.backends.sqlite3", "NAME": "db.sqlite3"',
        '"django.db.backends.postgresql", "NAME": "a", "HOST": "db"'),
      "requirements.txt": "django>=5,<6\npsycopg[binary]\n"}, StepStatus.BLOCKED, "database")])
def test_django_that_cannot_run(project, change, status, words):
    result = func_existing.run(project({**DJANGO, **change}))
    assert result.status is status and words in result.reason and not result.findings, result


# --- code coverage ---------------------------------------------------------------------------------

def test_coverage_tool_never_causes_an_install(make_ctx):
    ctx = make_ctx({"test_a.py": "import unittest\nclass T(unittest.TestCase): pass\n"})
    deps = runners.suite_dependencies(ctx.target, ".", ["test_a.py"], "unittest")
    assert not deps.needed
    reason = suite_coverage.plan_for(ctx.target, Suite("python", "unittest", ".", ["test_a.py"]), deps)
    assert "would have to be downloaded" in reason
    assert "coverage" in runners.suite_dependencies(ctx.target, ".", [], "pytest").names


@pytest.mark.parametrize(("files", "expected"), [
    ({}, ["run", "--rcfile=/shrike/coverage.ini", "-m"]), ({".coveragerc": "[run]\n"}, ["run", "-m", "pytest"]),
    ({"pytest.ini": "[pytest]\naddopts = --cov=app\n"}, ["pytest", "-p", "no:cacheprovider"])])
def test_the_projects_own_coverage_settings_win(make_ctx, files, expected):
    ctx = make_ctx({"a.py": "", **files})
    deps = runners.suite_dependencies(ctx.target, ".", [], "pytest")
    plan = suite_coverage.plan_for(ctx.target, Suite("python", "pytest", ".", []), deps)
    command = plan.command[plan.command.index(expected[0]):]
    assert command[:3] == expected and not any("/out/" in part for part in plan.command)


@pytest.mark.parametrize(("runner", "packages", "script", "tool"), [
    ("jest", ["jest"], "jest", "jest"), ("vitest", ["vitest"], "vitest", ""), ("mocha", ["mocha"], "mocha", ""),
    ("vitest", ["vitest", "@vitest/coverage-v8"], "vitest", "vitest"), ("mocha", ["mocha", "c8"], "mocha", "c8"),
    ("mocha", ["mocha", "nyc"], "nyc mocha", "nyc"), ("npm", [], "ava", ""), ("node:test", [], "node --test", "Node's")])
def test_node_coverage_uses_what_the_project_has(make_ctx, runner, packages, script, tool):
    ctx = make_ctx({"package.json": json.dumps({"scripts": {"test": script}})})
    deps = runners.Dependencies("node", ".", names=packages)
    plan = suite_coverage.plan_for(ctx.target, Suite("node", runner, ".", [], script=True), deps)
    assert isinstance(plan, str) if not tool else plan.tool.startswith(tool)


@pytest.mark.parametrize("item", [{"covered": 5, "total": 4}, {"covered": -1, "total": 4}, {"covered": "1", "total": 4},
                                  {"covered": True, "total": 4}, {}])
def test_impossible_coverage_is_refused(item):
    with pytest.raises((ValueError, KeyError)):
        suite_coverage._summary(json.dumps({"/a.js": {"lines": item}}))


@docker
def test_node_coverage_is_measured_and_never_judged(project):
    result = func_existing.run(project({
        "package.json": '{"scripts": {"test": "node --test"}}',
        "lib.js": "exports.used = () => 1;\nexports.unused = () => {\n  return 2;\n};\n",
        "test/a.test.js": "const {test} = require('node:test');\ntest('a', () => require('../lib.js').used());\n"}))
    assert result.status is StepStatus.PASSED and result.metrics["code_coverage"] == {"node:test in .": "75.0%"}, result
    assert "node:test in . 75.0%" in result.summary and result.metrics["cases_passed"] == 1


@docker
def test_jest_coverage_ignores_the_projects_limit(project):
    package = {"scripts": {"test": "jest"}, "devDependencies": {"jest": "^29"},
               "jest": {"coverageThreshold": {"global": {"lines": 100}}}}
    result = func_existing.run(project({
        "package.json": json.dumps(package), "lib.js": "exports.a = () => 1;\nexports.b = () => {\n  return 2;\n};\n",
        "a.test.js": "test('a', () => expect(require('./lib.js').a()).toBe(1));\n"}))
    assert result.status is StepStatus.PASSED and result.metrics["code_coverage"]["jest in ."].endswith("%"), result


@docker
@pytest.mark.parametrize(("packages", "script"), [
    ({"vitest": "^3", "@vitest/coverage-v8": "^3"}, "vitest"), ({"mocha": "^11", "c8": "^10"}, "mocha *.test.js"),
    ({"mocha": "^11", "nyc": "^17"}, "nyc mocha *.test.js")])
def test_vitest_and_mocha_coverage(project, packages, script):
    result = func_existing.run(project({
        "package.json": json.dumps({"scripts": {"test": script}, "devDependencies": packages}),
        "lib.js": "exports.a = () => 1;\nexports.b = () => {\n  return 2;\n};\n",
        "a.test.js": ("import { test } from 'vitest';\nimport lib from './lib.js';\n" if script == "vitest" else
                      "const lib = require('./lib.js'); const test = it;\n") + "test('a', () => { lib.a(); });\n"}))
    [percent] = result.metrics["code_coverage"].values()
    assert result.status is StepStatus.PASSED and 0 < float(percent.rstrip("%")) < 100, result


@docker
def test_pytest_coverage_with_the_projects_plugin(project):
    result = func_existing.run(project({
        "app.py": "def a():\n    return 1\ndef b():\n    return 2\n", "requirements-dev.txt": "pytest\npytest-cov\n",
        "pytest.ini": "[pytest]\naddopts = --cov=app\n", ".coveragerc": "[report]\nfail_under = 99\n",
        "test_app.py": "import app\ndef test_a(): assert app.a() == 1\n"}))
    # The project itself demands 99%, and its own run fails because of it. That is its verdict, not Shrike's.
    assert result.status is StepStatus.ERROR and "coverage threshold" in result.reason, result


# --- Playwright ------------------------------------------------------------------------------------

SERVER = """
from http.server import BaseHTTPRequestHandler, HTTPServer
class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(b"<title>Demo shop</title><h1>Hello</h1><p id=host>" + self.headers["Host"].encode() + b"</p>")
    def log_message(self, *args): pass
HTTPServer(("", 8000), Handler).serve_forever()
"""
CONFIG = """import { defineConfig, devices } from '@playwright/test';
export default defineConfig({
  testDir: './e2e', use: { baseURL: 'http://localhost:4173', trace: 'on' }, retries: 1, timeout: 8000,
  webServer: { command: 'exit 1', url: 'http://localhost:4173' },
  projects: [{ name: 'chrome', use: { ...devices['Desktop Chrome'] } }, { name: 'firefox', use: { ...devices['Desktop Firefox'] } }],
});
"""
SPEC = """import { test, expect } from '@playwright/test';
test.describe('home', () => {
  test('has a title', async ({ page }) => {
    await page.goto('/');
    await expect(page).toHaveTitle('Demo shop');
    await expect(page.locator('#host')).toHaveText('localhost:4173');
  });
  test('has the wrong heading', async ({ page }) => {
    await page.goto('http://localhost:4173/');
    await expect(page.locator('h1')).toHaveText('Goodbye', { timeout: 500 });
  });
  test('looks the same', async ({ page }) => { await page.goto('/'); await expect(page).toHaveScreenshot(); });
  test('has no internet', async ({ page }) => { await page.goto('https://example.com/'); });
  test.skip('later', () => {});
});
"""
PLAYWRIGHT = {"package.json": '{"type": "module", "scripts": {"test:e2e": "playwright test"}, '
                              '"devDependencies": {"@playwright/test": "1.48.0"}}',
              "playwright.config.ts": CONFIG, "e2e/home.spec.ts": SPEC}


def serve(ctx):
    box = Sandbox(ctx.gateway, "environment")
    box.ensure_image(runners.PYTHON_IMAGE)
    box.ensure_network()
    box.run("app", runners.PYTHON_IMAGE, ["python", "-c", SERVER], "Start the test server", network="app", alias="app",
            detach=True)
    ctx.save("app_runtime", AppRuntime(network=box.network, containers=[box.name("app")], base_url="http://app:8000"))
    time.sleep(1)


def test_playwright_suites_are_found_and_kept_apart(make_ctx):
    ctx = make_ctx({**PLAYWRIGHT, "a.test.js": "require('node:test')", "cypress.config.js": "",
                    "playwright-ct.config.ts": ""})
    files = runners.walk(ctx.target)[0]
    [suite], gaps = playwright_suites.find(ctx.target, files)
    assert (suite.runner, suite.root, suite.files) == ("playwright", ".", ["e2e/home.spec.ts"])
    assert len(gaps) == 1 and "component" in gaps[0]
    [node], gaps = runners.node_suites(ctx.target, files)
    assert (node.runner, node.files) == ("node:test", ["a.test.js"]) and "Cypress" in gaps[0]


def test_playwright_without_the_application_is_blocked(make_ctx):
    ctx = make_ctx(PLAYWRIGHT, options={"target_url": "https://example.com"})
    result = func_existing.run(ctx)  # raises if it asks for an install first
    assert result.status is StepStatus.BLOCKED and "running application" in result.reason and not result.cases
    ctx.save("app_runtime", AppRuntime(network="another-network", base_url="http://app:8000"))
    assert func_existing.run(ctx).status is StepStatus.BLOCKED


@pytest.mark.parametrize("text", ["[]", "{}", '{"suites": [{"specs": [{"title": "a"}]}]}', "x"])
def test_unreadable_playwright_reports(text):
    with pytest.raises(ReportError):
        playwright_suites.parse(text)


@docker
def test_playwright_suite(project):
    ctx = project(PLAYWRIGHT)
    serve(ctx)
    result = func_existing.run(ctx)
    assert statuses(result) == {
        "home.spec.ts home › has a title [chrome]": "passed",
        "home.spec.ts home › has the wrong heading [chrome]": "failed",
        "home.spec.ts home › looks the same [chrome]": "blocked",
        "home.spec.ts home › has no internet [chrome]": "blocked",
        "home.spec.ts home › later [chrome]": "skipped"}, result
    [finding] = result.findings
    assert (finding.file, finding.line, finding.confidence) == ("e2e/home.spec.ts", 8, Confidence.MEDIUM)
    gaps = " ".join(result.coverage_gaps)
    assert "firefox (firefox)" in gaps and "Playwright version" in gaps and "compares pictures" in gaps


@docker
def test_playwright_in_commonjs_with_an_outside_address(project):
    config = ("const { defineConfig } = require('@playwright/test');\n"
              "module.exports = defineConfig({ use: { baseURL: 'https://staging.example.com' } });\n")
    spec = ("const { test, expect } = require('@playwright/test');\n"
            "test('title', async ({ page }) => { await page.goto('/'); await expect(page).toHaveTitle(/Demo/); });\n")
    ctx = project({"web/package.json": '{"devDependencies": {"@playwright/test": "^1.40.0"}}',
                   "web/playwright.config.js": config, "web/tests/a.spec.js": spec})
    serve(ctx)
    result = func_existing.run(ctx)
    assert result.status is StepStatus.PASSED and len(statuses(result)) == 1, result
    assert any("address in its settings was replaced" in gap for gap in result.coverage_gaps)


# --- subcommands -----------------------------------------------------------------------------------

HELP = {
    "argparse": ("usage: tool [-h] [--version] {add,list} ...\n\npositional arguments:\n  {add,list}\n    add   Add\n",
                 ["add", "list"]),
    "argparse choices": ("usage: tool [-h] {fast,slow}\n\npositional arguments:\n  {fast,slow}\n", []),
    "click": (("Usage: tool [OPTIONS] COMMAND [ARGS]...\n\n  Add things.\n\nOptions:\n  --help  Show this.\n\nCommands:\n"
              "  add   Add a long\n        description\n  list  List\n"), ["add", "list"]),
    "typer": (("\n Usage: tool [OPTIONS] COMMAND [ARGS]...\n\n╭─ Options ───╮\n│ --help  Show │\n╰──────╯\n"
              "╭─ Commands ─────╮\n│ add    Add it   │\n│ list   List     │\n╰─────────╯\n"), ["add", "list"]),
    "commander": (("Usage: tool [options] [command]\n\nCommands:\n  add <name>      Add\n  ls|list [x]  List\n"
                  "  help [command]  display help\n"), ["add", "ls"]),
    "cobra": ("Usage:\n  tool [command]\n\nAvailable Commands:\n  add         Add\n  completion  Shell\n\nFlags:\n  -h, --help\n",
              ["add"]),
    "yargs": ("tool <command>\n\nCommands:\n  tool add <x>  Add\n  tool list     List\n\nOptions:\n  --help\n", ["add", "list"]),
    "none": ("usage: tool [-h] name\n\nRuns the commands in a file.\n", [])}


@pytest.mark.parametrize("name", HELP)
def test_subcommands_are_read_from_help(name):
    text, expected = HELP[name]
    assert cli_behaviour.subcommands(text, "tool") == expected


@pytest.mark.parametrize(("usage", "subcommand", "expected"), [
    ("usage: tool [-h] [--x X] name", "", True), ("usage: tool [-h] [name]", "", False),
    ("usage: tool add [-h] --to TO", "add", True), ("usage: tool [-h] {a,b} ...", "", False),
    ("Usage: tool add [OPTIONS] NAME", "add", True), ("Usage: tool [OPTIONS] COMMAND [ARGS]...", "", False),
    ("Usage: tool add [options] <name>", "add", True), ("Usage:\n  tool add [flags]\n", "add", False),
    ("usage: python -m tool [-h]", "", False), ("usage: tool (a | b)", "", False), ("nothing here", "", False),
    ("usage: tool sub [-h]\n                [--long LONG]\n                name\n\noptions:", "sub", True)])
def test_required_arguments_are_read_from_usage(usage, subcommand, expected):
    assert cli_behaviour.needs_arguments(usage, subcommand) is expected


def test_help_text_cannot_stall_the_parser():
    start = time.monotonic()
    for text in ("usage: " + "{" * 60_000, "usage: " + "[" * 60_000, "Commands:\n" + " a" * 30_000, "commands " * 7000):
        cli_behaviour.subcommands(text)
        cli_behaviour.needs_arguments(text)
    assert time.monotonic() - start < 2


def test_compiled_programs_are_a_gap(make_ctx):
    ctx = make_ctx({"go.mod": "module x\n", "cmd/x/main.go": "package main\nfunc main() {}\n", "src/main.rs": "fn main() {}\n"})
    ctx.save("manifest", Manifest(target="x", app_types=["cli"]))
    result = cli_behaviour.run(ctx)
    assert result.status is StepStatus.UNSUPPORTED
    assert [gap.split()[0] for gap in result.coverage_gaps] == ["Go", "Rust"]
    ctx.save("manifest", Manifest(target="x", app_types=["api"]))
    assert cli_behaviour.run(ctx).status is StepStatus.SKIPPED


SUBCOMMANDS = """
import argparse, sys
parser = argparse.ArgumentParser(prog="tool")
parser.add_argument("--version", action="version", version="1")
commands = parser.add_subparsers(dest="command", required=True)
add = commands.add_parser("add")
add.add_argument("name")
commands.add_parser("list")
loose = commands.add_parser("loose", add_help=False)
loose.add_argument("rest", nargs=argparse.REMAINDER)
broken = commands.add_parser("broken")
broken.add_argument("name", nargs="?")
def main():
    if sys.argv[1:2] == ["loose"]:
        if "--help" in sys.argv:
            print("usage: tool loose name")
        return
    if sys.argv[1:] == ["broken", "--help"]:
        raise ValueError("no help")
    parser.parse_args()
"""


@docker
def test_subcommands_are_tried(project):
    script = '[project]\nname = "tool"\nversion = "1"\n[project.scripts]\ntool = "tool:main"\n'
    result = cli_behaviour.run(project({"pyproject.toml": script, "tool.py": SUBCOMMANDS}))
    found = statuses(result)
    assert found["tool list: An unknown flag is rejected"] == "passed"
    assert found["tool add: --help explains the program"] == found["tool add: Missing arguments are reported"] == "passed"
    assert {title for title, status in found.items() if status == "failed"} == {
        "tool loose: An unknown flag is rejected", "tool loose: Missing arguments are reported",
        "tool broken: --help explains the program"}, result
    assert result.metrics["subcommands"] == 4 and result.status is StepStatus.FAILED


def test_toolchains_still_find_nested_projects(make_ctx):
    ctx = make_ctx({"go.mod": "module x\n", "a/b/x_test.go": "package b\n"})
    [suite], _ = toolchains.find(ctx.target, runners.walk(ctx.target)[0])
    assert (suite.runner, suite.root) == ("go", ".")
