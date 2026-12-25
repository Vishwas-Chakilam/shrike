"""Measures how much of the code a test suite runs. The number is information, never a pass or a fail.

The suite runs a second time for this. The first run alone decides the result, so a coverage tool, its limits or its
settings cannot change it.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from shrike.context import StepContext
from shrike.contracts import ToolOutcome
from shrike_tests import runners
from shrike_tests.runners import (
    WORK,
    Dependencies,
    ReportError,
    Suite,
    has_file,
    join,
    read_json,
    read_text,
    table,
)

SLOW = 300  # seconds. A longer suite is not run twice
PYTHON = """
mkdir -p /tmp/coverage && export COVERAGE_FILE=/tmp/coverage/data
"$@"
python -m coverage combine >/dev/null 2>&1
python -m coverage json $SETTINGS -i -o /out/coverage.json
"""
# Node accepts this option on the command line only, and `npm test` hides the command line, so a small program named
# `node` adds it. It is written here because a mounted file may not be executable.
NODE_TEST = """
mkdir -p /tmp/bin && real=$(command -v node) && cat >/tmp/bin/node <<END
#!/bin/sh
for item in "\\$@"; do
  if [ "\\$item" = --test ]; then
    exec $real --experimental-test-coverage --test-reporter=lcov --test-reporter-destination=/out/lcov.info "\\$@"
  fi
done
exec $real "\\$@"
END
chmod +x /tmp/bin/node && PATH=/tmp/bin:$PATH "$@"
"""
SUMMARY = """
"$@"
cp /tmp/coverage/coverage-summary.json /out/coverage-summary.json
"""
AFTERWARDS = """
"$@"
npx --no-install $TOOL report --reporter=json-summary $FOLDER=/tmp/coverage
cp /tmp/coverage/coverage-summary.json /out/coverage-summary.json
"""


@dataclass
class Coverage:
    reason: str = ""  # why there is no number
    covered: int = 0
    lines: int = 0
    tool: str = ""
    scope: str = ""
    files: list[tuple[str, int, int]] = field(default_factory=list)  # path, covered lines, all lines

    @property
    def percent(self) -> float | None:
        return round(100 * self.covered / self.lines, 1) if self.lines else None


@dataclass
class Plan:
    script: str
    command: list[str]
    env: dict[str, str]
    report: str
    tool: str
    scope: str
    read: Callable[[str], list[tuple[str, int, int]]]


def measure(ctx: StepContext, agent: str, suite: Suite, deps: Dependencies, folder: Path | None,
            first: ToolOutcome) -> Coverage:
    if first.duration_s > SLOW:
        return Coverage(f"the suite takes more than {SLOW // 60} minutes, so it was not run a second time")
    plan = plan_for(ctx.target, suite, deps)
    if isinstance(plan, str):
        return Coverage(plan)
    output = runners.fresh_dir(ctx, f"output/{agent}/{suite.slug}-coverage")
    ran = runners.execute(
        ctx, agent, f"{suite.slug}-coverage", suite.ecosystem, suite.root,
        ["sh", "-c", plan.script, "shrike", *plan.command],
        f"Run the project's own tests ({suite.title}) again to measure code coverage, without network access",
        deps=folder, output=output, support=runners.support_dir(ctx), env=plan.env,
        project=suite.ecosystem == "python" and folder is not None and runners.is_package(ctx.target, suite.root),
        timeout_s=int(min(900, 5 * first.duration_s + 120)))
    if ran.timed_out or ran.truncated:
        return Coverage(f"the second run with {plan.tool} did not finish")
    try:
        files = plan.read(runners.read_output(output, plan.report))
    except (ReportError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        return Coverage(f"{plan.tool} gave no readable result")
    own = {f"{WORK}/{path}" for path in suite.files}
    base = WORK if suite.root == "." else f"{WORK}/{suite.root}"
    kept = [item for item in files if (item[0] if item[0].startswith("/") else f"{base}/{item[0]}") not in own]
    result = Coverage(covered=sum(item[1] for item in kept), lines=sum(item[2] for item in kept), tool=plan.tool,
                      scope=plan.scope, files=kept)
    return result if result.lines else Coverage(f"{plan.tool} found no lines to count")


def plan_for(target: Path, suite: Suite, deps: Dependencies) -> Plan | str:
    """How to measure this suite, or why that is not possible."""
    if suite.ecosystem not in {"python", "node"} or suite.runner in {"npm", "playwright"}:
        return f"this is not supported for {suite.runner}"
    command, env, _ = runners.command_for(suite)
    command = [part.replace("/out/", "/tmp/") for part in command]
    env = {name: value.replace("/out/", "/tmp/") for name, value in env.items()}
    if suite.runner in {"pytest", "unittest", "django"}:
        return _python(target, suite, deps, command, env)
    package = read_json(target, join(suite.root, "package.json"))
    script = str(table(package.get("scripts")).get("test", "")) if suite.script else ""
    loaded = "only files that the tests loaded are counted"
    if wrapper := re.search(r"\b(c8|nyc)\b", script):
        tool = wrapper.group(1)
        return Plan(AFTERWARDS, command, {**env, "TOOL": tool, "FOLDER": _folder(tool)}, "coverage-summary.json", tool,
                    "with the project's own settings", _summary)
    if suite.runner == "node:test":
        return Plan(NODE_TEST, command, env, "lcov.info", "Node's test runner", loaded, _lcov)
    if suite.runner == "jest":
        flags = ["--coverage", "--coverageReporters=json-summary", "--coverageDirectory=/tmp/coverage"]
        return Plan(SUMMARY, [*command, *flags], env, "coverage-summary.json", "jest",
                    f"{loaded}, unless the project's settings name more", _summary)
    if suite.runner == "vitest":
        if not any(name.startswith("@vitest/coverage-") for name in deps.names):
            return "the project does not include a @vitest/coverage package"
        flags = ["--coverage.enabled", "--coverage.reporter=json-summary", "--coverage.reportsDirectory=/tmp/coverage",
                 "--coverage.reportOnFailure"]
        return Plan(SUMMARY, [*command, *flags], env, "coverage-summary.json", "vitest", "with the project's own settings",
                    _summary)
    found = next((name for name in ("c8", "nyc") if name in deps.names), "")
    if not found:
        return "the project includes neither c8 nor nyc"
    return Plan(SUMMARY, ["npx", "--no-install", found, "--reporter=json-summary", f"{_folder(found)}=/tmp/coverage",
                          *command], env, "coverage-summary.json", found, loaded, _summary)


def _folder(tool: str) -> str:
    return "--reports-dir" if tool == "c8" else "--report-dir"


def _python(target: Path, suite: Suite, deps: Dependencies, command: list[str], env: dict[str, str]) -> Plan | str:
    if "coverage" not in deps.names:
        return "the project needs no packages, and coverage.py would have to be downloaded"
    options = pytest_options(target, suite.root) if suite.runner == "pytest" else ""
    if re.search(r"(?:^|\s)(?:-n|--numprocesses)[\s=]*\w", options):
        command = [*command, "-n0"]  # other processes would not be counted
    settings = "" if _configured(target, suite.root) else "--rcfile=/shrike/coverage.ini"
    if re.search(r"(?:^|\s)--cov\b", options):  # pytest-cov is on already, and two tools at once would disturb each other
        return Plan(PYTHON, command, {**env, "SETTINGS": ""}, "coverage.json", "pytest-cov",
                    "with the project's own settings", _coverage_py)
    return Plan(PYTHON, ["python", "-m", "coverage", "run", *([settings] if settings else []), *command[1:]],
                {**env, "SETTINGS": settings}, "coverage.json", "coverage.py",
                "every Python file outside the tests is counted" if settings else "with the project's own settings",
                _coverage_py)


def pytest_options(target: Path, root: str) -> str:
    tool = table(runners.read_toml(target, join(root, "pyproject.toml")).get("tool"))
    found = table(table(tool.get("pytest")).get("ini_options")).get("addopts", "")
    parts = [" ".join(runners.strings(found)) if isinstance(found, list) else str(found)]
    for name, section in (("pytest.ini", "pytest"), ("tox.ini", "pytest"), ("setup.cfg", "tool:pytest")):
        parts.append(runners.read_ini(read_text(target, join(root, name))).get(section, "addopts", fallback=""))
    return " ".join(parts)


def _configured(target: Path, root: str) -> bool:
    """Whether the project has its own coverage.py settings, which coverage.py then reads by itself."""
    tool = table(runners.read_toml(target, join(root, "pyproject.toml")).get("tool"))
    return bool(tool.get("coverage")) or has_file(target, join(root, ".coveragerc")) or any(
        runners.read_ini(read_text(target, join(root, name))).has_section("coverage:run")
        for name in ("setup.cfg", "tox.ini"))


# --- reading reports, which untrusted code wrote ----------------------------------------------------


def _count(covered: object, lines: object) -> tuple[int, int]:
    if type(covered) is not int or type(lines) is not int or not 0 <= covered <= lines <= 100_000_000:
        raise ValueError("impossible line count")
    return covered, lines


def _coverage_py(text: str) -> list[tuple[str, int, int]]:
    return [(str(path), *_count(item["summary"]["covered_lines"], item["summary"]["num_statements"]))
            for path, item in json.loads(text)["files"].items()]


def _summary(text: str) -> list[tuple[str, int, int]]:
    return [(str(path), *_count(item["lines"]["covered"], item["lines"]["total"]))
            for path, item in json.loads(text).items() if path != "total"]


def _lcov(text: str) -> list[tuple[str, int, int]]:
    result, path, covered = [], "", 0
    for line in text.splitlines():
        name, _, value = line.partition(":")
        if name == "SF":
            path = value
        elif name == "LH":
            covered = int(value)
        elif name == "LF" and not path.startswith("../"):
            result.append((path, *_count(covered, int(value))))
    return result
