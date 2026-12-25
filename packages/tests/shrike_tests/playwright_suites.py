"""Runs a project's own Playwright tests against the application that Shrike started in its sandbox.

They run in Shrike's pinned Playwright container, which reaches the application and nothing else. Only the private copy
of the project is changed there: it uses the container's Playwright, because other versions need other browsers, and a
small configuration file that wraps the project's own.
"""

from __future__ import annotations

import json
import re
from pathlib import Path, PurePosixPath
from typing import Any

from shrike.context import StepContext
from shrike.contracts import ToolOutcome
from shrike.toolspecs import PLAYWRIGHT_IMAGE
from shrike_tests import runners
from shrike_tests.runners import (
    WORK,
    ReportError,
    Suite,
    TestReport,
    join,
    nearest,
    parent,
    read_json,
    read_text,
    table,
)

CONFIG = re.compile(r"playwright\.config\.([cm]?[jt]s)")
REPORT = "playwright.json"
TEST_MINUTES = 15
# A picture taken on another computer never matches exactly, so a difference says nothing about the project.
PICTURES = re.compile(r"snapshot doesn't exist|toHaveScreenshot|Screenshot comparison failed", re.IGNORECASE)

# Only one copy of Playwright may be loaded, so every other copy is removed from the private copy of the project.
PREPARE = """
config=$1; extension=$2; app=/app/node_modules; own=/tmp/work/node_modules
for name in playwright playwright-core @playwright/test; do
  find /tmp/work -path "*/node_modules/$name" -prune -exec rm -rf {} + || exit 97
done
mkdir -p "$own/@playwright/test" && ln -s "$app/playwright" "$app/playwright-core" "$own/" || exit 97
cd "$own/@playwright/test" || exit 97
echo '{"name": "@playwright/test", "version": "0.0.0", "main": "index.js", "exports": {".": {"import": "./index.mjs",
  "require": "./index.js"}, "./reporter": "./index.js", "./package.json": "./package.json"}}' >package.json
echo 'module.exports = require("playwright/test");' >index.js
echo 'export * from "playwright/test"; export { default } from "playwright/test";' >index.mjs
cd "$OLDPWD" && cp "/shrike/$config" "shrike-playwright.config.$extension" || exit 97
exec node "$app/playwright/cli.js" test --config "shrike-playwright.config.$extension"
"""
WRAPPER = """
let base = project;
while (base && base.default) base = base.default;
base = base || {};
const list = value => value === undefined || value === null ? [] : [value].flat();
const parse = value => { try { return new URL(value); } catch { return null; } };
const isLocal = url => url && url.protocol === 'http:' && ['localhost', '127.0.0.1', '0.0.0.0', '[::1]'].includes(url.hostname);
const projects = list(base.projects);
const settings = item => ({ ...base.use, ...item.use });
const engine = item => settings(item).browserName || settings(item).defaultBrowserType || 'chromium';
const kept = projects.filter(item => engine(item) === 'chromium');
const names = new Set(kept.map(item => item.name));
const servers = list(base.webServer).map(item => parse(item.url || `http://localhost:${item.port}`));
const wanted = [base.use, ...kept.map(item => item.use)].map(use => use && use.baseURL).filter(Boolean).map(parse);
const url = [...wanted, ...servers].find(isLocal);
const port = url ? Number(url.port || 80) : 3000;
const others = servers.filter(item => isLocal(item) && Number(item.port || 80) !== port).map(item => item.port || '80');
const notes = {
  dropped: projects.filter(item => engine(item) !== 'chromium').map(item => `${item.name || 'unnamed'} (${engine(item)})`),
  replaced: wanted.some(item => !isLocal(item)), others,
  none: projects.length ? !kept.length : engine({}) !== 'chromium',
};
if (!process.env.TEST_WORKER_INDEX) fs.writeFileSync('/out/notes.json', JSON.stringify(notes));
const change = use => {
  const { connectOptions, launchOptions = {}, ...rest } = use || {};
  const { executablePath, channel, ...launch } = launchOptions;
  if (rest.baseURL && !isLocal(parse(rest.baseURL))) rest.baseURL = `http://localhost:${port}`;
  return { ...rest, channel: 'chromium', headless: true, video: 'off', trace: 'off', screenshot: 'off',
    launchOptions: { ...launch, args: [...(launch.args || []), '--disable-dev-shm-usage'] } };
};
const result = {
  ...base, use: change({ baseURL: `http://localhost:${port}`, ...base.use }),
  projects: projects.length ? kept.map(item => ({ ...item, use: change({ ...base.use, ...item.use }),
    dependencies: list(item.dependencies).filter(name => names.has(name)),
    teardown: names.has(item.teardown) ? item.teardown : undefined })) : undefined,
  webServer: { command: `node /shrike/shrike_forward.cjs ${port}`, port, reuseExistingServer: false },
  workers: Math.min(typeof base.workers === 'number' ? base.workers : 2, 2), retries: Math.min(base.retries || 0, 2),
  reporter: [['json', { outputFile: '/out/playwright.json' }], ['list']], outputDir: '/tmp/results',
  globalTimeout: MINUTES * 60000, updateSnapshots: 'none', shard: undefined,
};
if (notes.none) throw new Error('No project of this configuration uses Chromium');
""".replace("MINUTES", str(TEST_MINUTES))
# Tests often name http://localhost:3000 themselves, so the application appears at the address they expect.
FORWARD = """
const net = require('net'), app = new URL(process.env.SHRIKE_APP);
net.createServer(from => {
  const to = net.connect(Number(app.port || 80), app.hostname);
  from.on('error', () => to.destroy()).pipe(to);
  to.on('error', () => from.destroy()).pipe(from);
}).listen(Number(process.argv[2]));
"""


def find(target: Path, files: list[str]) -> tuple[list[Suite], list[str]]:
    gaps, suites = [], []
    packages = {parent(path) for path in files if PurePosixPath(path).name == "package.json"}
    configured = {parent(path) for path in files if CONFIG.fullmatch(PurePosixPath(path).name)}
    # Without a configuration file, `playwright test` in a script still runs what is below its folder.
    configured |= {root for root in packages if not any(item == root or root == "." or item.startswith(f"{root}/")
                                                         for item in configured)
                   and re.search(r"\bplaywright test\b", json.dumps(read_json(target, join(root, "package.json"))
                                                                    .get("scripts", "")))}
    tests: dict[str, list[str]] = {root: [] for root in configured}
    for path in files:
        if re.search(r"\.[cm]?[jt]sx?$", path) and not CONFIG.fullmatch(PurePosixPath(path).name) \
                and "@playwright/test" in read_text(target, path):
            root = nearest(path, configured)
            if root is None:
                gaps.append(f"{path} was not run: no Playwright configuration was found for it")
            else:
                tests[root].append(path)
    for root in sorted(configured):
        base = nearest(join(root, "package.json"), packages)
        if base is None:
            gaps.append(f"The Playwright tests in {root} were not run: there is no package.json")
        else:
            suites.append(Suite("node", "playwright", root, tests[root], base=base))
    if any(re.fullmatch(r"playwright-ct\.config\.[cm]?[jt]s", PurePosixPath(path).name) for path in files):
        gaps.append("Playwright component tests were not run, because they are not supported")
    return suites, gaps


def address(ctx: StepContext) -> str | None:
    """The sandboxed application. Never --target-url: a project's tests may change data."""
    app = ctx.app()
    return app.base_url if app and app.network == ctx.gateway.network else None


def run_suite(ctx: StepContext, agent: str, suite: Suite, deps: Path | None) -> tuple[ToolOutcome, Path]:
    output = runners.fresh_dir(ctx, f"output/{agent}/{suite.slug}")
    names = [name for name in (f"playwright.config.{end}" for end in ("ts", "js", "mts", "mjs", "cts", "cjs"))
             if runners.has_file(ctx.target, join(suite.root, name))]
    extension = names[0].rpartition(".")[2] if names else "cjs"
    if extension in {"cjs", "cts"}:
        source = "const fs = require('fs');\nconst project = " + (f"require('./{names[0]}')" if names else "{}") + ";" \
            + WRAPPER + "module.exports = result;\n"
    else:
        source = f"import * as fs from 'fs';\nimport * as project from './{names[0]}';" + WRAPPER + "export default result;\n"
    ctx.store.save_text(ctx.scan_id, f"support/{suite.slug}.config", source)
    ctx.store.save_text(ctx.scan_id, "support/shrike_forward.cjs", FORWARD)
    outcome = runners.execute(
        ctx, agent, suite.slug, suite.ecosystem, suite.root,
        ["sh", "-c", PREPARE, "shrike", f"{suite.slug}.config", extension],
        f"Run the project's own browser tests ({suite.title}) against the sandboxed application, without internet access",
        deps=deps, output=output, support=runners.real(ctx.run_dir) / "support", env={"SHRIKE_APP": address(ctx) or ""},
        image=PLAYWRIGHT_IMAGE, network="app", memory="2g", shm_size="512m", timeout_s=TEST_MINUTES * 60 + 120)
    return outcome, output


def notes(output: Path) -> tuple[list[str], bool]:
    """What the wrapper changed, as coverage gaps, and whether nothing could run in Chromium."""
    gaps = ["its tests ran with the Playwright version and the Chromium of Shrike's container, not the project's own"]
    try:
        data = table(json.loads(runners.read_output(output, "notes.json")))
    except (ReportError, ValueError, RecursionError):
        return gaps, False
    if dropped := runners.strings(data.get("dropped"))[:20]:
        gaps.append(f"not run, because only Chromium is available: {', '.join(dropped)[:500]}")
    if data.get("replaced") is True:
        gaps.append("the address in its settings was replaced by that of the sandboxed application")
    if others := runners.strings(data.get("others"))[:20]:
        gaps.append(f"it also expects servers on port {', '.join(others)[:200]}, which were not started for it")
    return gaps, data.get("none") is True


def parse(text: str) -> list[TestReport]:
    reports: list[TestReport] = []
    try:
        data = json.loads(text)
        folder = str(table(data.get("config")).get("rootDir") or WORK)
        for suite in data["suites"]:
            _collect(suite, folder, [], reports)
        for error in data.get("errors") or []:
            place = table(error.get("location"))
            message = _plain(error.get("message") or error.get("value"))
            reports.append(TestReport("the Playwright run", "", "collection", message.split("\n")[0][:400], message,
                                      str(place.get("file") or ""), _line(place.get("line"))))
    except (KeyError, TypeError, ValueError, AttributeError, RecursionError) as error:
        raise ReportError(f"Playwright's report could not be read: {error!r}") from error
    return reports


def _collect(suite: dict[str, Any], folder: str, titles: list[str], reports: list[TestReport]) -> None:
    for spec in suite.get("specs") or []:
        for test in spec["tests"]:
            results = [table(item) for item in test["results"]]
            last = results[-1] if results else {}
            error = table(last.get("error"))
            message = _plain(error.get("message") or error.get("value"))
            status = {"expected": "passed", "unexpected": "failed", "flaky": "flaky"}.get(test["status"], "skipped")
            name = " › ".join([*titles, str(spec["title"])])
            browser = str(test.get("projectName") or "")
            lines = [line.strip() for line in message.splitlines() if line.strip()]
            if status == "failed" and not lines:
                lines = [f"ended with status {last.get('status', 'unknown')}"]
            reports.append(TestReport(name + (f" [{browser}]" if browser else ""), str(spec["file"]), status,
                                      "passed only after a retry" if status == "flaky" else
                                      " ".join(lines[:6])[:1000] if status == "failed" else "",
                                      f"{message}\n{_plain(error.get('stack'))}" if status == "failed" else "",
                                      f"{folder}/{spec['file']}", _line(spec.get("line")),
                                      sum(runners._number(item.get("duration")) or 0 for item in results) / 1000,
                                      marker="e2e"))
    for child in suite.get("suites") or []:
        _collect(child, folder, [*titles, str(child["title"])], reports)


def _plain(value: Any) -> str:
    return re.sub(r"\x1b\[[\d;]*m", "", str(value or ""))[:50_000]


def _line(value: Any) -> int | None:
    return value if type(value) is int and value > 0 else None
