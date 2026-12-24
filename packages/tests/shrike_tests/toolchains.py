"""Test suites of Go, Rust, Java (Maven, Gradle), .NET and Ruby projects.

They follow the same pattern as `runners.py`: one approved container with internet access that sees dependency
manifests only, then one with the source and no network. Compiled ecosystems download plugins while they build, so
the first container builds an empty stand-in project to fetch everything the real build will ask for. Build files
such as build.gradle or a Gemfile are programs, and they run in it; the approval says so.
"""

from __future__ import annotations

import json
import re
import tomllib
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from shrike.context import StepContext
from shrike.contracts import ToolOutcome
from shrike.paths import real
from shrike_tests import runners
from shrike_tests.runners import (
    WORK,
    Dependencies,
    ReportError,
    Suite,
    TestReport,
    has_file,
    has_folder,
    join,
    parent,
    parse_xml,
    read_output,
    read_text,
    safe_relative,
    strings,
    table,
)

MAX_XML_FILES = 5000
# Pinned like Shrike's own tool images, so that a moved tag cannot change what was approved.
DOTNET_IMAGE = ("mcr.microsoft.com/dotnet/sdk:9.0"
    "@sha256:1dfdb27e9c2c345cb598925ccf6b13719ecfebea8467bd4745c23a3c108cdf84")
GRADLE_IMAGE = ("gradle:8-jdk21"
    "@sha256:443da3d1fae2b4da2f4ca1e2de1d232bed1efa8180a4d6788a32ce966d38f4b9")
MAVEN_IMAGE = ("maven:3-eclipse-temurin-21"
    "@sha256:f730a52ec8fe6a7d1de467e7e06f5dc002691ef6c631ef6b7fb166f56b6e1ba2")
RUBY_IMAGE = ("ruby:3.4"
    "@sha256:91a3d72825fc895c2dc4a3216a5c354e67a6989ae1d009229bb6904d25ac9bf0")
RUST_IMAGE = ("rust:1-slim"
    "@sha256:ad7ede69a91f2774ba938f9beeb7971568f056854f269b7be7b27cfb4d72062e")
GO_IMAGE = ("golang:1.25"
    "@sha256:699337d620559a59b4a2bb298ad59611e535d2ee755a34cf2d2a98f37578dc80")

STAGE = """
mkdir -p "/tmp/work/$1" /tmp/deps && cp -R /in/. "/tmp/work/$1/" && cd "/tmp/work/$1" || exit 97
"""
PACK = """
tar -C /tmp -cf /out/deps.tar deps
"""
# Reports from the developer's own earlier builds must not be mistaken for results of this run.
COLLECT = """
code=$?; mkdir -p /out/xml; number=0
find . -path "*/$reports/TEST-*.xml" | while read -r file; do
  number=$((number + 1)); cp "$file" "/out/xml/$number.xml"
done
exit $code
"""


@dataclass(frozen=True)
class Toolchain:
    label: str
    image: str
    install: str
    test: str
    env: tuple[tuple[str, str], ...]


TOOLCHAINS = {
    "go": Toolchain(
        "Go", GO_IMAGE, STAGE + "go mod download || exit 1" + PACK,
        "go list -m >/out/module 2>/dev/null; go test -json ./... >/out/report 2>/out/errors",
        (("GOMODCACHE", "/tmp/deps/gomod"), ("GOCACHE", "/tmp/gocache"), ("GOTOOLCHAIN", "local"),
         ("GOFLAGS", "-buildvcs=false"))),
    "cargo": Toolchain(
        "Rust", RUST_IMAGE,
        # A rust-toolchain file could ask for another compiler, which rustup would try to download.
        STAGE + "export RUSTUP_TOOLCHAIN=$(rustup toolchain list | sed -n '1s/ .*//p')\ncargo fetch || exit 1" + PACK,
        "export RUSTUP_TOOLCHAIN=$(rustup toolchain list | sed -n '1s/ .*//p')\n"
        "cargo test --offline --no-fail-fast >/out/report 2>&1",
        (("CARGO_HOME", "/tmp/deps/cargo"), ("CARGO_TARGET_DIR", "/tmp/target"), ("CARGO_TERM_COLOR", "never"))),
    "maven": Toolchain(
        "Maven", MAVEN_IMAGE,
        STAGE + "mvn -B -q -Dmaven.repo.local=/tmp/deps/m2 test || "
        "mvn -B -q -Dmaven.repo.local=/tmp/deps/m2 dependency:go-offline || exit 1" + PACK,
        # Failing tests do not fail the build here, so a nonzero exit code always means a broken build.
        "reports=surefire-reports; find . -name $reports -prune -exec rm -rf {} +\n"
        "mvn -B -o -Dmaven.repo.local=/tmp/deps/m2 -Dmaven.test.failure.ignore=true test >/out/report 2>&1" + COLLECT,
        (("MAVEN_OPTS", "-Duser.home=/tmp -Xmx384m"),)),
    "gradle": Toolchain(
        "Gradle", GRADLE_IMAGE, STAGE + "gradle --no-daemon -q -g /tmp/deps/gradle test || exit 1" + PACK,
        "reports=test-results/*; find . -name test-results -prune -exec rm -rf {} +\n"
        "gradle --no-daemon --offline --continue -I /shrike/shrike.init.gradle -g /tmp/deps/gradle test "
        ">/out/report 2>&1" + COLLECT,
        (("GRADLE_OPTS", "-Duser.home=/tmp -Xmx384m -Dorg.gradle.jvmargs=-Xmx384m -Dorg.gradle.workers.max=2"),)),
    "dotnet": Toolchain(
        ".NET", DOTNET_IMAGE,
        STAGE + "find . -name '*.*proj' | while read -r file; do dotnet restore \"$file\" || exit 1; done || exit 1" + PACK,
        "rm -f global.json; code=0\nfor file in \"$@\"; do\n"
        "  dotnet test \"$file\" --logger trx --results-directory /out/xml >>/out/report 2>&1 || code=$?\ndone\nexit $code",
        (("NUGET_PACKAGES", "/tmp/deps/nuget"), ("DOTNET_CLI_HOME", "/tmp"), ("DOTNET_NOLOGO", "1"),
         ("DOTNET_CLI_TELEMETRY_OPTOUT", "1"), ("NuGetAudit", "false"), ("DOTNET_ROLL_FORWARD", "Major"),
         ("DOTNET_SKIP_FIRST_TIME_EXPERIENCE", "1"))),
    "rspec": Toolchain(
        "RSpec", RUBY_IMAGE, STAGE + "bundle install || exit 1" + PACK,
        "if [ -f Gemfile ]; then set -- bundle exec rspec \"$@\"; else set -- rspec \"$@\"; fi\n"
        "\"$@\" --format json --out /out/report.json >/out/report 2>&1",
        (("BUNDLE_PATH", "/tmp/deps/bundle"), ("BUNDLE_APP_CONFIG", "/tmp/bundle-config"),
         ("BUNDLE_FROZEN", "false"))),
    "minitest": Toolchain(
        "Minitest", RUBY_IMAGE, STAGE + "bundle install || exit 1" + PACK,
        "if [ -f Gemfile ]; then set -- bundle exec ruby -Ilib -Itest /shrike/shrike_minitest.rb \"$@\"\n"
        "else set -- ruby -Ilib -Itest /shrike/shrike_minitest.rb \"$@\"; fi\n\"$@\" >/out/report 2>&1",
        (("BUNDLE_PATH", "/tmp/deps/bundle"), ("BUNDLE_APP_CONFIG", "/tmp/bundle-config"),
         ("BUNDLE_FROZEN", "false"))),
}
GRADLE_INIT = "allprojects { tasks.withType(Test).configureEach { ignoreFailures = true } }\n"
# Minitest prints text only, so this reporter writes one JSON line per test.
MINITEST_DRIVER = '''\
require "json"
require "minitest"
OUT = File.open("/out/report.json", "w")
class ShrikeReporter < Minitest::AbstractReporter
  def record(result)
    failure = result.failure
    status = result.skipped? ? "skipped" : result.passed? ? "passed" : "failed"
    file, line = result.source_location
    OUT.puts JSON.generate(name: result.name, group: result.klass, status: status, seconds: result.time, file: file,
                           line: line, message: failure ? failure.message.scrub : "",
                           trace: failure ? (failure.error.backtrace || []).join("\\n").scrub : "")
    OUT.flush
  end
end
module Minitest
  def self.plugin_shrike_init(_options)
    reporter << ShrikeReporter.new
  end
end
Minitest.extensions << "shrike"
files, ARGV[0..] = ARGV.dup, []
Minitest.autorun
files.each do |file|
  require File.expand_path(file)
rescue ScriptError, StandardError => error
  OUT.puts JSON.generate(name: file, group: "", status: "collection", file: file,
                         message: "#{error.class}: #{error.message}".scrub, trace: (error.backtrace || []).join("\\n").scrub)
  OUT.flush
end
'''


# --- finding suites --------------------------------------------------------------------------------


def find(target: Path, files: list[str]) -> tuple[list[Suite], list[str]]:
    gaps: list[str] = []
    suites = [*_go(files, gaps), *_rust(target, files, gaps), *_java(target, files, gaps),
              *_dotnet(target, files, gaps), *_ruby(target, files, gaps)]
    if any(path.endswith("Test.php") for path in files):
        gaps.append("PHP tests exist but were not run: PHPUnit is not supported")
    return suites, gaps


def _nearest(path: str, roots: set[str]) -> str | None:
    folder = parent(path)
    while folder not in roots:
        if folder == ".":
            return None
        folder = parent(folder)
    return folder


def _folders(files: list[str], *names: str) -> set[str]:
    return {parent(path) for path in files if PurePosixPath(path).name in names}


def _group(runner: str, paths: list[str], roots: set[str], needs: str, gaps: list[str]) -> list[Suite]:
    """One suite per project folder. Tests outside every project cannot be built, so they become a gap."""
    grouped: dict[str, list[str]] = defaultdict(list)
    orphans = []
    for path in paths:
        root = _nearest(path, roots)
        if root is None:
            orphans.append(path)
        else:
            grouped[root].append(path)
    if orphans:
        gaps.append(f"{len(orphans)} test file(s) such as {orphans[0]} were not run: no {needs} was found for them")
    return [Suite(runner, runner, root, items) for root, items in sorted(grouped.items())]


def _go(files: list[str], gaps: list[str]) -> list[Suite]:
    tests = [path for path in files if path.endswith("_test.go")]
    return _group("go", tests, _folders(files, "go.mod"), "go.mod", gaps)


def _rust(target: Path, files: list[str], gaps: list[str]) -> list[Suite]:
    tests = [path for path in files if path.endswith(".rs")
             and re.search(r"#\[(?:\w+::)*test\b", read_text(target, path))]
    roots = _folders(files, "Cargo.toml")
    spaces = {root for root in roots if re.search(r"^\[workspace", read_text(target, join(root, "Cargo.toml")),
                                                    re.MULTILINE)}
    inside = {root for root in roots - spaces if _nearest(join(root, "x/y"), spaces) is not None}
    return _group("cargo", tests, roots - inside, "Cargo.toml", gaps)


def _java(target: Path, files: list[str], gaps: list[str]) -> list[Suite]:
    tests = [path for path in files if re.search(r"(?:^|/)src/test/.*\.(?:java|kt|groovy)$", path)]
    poms = _folders(files, "pom.xml")
    parents = {root for root in poms if "<modules>" in read_text(target, join(root, "pom.xml"))}
    poms -= {root for root in poms - parents if _nearest(join(root, "x/y"), parents) is not None}
    gradle = _folders(files, "settings.gradle", "settings.gradle.kts") or _folders(
        files, "build.gradle", "build.gradle.kts")
    built = [path for path in tests if _nearest(path, poms) is not None]
    rest = [path for path in tests if path not in built]
    suites = [*_group("maven", built, poms, "pom.xml", gaps),
              *_group("gradle", rest, gradle, "pom.xml or Gradle build", gaps)]
    kept = []
    for suite in suites:
        text = "".join(read_text(target, path) for path in files if path.endswith((".gradle", ".gradle.kts")))
        if suite.runner == "gradle" and "com.android" in text:
            gaps.append(f"Android tests in {suite.root} were not run: they need the Android SDK")
        elif suite.runner == "gradle" and has_folder(target, join(suite.root, "buildSrc")):
            gaps.append(f"Gradle tests in {suite.root} were not run: builds with a buildSrc folder are not supported")
        else:
            kept.append(suite)
    return kept


def _dotnet(target: Path, files: list[str], gaps: list[str]) -> list[Suite]:
    known = {path: "Microsoft.NET.Test.Sdk" in read_text(target, path) for path in files
             if re.search(r"\.(?:cs|fs|vb)proj$", path)}
    projects = [path for path, is_test in known.items() if is_test]
    unclear = [path for path, is_test in known.items() if not is_test and re.search(r"[Tt]ests?\.\w+$", path)]
    if unclear:
        gaps.append(f"{', '.join(unclear[:5])} looks like a test project but was not run: it does not reference "
                    "Microsoft.NET.Test.Sdk itself")
    return [Suite("dotnet", "dotnet", ".", projects)] if projects else []


def _ruby(target: Path, files: list[str], gaps: list[str]) -> list[Suite]:
    roots = _folders(files, "Gemfile") | {"."}
    suites = _group("rspec", [path for path in files if path.endswith("_spec.rb")], roots, "Gemfile", gaps)
    tests = []
    for path in files:
        if re.search(r"(?:_test|(?:^|/)test_[^/]*)\.rb$", path) and not path.endswith("test_helper.rb"):
            if "Test::Unit" in read_text(target, path):
                gaps.append(f"{path} was not run: test-unit is not supported")
            else:
                tests.append(path)
    return [*suites, *_group("minitest", tests, roots, "Gemfile", gaps)]


# --- dependencies ----------------------------------------------------------------------------------


def dependencies(target: Path, suite: Suite, files: list[str]) -> Dependencies:
    """What the networked container may see. `names` is empty when nothing has to be downloaded."""
    chain = TOOLCHAINS[suite.runner]
    deps = Dependencies(suite.ecosystem, suite.root, image=chain.image, script=chain.install, env=dict(chain.env))
    inside = [path for path in files if suite.root == "." or path.startswith(f"{suite.root}/")]
    staging: dict[str, Callable[[Path, Suite, list[str], Dependencies], None]] = {
        "go": _go_files, "cargo": _cargo_files, "maven": _maven_files, "gradle": _gradle_files,
        "dotnet": _dotnet_files, "rspec": _ruby_files, "minitest": _ruby_files}
    staging[suite.runner](target, suite, inside, deps)
    deps.runs = {"maven": "the plugins that pom.xml names", "gradle": "the project's Gradle build scripts",
                 "dotnet": "the project's MSBuild files", "rspec": "the project's Gemfile and gemspec",
                 "minitest": "the project's Gemfile and gemspec"}.get(suite.runner, "")
    return deps


def _copy(target: Path, suite: Suite, path: str, deps: Dependencies) -> str:
    text = read_text(target, path, 20_000_000)
    deps.files[path if suite.root == "." else path.removeprefix(f"{suite.root}/")] = text
    return text


def _go_files(target: Path, suite: Suite, files: list[str], deps: Dependencies) -> None:
    text = _copy(target, suite, join(suite.root, "go.mod"), deps)
    _copy(target, suite, join(suite.root, "go.sum"), deps)
    if has_file(target, join(suite.root, "vendor/modules.txt")):
        return  # the project ships its dependencies
    text = re.sub(r"//.*", "", text)
    deps.names = sorted(set(re.findall(r"^\s*(?:require\s+)?([\w.-]+\.[\w-]+(?:/[\w.~-]+)*)\s+v\d", text, re.MULTILINE)))
    if re.search(r"=>\s*\.", text):
        deps.gaps.append(f"{join(suite.root, 'go.mod')} replaces a module with a local folder, which may be missing")


def _cargo_files(target: Path, suite: Suite, files: list[str], deps: Dependencies) -> None:
    names: set[str] = set()
    for path in files:
        if PurePosixPath(path).name != "Cargo.toml":
            continue
        text = _copy(target, suite, path, deps)
        folder = parent(path) if suite.root == "." else parent(path).removeprefix(suite.root).lstrip("/") or "."
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            continue
        tables = [data, table(data.get("workspace")), *map(table, table(data.get("target")).values())]
        for item in tables:
            for kind in ("dependencies", "dev-dependencies", "build-dependencies"):
                names |= {name for name, spec in table(item.get(kind)).items() if not table(spec).get("path")
                          and not table(spec).get("workspace")}
        # Cargo refuses a manifest whose source files are missing, so empty ones stand in for them.
        stubs = ["src/lib.rs", "src/main.rs", "build.rs"] if "package" in data else []
        for kind, place in (("bin", "src/bin"), ("test", "tests"), ("bench", "benches"), ("example", "examples")):
            items = data.get(kind)
            for item in items if isinstance(items, list) else []:
                stubs.append(str(table(item).get("path") or f"{place}/{table(item).get('name')}.rs"))
        for stub in stubs:
            if safe_relative(stub):
                deps.files.setdefault(join(folder, stub), "")
    if lock := read_text(target, join(suite.root, "Cargo.lock"), 20_000_000):
        deps.files["Cargo.lock"] = lock
    deps.names = sorted(names)


JAVA_STUBS = {"src/main/java/ShrikeWarmup.java": "class ShrikeWarmup {}\n",
              "src/test/java/ShrikeWarmupTest.java": "class ShrikeWarmupTest {}\n"}


def _maven_files(target: Path, suite: Suite, files: list[str], deps: Dependencies) -> None:
    names: set[str] = {"Maven plugins"}
    for path in files:
        if PurePosixPath(path).name != "pom.xml":
            continue
        text = _copy(target, suite, path, deps)
        names |= set(re.findall(r"<artifactId>\s*([\w.-]+)\s*</artifactId>", text))
        if "<packaging>pom</packaging>" not in re.sub(r"\s", "", text):
            _stubs(suite, path, deps, "kotlin-maven-plugin" in text)
    if has_folder(target, join(suite.root, ".mvn")):
        deps.gaps.append(f"{join(suite.root, '.mvn')} was not used for the dependency download")
    deps.names = sorted(names)


def _gradle_files(target: Path, suite: Suite, files: list[str], deps: Dependencies) -> None:
    names: set[str] = {"Gradle plugins"}
    for path in files:
        name = PurePosixPath(path).name
        if name.endswith((".gradle", ".gradle.kts", ".versions.toml")) or name == "gradle.lockfile":
            text = _copy(target, suite, path, deps)
            names |= set(re.findall(r"[\"']([\w.-]+:[\w.-]+)(?::[^\"']*)?[\"']", text))
            if name.startswith("build.gradle"):
                _stubs(suite, path, deps, "kotlin" in text)
        elif name == "gradle.properties":
            text = _copy(target, suite, path, deps)
            safe = [line for line in text.splitlines() if not re.search(r"(?i)pass|secret|token|key|user|cred", line)]
            if len(safe) != len(text.splitlines()):
                deps.files[next(reversed(deps.files))] = "\n".join(safe) + "\n"
                deps.gaps.append(f"{path}: lines that may hold credentials were left out of the dependency download")
    wrapper = read_text(target, join(suite.root, "gradle/wrapper/gradle-wrapper.properties"))
    version = re.search(r"gradle-(\d+)\.", wrapper)
    if version and version.group(1) != "8":
        deps.gaps.append(f"{suite.root} asks for Gradle {version.group(1)}, but its tests ran with Gradle 8")
    deps.names = sorted(names)


def _stubs(suite: Suite, path: str, deps: Dependencies, kotlin: bool) -> None:
    folder = parent(path) if suite.root == "." else parent(path).removeprefix(suite.root).lstrip("/") or "."
    stubs = dict(JAVA_STUBS)
    if kotlin:
        stubs |= {"src/main/kotlin/ShrikeKotlin.kt": "internal class ShrikeKotlin\n",
                  "src/test/kotlin/ShrikeKotlinTest.kt": "internal class ShrikeKotlinTest\n"}
    for name, content in stubs.items():
        deps.files[join(folder, name)] = content


def _dotnet_files(target: Path, suite: Suite, files: list[str], deps: Dependencies) -> None:
    names: set[str] = set()
    for path in files:
        name = PurePosixPath(path).name.lower()
        if re.search(r"\.(?:cs|fs|vb)proj$|^directory\..*\.(?:props|targets)$|^packages\.lock\.json$", name):
            text = _copy(target, suite, path, deps)
            names |= set(re.findall(r"<PackageReference[^>]*\bInclude=\"([\w.-]+)\"", text))
        elif name == "nuget.config":
            deps.gaps.append(f"{path} was not used because it can hold credentials")
        elif name == "global.json":
            deps.gaps.append(f"{path} was not used, so the tests ran with .NET SDK 9")
    deps.names = sorted(names)


def _ruby_files(target: Path, suite: Suite, files: list[str], deps: Dependencies) -> None:
    path = join(suite.root, "Gemfile")
    if not has_file(target, path):
        return
    text = _copy(target, suite, path, deps)
    if lock := read_text(target, f"{path}.lock", 20_000_000):
        deps.files["Gemfile.lock"] = lock
    else:
        deps.gaps.append(f"{path} has no lockfile, so installed versions may differ from the project's own")
    if re.search(r"^\s*gemspec\b", text, re.MULTILINE):
        for name in files:
            if name.endswith(".gemspec") and parent(name) == suite.root:
                _copy(target, suite, name, deps)
        # A gemspec usually loads its version from lib, which the networked container must not see.
        deps.gaps.append(f"{path} uses a gemspec, which may not load without the source code")
    deps.names = sorted(set(re.findall(r"^\s*gem\s+[\"']([\w.-]+)[\"']", text, re.MULTILINE)) or {"gemspec"})


# --- running and reading ---------------------------------------------------------------------------


def run_suite(ctx: StepContext, agent: str, suite: Suite, deps: Path | None) -> tuple[ToolOutcome, Path]:
    chain = TOOLCHAINS[suite.runner]
    output = runners.fresh_dir(ctx, f"output/{agent}/{suite.slug}")
    ctx.store.save_text(ctx.scan_id, "support/shrike.init.gradle", GRADLE_INIT)
    ctx.store.save_text(ctx.scan_id, "support/shrike_minitest.rb", MINITEST_DRIVER)
    env = dict(chain.env)
    if suite.runner == "go" and not has_file(ctx.target, join(suite.root, "vendor/modules.txt")):
        env |= {"GOPROXY": "off"}
    arguments = [path if suite.root == "." else path.removeprefix(f"{suite.root}/") for path in suite.files] \
        if suite.runner in {"dotnet", "rspec", "minitest"} else []
    outcome = runners.execute(ctx, agent, suite.slug, suite.ecosystem, suite.root,
                              ["sh", "-c", chain.test, "shrike", *arguments],
                              f"Run the project's own tests ({suite.title}) without network access", deps=deps,
                              output=output, support=real(ctx.run_dir) / "support", env=env, image=chain.image,
                              timeout_s=1800)
    return outcome, output


def log(output: Path) -> str:
    """The build tool's own messages, for evidence."""
    text = ""
    for name in ("errors", "report"):
        try:
            text += read_output(output, name)[-40_000:]
        except ReportError:
            continue
    return text


def parse(suite: Suite, exit_code: int, output: Path) -> list[TestReport]:
    if suite.runner == "go":
        return _parse_go(read_output(output, "report"), read_output(output, "module").strip())
    if suite.runner == "cargo":
        return _parse_cargo(read_output(output, "report"), exit_code)
    if suite.runner == "rspec":
        return _parse_rspec(read_output(output, "report.json"))
    if suite.runner == "minitest":
        return _parse_minitest(read_output(output, "report.json"))
    reports = []
    for text in _xml_files(output):
        reports += _parse_trx(text) if suite.runner == "dotnet" else runners.parse_junit(text, suite)
    if suite.runner != "dotnet":
        for report in reports:
            report.file, report.line = _java_place(suite, report)
    # A failing test makes `dotnet test` fail too, so there only a build error proves that something is missing.
    messages = log(output)
    broken = exit_code != 0 if suite.runner != "dotnet" else re.search(r": error [A-Z]+\d+:|Build FAILED", messages)
    if broken:
        reports.append(_broken("the build", messages))
    return reports


def _broken(name: str, text: str) -> TestReport:
    """A build failure, reported the way a test file that cannot be loaded is."""
    lines = [line.strip() for line in text.splitlines() if re.search(r"error|\[ERROR\]|FAILED|What went wrong", line)]
    return TestReport(name, "", "collection", (lines or ["The build failed"])[0][:400])


def _xml_files(output: Path) -> list[str]:
    folder = output / "xml"
    if folder.is_symlink() or folder.is_junction() or not folder.is_dir():
        return []
    names = sorted(path.name for path in folder.iterdir() if path.suffix in {".xml", ".trx"})
    if len(names) > MAX_XML_FILES:
        raise ReportError(f"The build wrote more than {MAX_XML_FILES} report files")
    return [read_output(folder, name) for name in names]


def _parse_go(text: str, module: str) -> list[TestReport]:
    outputs: dict[tuple[str, str], list[str]] = defaultdict(list)
    ended: dict[tuple[str, str], tuple[str, float | None]] = {}
    builds: dict[str, list[str]] = defaultdict(list)
    for line in text.splitlines():
        try:
            event = json.loads(line)
            action, package = str(event["Action"]), str(event.get("Package") or event.get("ImportPath") or "")
        except (ValueError, KeyError, TypeError, RecursionError):
            continue  # a test can print anything between the events
        name = str(event.get("Test") or "")
        if action == "output":
            outputs[package, name].append(str(event.get("Output", "")))
        elif action == "build-output":
            builds[package.split(" ")[0]].append(str(event.get("Output", "")))
        elif action in {"pass", "fail", "skip"}:
            ended[package, name] = (action, event.get("Elapsed"))
    if not ended and not builds:
        raise ReportError("go test wrote no results")
    reports = []
    for (package, name), (action, elapsed) in ended.items():
        said = "".join(outputs[package, name])
        failures = [key for key, value in ended.items() if key[0] == package and key[1] and value[0] == "fail"]
        if not name:
            if action == "fail" and not failures:
                trace = "".join(builds.get(package, [])) or said
                message = next((item.strip() for item in trace.splitlines() if re.search(r"\.go:\d+|panic|cannot", item)),
                               "the package could not be tested")
                reports.append(TestReport(package, "", "collection", message, trace))
            continue
        children = [key for key in ended if key[0] == package and key[1].startswith(f"{name}/")]
        if children and (action != "fail" or any(key in failures for key in children)):
            continue  # the subtests say it more precisely
        place = re.search(r"^\s+([\w.-]+\.go):(\d+): ?(.*)", said, re.MULTILINE)
        panic = re.search(r"^panic: (.*)", said, re.MULTILINE)
        report = TestReport(name, package, {"pass": "passed", "fail": "failed", "skip": "skipped"}[action],
                            seconds=runners._number(elapsed))
        if action != "pass":
            lines = [item.strip() for item in said.splitlines() if item.strip() and not item.startswith(("=== ", "--- "))]
            report.message = panic.group(0) if panic else place.group(3) if place and place.group(3) else \
                (lines or ["failed"])[0]
            report.trace = said
            if place and not panic:
                folder = package.removeprefix(module).strip("/") or "."
                report.file, report.line = join(folder, place.group(1)), int(place.group(2))
        reports.append(report)
    return reports


def _parse_cargo(text: str, exit_code: int) -> list[TestReport]:
    reports, target = [], ""
    for line in text.splitlines():
        running = re.match(r"\s+(?:Running (?:unittests )?(\S+)|(Doc-tests \S+))", line)
        if running:
            target = running.group(1) or running.group(2)
        found = re.match(r"test (.+?)(?: - should panic)? \.\.\. (ok|FAILED|ignored)", line)
        if found:
            status = {"ok": "passed", "FAILED": "failed", "ignored": "skipped"}[found.group(2)]
            # Cargo's own convention: files below tests/ are integration tests.
            reports.append(TestReport(found.group(1), target, status,
                                      marker="integration" if target.startswith("tests/") else ""))
    for report in reports:
        if report.status != "failed":
            continue
        section = re.search(rf"^---- {re.escape(report.name)} stdout ----\n(.*?)(?=^---- |^failures:$)", text,
                            re.MULTILINE | re.DOTALL)
        report.trace = section.group(1).strip() if section else ""
        place = re.search(r"panicked at ([^\s:]+\.rs):(\d+):\d+:\n(.*)", report.trace)
        if place:
            report.file, report.line, report.message = place.group(1), int(place.group(2)), place.group(3).strip()
        else:
            report.message = (report.trace.splitlines() or ["failed"])[0]
    if exit_code and re.search(r"^error(?:\[E\d+\])?: (?!test failed|\d+ target)", text, re.MULTILINE):
        reports.append(_broken("the build", text))
    return reports


def _parse_rspec(text: str) -> list[TestReport]:
    try:
        data = json.loads(text)
        reports = []
        for item in data["examples"]:
            error = table(item.get("exception"))
            status = {"passed": "passed", "failed": "failed"}.get(item["status"], "skipped")
            message = f"{error.get('class', '')}: {str(error.get('message', '')).strip()}" if error else ""
            reports.append(TestReport(str(item["full_description"]), "", status, message,
                                      "\n".join(strings(error.get("backtrace"))),
                                      str(item["file_path"]).removeprefix("./"), int(item["line_number"]),
                                      runners._number(item.get("run_time"))))
        if data["summary"].get("errors_outside_of_examples_count"):
            messages = "\n".join(strings(data.get("messages")))
            reports.append(_broken("a spec file", messages))
        return reports
    except (KeyError, TypeError, ValueError, AttributeError, RecursionError) as error:
        raise ReportError(f"rspec's report could not be read: {error!r}") from error


def _parse_minitest(text: str) -> list[TestReport]:
    reports = []
    for line in text.splitlines():
        try:
            item: dict[str, Any] = json.loads(line)
            reports.append(TestReport(str(item["name"]), str(item["group"]), str(item["status"]), str(item["message"]),
                                      str(item["trace"]), str(item.get("file") or "").removeprefix(f"{WORK}/"),
                                      item.get("line") if isinstance(item.get("line"), int) else None,
                                      runners._number(item.get("seconds"))))
        except (KeyError, TypeError, ValueError, RecursionError) as error:
            raise ReportError(f"minitest's report could not be read: {error!r}") from error
    if any(report.status not in {"passed", "failed", "skipped", "collection"} for report in reports):
        raise ReportError("minitest's report has an unknown status")
    return reports


def _java_place(suite: Suite, report: TestReport) -> tuple[str, int | None]:
    names = {PurePosixPath(path).name: path if suite.root == "." else path.removeprefix(f"{suite.root}/")
             for path in suite.files}
    for match in re.finditer(r"\(([\w$]+\.(?:java|kt|groovy)):(\d+)\)", report.trace):
        if match.group(1) in names:
            return names[match.group(1)], int(match.group(2))
    return "", None


def _parse_trx(text: str) -> list[TestReport]:
    reports = []
    for item in parse_xml(text).iter():
        if item.tag.rpartition("}")[2] != "UnitTestResult":
            continue
        found = {child.tag.rpartition("}")[2]: (child.text or "") for child in item.iter()}
        status = {"Passed": "passed", "Failed": "failed", "Error": "failed", "Timeout": "failed", "Aborted": "failed"
                  }.get(item.get("outcome", ""), "skipped")
        report = TestReport(item.get("testName", "unnamed"), "", status, found.get("Message", "").strip(),
                            found.get("StackTrace", ""))
        clock = re.fullmatch(r"(\d+):(\d+):([\d.]+)", item.get("duration", ""))
        if clock:
            report.seconds = int(clock[1]) * 3600 + int(clock[2]) * 60 + float(clock[3])
        place = re.search(rf" in {WORK}/(.+?):line (\d+)", report.trace)
        if place:
            report.file, report.line = place.group(1), int(place.group(2))
        reports.append(report)
    return reports
