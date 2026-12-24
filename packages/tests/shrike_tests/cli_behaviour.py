"""Runs a project's command-line programs with ordinary and awkward arguments, in a container without network."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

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
    fingerprint_of,
)
from shrike_tests import runners
from shrike_tests.runners import (
    InstallError,
    ReportError,
    has_file,
    join,
    parent,
    read_json,
    read_text,
    read_toml,
    table,
)

AGENT = "cli_testing"
MAX_COMMANDS = 5
PROBE_SECONDS = 20
SERVER_TYPES = {"web", "api", "graphql", "service", "microservices"}

# Does what an installed console script does, without needing the project to be installed.
CONSOLE_SCRIPT = """
import importlib, sys
name, spec = sys.argv[1:3]
module, _, attribute = spec.partition(":")
sys.argv = [name, *sys.argv[3:]]
entry = importlib.import_module(module)
for part in attribute.split("."):
    entry = getattr(entry, part)
sys.exit(entry())
"""
# "$@" is the program. Output is cut inside the container so a runaway program cannot fill the run directory.
HARNESS = """
probe() {
  name=$1; shift
  start=$(date +%s)
  ( ulimit -f 200000; exec timeout -k 2 LIMIT "$@" ) </dev/null >/tmp/stdout 2>/tmp/stderr
  code=$?
  echo "$code $(( $(date +%s) - start ))" >"/out/$name.code"
  head -c 60000 /tmp/stdout >"/out/$name.out"; head -c 60000 /tmp/stderr >"/out/$name.err"
}
probe help "$@" --help
probe version "$@" --version
probe unknown "$@" --shrike-unknown-flag
probe empty "$@"
probe long "$@" "$(head -c 10000 /dev/zero | tr '\\0' A)"
probe unicode "$@" "$(printf 'na\\303\\257ve \\346\\227\\245\\346\\234\\254 \\360\\237\\246\\205 \\342\\200\\256x')"
""".replace("LIMIT", str(PROBE_SECONDS))
PROBES = {  # name -> (what is shown, title, category)
    "help": ("--help", "--help explains the program", "cli"),
    "version": ("--version", "--version reports a version", "cli"),
    "unknown": ("--shrike-unknown-flag", "An unknown flag is rejected", "negative"),
    "empty": ("(no arguments, stdin closed)", "Running without arguments ends cleanly", "negative"),
    "long": ("<10,000 character argument>", "A very long argument is handled", "boundary"),
    "unicode": ("<Unicode argument>", "A Unicode argument is handled", "boundary"),
}
TRACEBACK = re.compile(r"^Traceback \(most recent call last\):|^Node\.js v\d+|^\s+at .+:\d+:\d+\)?$", re.MULTILINE)
CANNOT_START = re.compile(r"ModuleNotFoundError|PackageNotFoundError|ImportError|Cannot find (?:module|package)|"
                          r"ERR_MODULE_NOT_FOUND")
CRASH_SIGNALS = {128 + number for number in (4, 6, 7, 8, 11)}
ARGUMENT_LIBRARY = re.compile(r"^\s*(?:import|from)\s+(?:argparse|click|typer|docopt|fire|optparse)\b", re.MULTILINE)
MAIN_GUARD = re.compile(r"^if __name__\s*==\s*[\"']__main__[\"']", re.MULTILINE)


@dataclass
class Command:
    name: str
    ecosystem: str
    root: str
    argv: list[str]
    file: str


@dataclass
class Probe:
    code: int
    seconds: int
    out: str
    err: str

    @property
    def hung(self) -> bool:
        return self.code in {124, 137} and self.seconds >= PROBE_SECONDS

    @property
    def crashed(self) -> bool:
        return self.code in CRASH_SIGNALS or bool(TRACEBACK.search(self.err) or TRACEBACK.search(self.out))


@dataclass
class Outcome:
    error: str = ""
    blocked: bool = False
    cases: list[TestCase] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)


def run(ctx: StepContext) -> StepResult:
    files, _ = runners.walk(ctx.target)
    manifest = ctx.manifest()
    commands, gaps = find_commands(ctx, files)
    if not commands:
        if "cli" in manifest.app_types or gaps:
            return StepResult(status=StepStatus.UNSUPPORTED, summary="No command that Shrike can start",
                              reason="Only Python console scripts, modules and scripts, and Node bins are supported",
                              coverage_gaps=gaps or ["The command-line interface was not tested"])
        return StepResult(status=StepStatus.SKIPPED, summary="Not a command-line application",
                          reason="No command-line entry point was found")
    if len(commands) > MAX_COMMANDS:
        gaps.append("Not tested, because of the limit per scan: "
                    + ", ".join(command.name for command in commands[MAX_COMMANDS:]))
    outcomes = [(command, _check(ctx, command, files)) for command in commands[:MAX_COMMANDS]]

    cases = [case for _, outcome in outcomes for case in outcome.cases]
    findings = [finding for _, outcome in outcomes for finding in outcome.findings]
    gaps += [gap for _, outcome in outcomes for gap in outcome.gaps]
    errors = [f"{command.name}: {outcome.error}" for command, outcome in outcomes if outcome.error]
    blocked = [case for case in cases if case.status is CaseStatus.BLOCKED]
    reason = "; ".join(errors)
    if any(outcome.error and not outcome.blocked for _, outcome in outcomes):
        status = StepStatus.ERROR
    elif errors:
        status = StepStatus.BLOCKED
    elif findings:
        status = StepStatus.FAILED
    elif blocked:
        status, reason = StepStatus.BLOCKED, f"{len(blocked)} check(s) need network access"
    else:
        status = StepStatus.PASSED
    names = ", ".join(command.name for command, _ in outcomes)
    return StepResult(status=status, reason=reason, cases=cases, findings=findings,
                      summary=f"Ran {names} with {len(PROBES)} kinds of arguments: {len(findings)} problem(s)",
                      coverage_gaps=list(dict.fromkeys(gaps)), metrics={"commands": len(outcomes)})


# --- finding commands ------------------------------------------------------------------------------


def find_commands(ctx: StepContext, files: list[str]) -> tuple[list[Command], list[str]]:
    gaps: list[str] = []
    commands = [*_console_scripts(ctx, files), *_node_bins(ctx.target, files, gaps)]
    covered = {command.root for command in commands if command.ecosystem == "python"}
    roots = {parent(path) for path in files if PurePosixPath(path).name in runners.PYTHON_ROOTS} | {"."}
    for path in files:
        name = PurePosixPath(path).name
        if not name.endswith(".py") or re.search(r"(?:^|/)(?:tests?|examples|docs|scripts)/", path) \
                or name in {"setup.py", "manage.py", "conftest.py"} or name.startswith("test_"):
            continue
        root = parent(path)
        while root not in roots:
            root = parent(root)
        if root in covered:
            continue  # the declared console script is the interface; the rest are internals
        text = read_text(ctx.target, path)
        inner = path if root == "." else path.removeprefix(f"{root}/")
        if name == "__main__.py" and "/" in inner:
            module = parent(inner).removeprefix("src/").replace("/", ".")
            commands.append(Command(f"python -m {module}", "python", root, ["python", "-m", module], path))
        elif ARGUMENT_LIBRARY.search(text) and MAIN_GUARD.search(text):
            commands.append(Command(f"python {inner}", "python", root, ["python", inner], path))
    return commands, gaps


def _console_scripts(ctx: StepContext, files: list[str]) -> list[Command]:
    found: dict[tuple[str, str], tuple[str, str]] = {}
    for path in files:
        if PurePosixPath(path).name != "pyproject.toml":
            continue
        data = read_toml(ctx.target, path)
        poetry = table(table(data.get("tool")).get("poetry"))
        for name, spec in {**table(poetry.get("scripts")), **table(table(data.get("project")).get("scripts"))}.items():
            spec = table(spec).get("callable", "") if isinstance(spec, dict) else spec
            if isinstance(spec, str):
                found[parent(path), name] = (spec, path)
    # Discovery also reads setup.py and setup.cfg.
    for item in ctx.manifest().entry_points:
        if item.file and item.detail.startswith("console script "):
            found.setdefault((parent(item.file), item.name), (item.detail.removeprefix("console script "), item.file))
    commands = []
    for (root, name), (spec, path) in sorted(found.items()):
        spec = spec.partition("[")[0].strip()
        if re.fullmatch(r"[\w.]+:[\w.]+", spec):
            commands.append(Command(name, "python", root, ["python", "-c", CONSOLE_SCRIPT, name, spec],
                                    _source_of(ctx.target, root, spec) or path))
    return commands


def _source_of(target: Path, root: str, spec: str) -> str | None:
    module = spec.partition(":")[0].replace(".", "/")
    for candidate in (f"{module}.py", f"{module}/__init__.py", f"src/{module}.py", f"src/{module}/__init__.py"):
        if has_file(target, join(root, candidate)):
            return join(root, candidate)
    return None


def _node_bins(target: Path, files: list[str], gaps: list[str]) -> list[Command]:
    commands = []
    for path in files:
        if PurePosixPath(path).name != "package.json":
            continue
        data, root = read_json(target, path), parent(path)
        bins = data.get("bin")
        if isinstance(bins, str):
            bins = {str(data.get("name", "bin")).split("/")[-1]: bins}
        for name, file in sorted(table(bins).items()):
            inner = PurePosixPath(str(file)).as_posix()
            if not has_file(target, join(root, inner)):
                gaps.append(f"{name} was not tested: {inner} does not exist, so the package probably needs a build")
                continue
            commands.append(Command(name, "node", root, ["node", f"./{inner}"], join(root, inner)))
    return commands


# --- running and judging ---------------------------------------------------------------------------


def _check(ctx: StepContext, command: Command, files: list[str]) -> Outcome:
    if command.ecosystem == "python":
        suites, _ = runners.python_suites(ctx.target, files)
        # The same package list as the test step, so one approved install serves both.
        extra = ["pytest"] if any(s.root == command.root and s.runner == "pytest" for s in suites) else []
        deps = runners.python_dependencies(ctx.target, command.root, files, extra)
    else:
        deps = runners.node_dependencies(ctx.target, command.root, files)
    try:
        folder = runners.install(ctx, AGENT, deps) if deps.runtime else runners.installed(ctx, deps)
    except InstallError as error:
        return Outcome(runners.clean(str(error)), error.blocked, gaps=[f"{command.name} was not tested"])

    slug = f"cli-{fingerprint_of(command.name, command.root)[:10]}"
    output = runners.fresh_dir(ctx, f"output/{AGENT}/{slug}")
    env = {"PYTHONPATH": runners.python_path(command.root)} if command.ecosystem == "python" else {}
    ran = runners.execute(ctx, AGENT, slug, command.ecosystem, command.root,
                          ["sh", "-c", HARNESS, "shrike", *command.argv],
                          f"Try {command.name} with {len(PROBES)} kinds of arguments, without network access",
                          deps=folder, output=output, env=env, timeout_s=PROBE_SECONDS * len(PROBES) * 2 + 120,
                          project=folder is not None and command.ecosystem == "python"
                          and runners.is_package(ctx.target, command.root))
    not_tested = [f"{command.name} was not fully tested", *deps.gaps]
    if ran.timed_out or ran.truncated:
        return Outcome("the checks did not finish in time", gaps=not_tested)
    if ran.exit_code == runners.SETUP_FAILED:
        return Outcome("the container could not be prepared", gaps=not_tested)
    try:
        probes = {name: _read(output, name) for name in PROBES}
    except ReportError as error:
        return Outcome(str(error), gaps=not_tested)

    transcript = "\n".join(
        f"$ {command.name} {PROBES[name][0]}\n[exit code {probe.code} after {probe.seconds} s]\n"
        f"--- stdout\n{probe.out[:8000]}\n--- stderr\n{probe.err[:8000]}\n" for name, probe in probes.items())
    evidence = ctx.evidence("reproduction", f"What {command.name} printed for each kind of argument",
                            f"cli_behaviour/{slug}.txt", runners.clean(transcript))
    start = probes["help"]
    if start.code and CANNOT_START.search(start.err):
        return Outcome(f"it could not start: {_last_line(start)}", gaps=not_tested)
    outcome = Outcome(gaps=deps.gaps)
    server = bool(SERVER_TYPES & set(ctx.manifest().app_types))
    for name, probe in probes.items():
        _judge(outcome, command, name, probe, evidence, server)
    return outcome


def _read(output: Path, name: str) -> Probe:
    code, _, seconds = runners.read_output(output, f"{name}.code").strip().partition(" ")
    if not code.isdigit() or not seconds.isdigit():
        raise ReportError("The exit code of a check could not be read")
    return Probe(int(code), int(seconds), runners.read_output(output, f"{name}.out"),
                 runners.read_output(output, f"{name}.err"))


def _last_line(probe: Probe) -> str:
    lines = [line.strip() for line in (probe.err or probe.out).splitlines() if line.strip()]
    errors = [line for line in lines if re.match(r"[\w.]*(?:Error|Exception)\b", line)]
    return runners.clean((errors or lines or ["no output"])[-1])[:300]


def _judge(outcome: Outcome, command: Command, name: str, probe: Probe, evidence: Evidence, server: bool) -> None:
    shown, title, category = PROBES[name]
    problem, severity, advice = _problem(name, probe)
    status = CaseStatus.FAILED if problem else CaseStatus.PASSED
    detail = problem or f"Exit code {probe.code}"
    if problem and probe.crashed and runners.NO_NETWORK.search(_last_line(probe)):
        status, detail = CaseStatus.BLOCKED, f"Needs network access, which the sandbox does not give: {_last_line(probe)}"
        outcome.gaps.append(f"{command.name} {shown} needs network access")
    elif name == "empty" and probe.hung and server:
        status, detail = CaseStatus.PARTIAL, f"Still running after {PROBE_SECONDS} s, as a server would"
    elif name == "version" and not problem and (probe.code or not (probe.out + probe.err).strip()):
        status, detail = CaseStatus.SKIPPED, "The program has no --version option"
    identity = fingerprint_of("cli.behaviour", command.root, command.name, name)
    outcome.cases.append(TestCase(case_id=f"CLI-{identity[:10]}", title=f"{command.name}: {title}", category=category,
                                  status=status, detail=detail, evidence=[evidence],
                                  duration_ms=probe.seconds * 1000))
    if status is not CaseStatus.FAILED:
        return
    outcome.findings.append(Finding(
        fingerprint=identity, kind=FindingKind.FUNCTIONAL, category="FUNCTIONAL",
        title=f"{command.name} {shown}: {problem}"[:200], severity=severity, confidence=Confidence.HIGH,
        status=FindingStatus.VERIFIED, status_reason="Observed by running the program in an isolated container",
        scanner="shrike-cli", rule_id=f"cli-{name}", file=command.file,
        impact="People and scripts that use the command get a wrong or confusing result.",
        recommendation=advice, evidence=[evidence]))


def _problem(name: str, probe: Probe) -> tuple[str, Severity, str]:
    """What is wrong ("" if nothing is), how much it matters, and what to do about it."""
    basic = name in {"help", "empty"}
    if probe.hung:
        return (f"does not finish within {PROBE_SECONDS} seconds", Severity.MEDIUM if name != "empty" else Severity.LOW,
                "Do not wait for input that cannot arrive; stop with an error when stdin is closed.")
    if probe.crashed:
        return (f"crashes with an unhandled error ({_last_line(probe)[:120]})", Severity.MEDIUM if basic else Severity.LOW,
                "Catch the error, print a short message on stderr and exit with a nonzero code.")
    if name == "help":
        if probe.code:
            return f"exits with code {probe.code} instead of 0", Severity.LOW, "Exit with code 0 after printing help."
        if not (probe.out + probe.err).strip():
            return "prints nothing", Severity.LOW, "Print a description of the options."
    if name == "unknown":
        if probe.code == 0:
            return ("is accepted and exits with code 0", Severity.LOW,
                    "Reject unknown options with a nonzero exit code, so that typing mistakes are noticed.")
        if not probe.err.strip():
            where = "is reported on stdout, not stderr" if probe.out.strip() else "fails without any message"
            return where, Severity.LOW, "Print errors on stderr, so that they do not mix with the program's output."
    return "", Severity.INFO, ""
