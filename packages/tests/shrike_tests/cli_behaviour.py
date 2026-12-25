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
MAX_SUBCOMMANDS = 10  # of each program
PROBE_SECONDS = 20
SUBCOMMAND_SECONDS = 10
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
PROBE = """
probe() {
  name=$1; shift
  start=$(date +%s)
  ( ulimit -f 200000; exec timeout -k 2 "$LIMIT" "$@" ) </dev/null >/tmp/stdout 2>/tmp/stderr
  code=$?
  echo "$code $(( $(date +%s) - start ))" >"/out/$name.code"
  head -c 60000 /tmp/stdout >"/out/$name.out"; head -c 60000 /tmp/stderr >"/out/$name.err"
}
"""
HARNESS = PROBE + """
probe help "$@" --help
probe version "$@" --version
probe unknown "$@" --shrike-unknown-flag
probe empty "$@"
probe long "$@" "$(head -c 10000 /dev/zero | tr '\\0' A)"
probe unicode "$@" "$(printf 'na\\303\\257ve \\346\\227\\245\\346\\234\\254 \\360\\237\\246\\205 \\342\\200\\256x')"
"""
# NAMES come from the program's own help. They are checked first and have no spaces.
SUBCOMMANDS = PROBE + """
number=0
for item in $NAMES; do
  number=$((number + 1))
  probe "help$number" "$@" "$item" --help
  probe "unknown$number" "$@" "$item" --shrike-unknown-flag
done
"""
MISSING = PROBE + """
number=0
for item in $NAMES; do number=$((number + 1)); probe "missing$number" "$@" "$item"; done
"""
PROBES = {  # name -> (what is shown, title, category)
    "help": ("--help", "--help explains the program", "cli"),
    "version": ("--version", "--version reports a version", "cli"),
    "unknown": ("--shrike-unknown-flag", "An unknown flag is rejected", "negative"),
    "empty": ("(no arguments, stdin closed)", "Running without arguments ends cleanly", "negative"),
    "long": ("<10,000 character argument>", "A very long argument is handled", "boundary"),
    "unicode": ("<Unicode argument>", "A Unicode argument is handled", "boundary"),
}
MISSING_PROBE = ("(required arguments missing)", "Missing arguments are reported", "negative")
SUBCOMMAND_NAME = re.compile(r"[A-Za-z][\w:-]{0,39}")
NOT_ARGUMENTS = {"ARGS", "COMMAND", "COMMANDS", "FLAGS", "OPTIONS", "SUBCOMMAND"}
UNKNOWN_COMMAND = re.compile(r"invalid choice|no such command|(?:unknown|unrecognized|invalid) (?:sub)?command", re.IGNORECASE)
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
    limit: int = PROBE_SECONDS

    @property
    def hung(self) -> bool:
        return self.code in {124, 137} and self.seconds >= self.limit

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
    subcommands: int = 0


def run(ctx: StepContext) -> StepResult:
    files, _ = runners.walk(ctx.target)
    manifest = ctx.manifest()
    commands, gaps = find_commands(ctx, files)
    if "cli" in manifest.app_types:
        gaps += _compiled(ctx.target, files)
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
    tried = sum(outcome.subcommands for _, outcome in outcomes)
    return StepResult(status=status, reason=reason, cases=cases, findings=findings,
                      summary=f"Ran {names} with {len(PROBES)} kinds of arguments and {tried} subcommand(s): "
                              f"{len(findings)} problem(s)",
                      coverage_gaps=list(dict.fromkeys(gaps)), metrics={"commands": len(outcomes), "subcommands": tried})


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


def _compiled(target: Path, files: list[str]) -> list[str]:
    """Programs that must be compiled first, which Shrike does only for tests."""
    found = {}
    for path in files:
        name = PurePosixPath(path).name
        if name.endswith(".go") and not name.endswith("_test.go") and re.search(
                r"^package main\b", read_text(target, path), re.MULTILINE):
            found["Go"] = path
        elif path.endswith("src/main.rs") or re.search(r"(?:^|/)src/bin/.*\.rs$", path):
            found["Rust"] = path
        elif re.search(r"\.(?:cs|fs|vb)proj$", name) and re.search(
                r"<OutputType>\s{0,9}Exe\b", read_text(target, path), re.IGNORECASE):
            found[".NET"] = path
        elif name.endswith((".java", ".kt")) and "/test/" not in path and re.search(
                r"static void main\(|^fun main\(", read_text(target, path), re.MULTILINE):
            found["Java"] = path
    return [f"{language} command-line programs such as {path} were not tested: Shrike builds them only to run their tests"
            for language, path in sorted(found.items())]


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
        tested = next((suite for suite in runners.python_suites(ctx.target, files) if suite.home == command.root), None)
        # The same package list as the test step, so one approved install serves both.
        deps = runners.suite_dependencies(ctx.target, command.root, files, tested.runner) if tested \
            else runners.python_dependencies(ctx.target, command.root, files)
    else:
        deps = runners.node_dependencies(ctx.target, command.root, files)
    try:
        folder = runners.install(ctx, AGENT, deps) if deps.runtime else runners.installed(ctx, deps)
    except InstallError as error:
        return Outcome(runners.clean(str(error)), error.blocked, gaps=[f"{command.name} was not tested"])

    slug = f"cli-{fingerprint_of(command.name, command.root)[:10]}"
    not_tested = [f"{command.name} was not fully tested", *deps.gaps]
    try:
        probes = _probe(ctx, command, folder, slug, HARNESS, list(PROBES), PROBE_SECONDS,
                        f"Try {command.name} with {len(PROBES)} kinds of arguments, without network access")
    except ReportError as error:
        return Outcome(str(error), gaps=not_tested)

    evidence = _transcript(ctx, command, slug, [(PROBES[name][0], probe) for name, probe in probes.items()])
    start = probes["help"]
    if start.code and CANNOT_START.search(start.err):
        return Outcome(f"it could not start: {_last_line(start)}", gaps=not_tested)
    outcome = Outcome(gaps=deps.gaps)
    server = bool(SERVER_TYPES & set(ctx.manifest().app_types))
    for name, probe in probes.items():
        _judge(outcome, command, name, probe, evidence, server)
    explained = start.out or start.err
    if needs_arguments(explained) and not probes["empty"].hung:
        _judge(outcome, command, "missing", probes["empty"], evidence, server)
    names = subcommands(explained, command.name)
    if len(names) > MAX_SUBCOMMANDS:
        outcome.gaps.append(f"{len(names) - MAX_SUBCOMMANDS} subcommands of {command.name} were not tested: "
                            f"{', '.join(names[MAX_SUBCOMMANDS:])[:500]}")
    if names and not start.code:
        _check_subcommands(ctx, command, folder, slug, names[:MAX_SUBCOMMANDS], outcome, server)
    return outcome


def _check_subcommands(ctx: StepContext, command: Command, folder: Path | None, slug: str, names: list[str],
                       outcome: Outcome, server: bool) -> None:
    kinds = [f"{kind}{number}" for number in range(1, len(names) + 1) for kind in ("help", "unknown")]
    try:
        found = _probe(ctx, command, folder, f"{slug}-sub", SUBCOMMANDS, kinds, SUBCOMMAND_SECONDS,
                       f"Try --help and an unknown option with {len(names)} subcommands of {command.name}, without "
                       "network access", names)
        probes: dict[tuple[str, str], Probe] = {}
        for number, name in enumerate(names, 1):
            shown = found[f"help{number}"]
            if shown.code and UNKNOWN_COMMAND.search(shown.err + shown.out):
                continue  # a word in the help text that is not a subcommand
            probes[name, "help"], probes[name, "unknown"] = shown, found[f"unknown{number}"]
        demanding = [name for name, kind in probes if kind == "help"
                     and needs_arguments(probes[name, kind].out or probes[name, kind].err, name)]
        if demanding:
            found = _probe(ctx, command, folder, f"{slug}-missing", MISSING,
                           [f"missing{number}" for number in range(1, len(demanding) + 1)], SUBCOMMAND_SECONDS,
                           f"Try {len(demanding)} subcommands of {command.name} without their required arguments, "
                           "without network access", demanding)
            probes |= {(name, "missing"): found[f"missing{number}"] for number, name in enumerate(demanding, 1)}
    except ReportError as error:
        outcome.error = f"its subcommands: {error}"
        outcome.gaps.append(f"The subcommands of {command.name} were not fully tested")
        return
    outcome.subcommands = len({name for name, _ in probes})
    if not probes:
        return
    evidence = _transcript(ctx, command, f"{slug}-sub", [
        (f"{name} {'' if kind == 'missing' else PROBES[kind][0]}", probe) for (name, kind), probe in probes.items()])
    for (name, kind), probe in probes.items():
        _judge(outcome, command, kind, probe, evidence, server, name)


def _probe(ctx: StepContext, command: Command, folder: Path | None, slug: str, script: str, kinds: list[str],
           seconds: int, purpose: str, names: list[str] | None = None) -> dict[str, Probe]:
    output = runners.fresh_dir(ctx, f"output/{AGENT}/{slug}")
    env = {"LIMIT": str(seconds), "NAMES": " ".join(names or [])}
    if command.ecosystem == "python":
        env["PYTHONPATH"] = runners.python_path(command.root)
    ran = runners.execute(ctx, AGENT, slug, command.ecosystem, command.root,
                          ["sh", "-c", script, "shrike", *command.argv], purpose, deps=folder, output=output, env=env,
                          timeout_s=seconds * len(kinds) * 2 + 120,
                          project=folder is not None and command.ecosystem == "python"
                          and runners.is_package(ctx.target, command.root))
    if ran.timed_out or ran.truncated:
        raise ReportError("the checks did not finish in time")
    if ran.exit_code == runners.SETUP_FAILED:
        raise ReportError("the container could not be prepared")
    return {kind: _read(output, kind, seconds) for kind in kinds}


def _transcript(ctx: StepContext, command: Command, slug: str, probes: list[tuple[str, Probe]]) -> Evidence:
    text = "\n".join(f"$ {command.name} {shown}\n[exit code {probe.code} after {probe.seconds} s]\n"
                     f"--- stdout\n{probe.out[:8000]}\n--- stderr\n{probe.err[:8000]}\n" for shown, probe in probes)
    return ctx.evidence("reproduction", f"What {command.name} printed for each kind of argument",
                        f"cli_behaviour/{slug}.txt", runners.clean(text))


# --- reading help texts ----------------------------------------------------------------------------


def _usage(text: str) -> tuple[str, bool]:
    """The first usage line, and whether it is written the way argparse does."""
    lines = [line[:1000].strip(" \t│|") for line in text.splitlines()[:200]]
    for index, line in enumerate(lines):
        if line[:6].lower() != "usage:":
            continue
        rest = lines[index + 1:]
        if not line[6:].strip():  # the forms follow, one on each line
            return next((item for item in rest[:2] if item), ""), False
        end = next((number for number, item in enumerate(rest) if not item or item.endswith(":")), len(rest))
        return " ".join([line[6:].strip(), *rest[:end]])[:5000], line.startswith("usage")
    return "", False


def needs_arguments(text: str, subcommand: str = "") -> bool:
    """Whether the usage line names something that must be given. False if that is not clear."""
    usage, argparse = _usage(text)
    if re.search(r"[|()]|\{[^}]*\}\s*\.\.\.", usage):
        return False  # alternatives, or a choice of subcommands
    for _ in range(20):
        usage, changed = re.subn(r"\[[^\[\]]*\]", " ", usage)
        if not changed:
            break
    words = usage.split()
    if subcommand:
        if subcommand not in words:
            return False
        words = words[len(words) - words[::-1].index(subcommand):]
    else:
        words = words[3 if words[1:2] == ["-m"] else 1:]
    names = [word.removesuffix("...").strip("<>") for word in words]
    if any(name.upper() in NOT_ARGUMENTS for name in names):
        return False
    return any(re.match(r"<\w|\{\w|[A-Z][A-Z0-9_-]+(?:\.\.\.)?$", word) or (argparse and re.match(r"-{0,2}\w", word))
               for word in words)


def subcommands(text: str, program: str = "") -> list[str]:
    """Names that a help text lists as subcommands, in the styles of the common argument libraries."""
    choice = re.search(r"\{([\w,:-]{1,2000})\}\s*\.\.\.", _usage(text)[0])
    if choice:
        found = choice.group(1).split(",")
    else:
        found, indent = [], None
        for raw in text.splitlines()[:2000]:
            line = raw[:300].replace("│", " ").rstrip()
            if re.fullmatch(r"[^\w\s]*\s*(?:[A-Za-z]+ ){0,3}(?:sub)?commands(?: are)?:?[^\w]*", line, re.IGNORECASE):
                indent = 0
                continue
            if indent is None or not line.strip():
                continue
            here = len(line) - len(line.lstrip())
            if not here or line.lstrip()[0] in "╰╭+":
                indent = None  # the next section
            elif not indent or here == indent:
                indent = here
                words = line.split()
                if len(words) > 1 and (words[0] == program or re.search(r"\.(?:js|py)$", words[0])):
                    words = words[1:]
                found.append(words[0].split("|")[0].rstrip(","))
    names = [name for name in dict.fromkeys(found) if SUBCOMMAND_NAME.fullmatch(name)]
    return [name for name in names if name not in {"help", "completion", "completions"}]


# --- judging ---------------------------------------------------------------------------------------


def _read(output: Path, name: str, limit: int) -> Probe:
    code, _, seconds = runners.read_output(output, f"{name}.code").strip().partition(" ")
    if not code.isdigit() or not seconds.isdigit():
        raise ReportError("The exit code of a check could not be read")
    return Probe(int(code), int(seconds), runners.read_output(output, f"{name}.out"),
                 runners.read_output(output, f"{name}.err"), limit)


def _last_line(probe: Probe) -> str:
    lines = [line.strip() for line in (probe.err or probe.out).splitlines() if line.strip()]
    errors = [line for line in lines if re.match(r"[\w.]*(?:Error|Exception)\b", line)]
    return runners.clean((errors or lines or ["no output"])[-1])[:300]


def _judge(outcome: Outcome, command: Command, name: str, probe: Probe, evidence: Evidence, server: bool,
           subcommand: str = "") -> None:
    shown, title, category = PROBES.get(name, MISSING_PROBE)
    program = f"{command.name} {subcommand}".strip()
    problem, severity, advice = _problem(name, probe)
    status = CaseStatus.FAILED if problem else CaseStatus.PASSED
    detail = problem or f"Exit code {probe.code}"
    if problem and probe.crashed and runners.NO_NETWORK.search(_last_line(probe)):
        status, detail = CaseStatus.BLOCKED, f"Needs network access, which the sandbox does not give: {_last_line(probe)}"
        outcome.gaps.append(f"{program} {shown} needs network access")
    elif name in {"empty", "unknown", "missing"} and probe.hung and server and (name == "empty" or subcommand):
        status, detail = CaseStatus.PARTIAL, f"Still running after {probe.limit} s, as a server would"
    elif name == "version" and not problem and (probe.code or not (probe.out + probe.err).strip()):
        status, detail = CaseStatus.SKIPPED, "The program has no --version option"
    identity = fingerprint_of("cli.behaviour", command.root, command.name, *([subcommand] if subcommand else []), name)
    outcome.cases.append(TestCase(case_id=f"CLI-{identity[:10]}", title=f"{program}: {title}", category=category,
                                  status=status, detail=detail, evidence=[evidence],
                                  duration_ms=probe.seconds * 1000))
    if status is not CaseStatus.FAILED:
        return
    outcome.findings.append(Finding(
        fingerprint=identity, kind=FindingKind.FUNCTIONAL, category="FUNCTIONAL",
        title=f"{program} {shown}: {problem}"[:200], severity=severity, confidence=Confidence.HIGH,
        status=FindingStatus.VERIFIED, status_reason="Observed by running the program in an isolated container",
        scanner="shrike-cli", rule_id=f"cli-{name}", file=command.file,
        impact="People and scripts that use the command get a wrong or confusing result.",
        recommendation=advice, evidence=[evidence]))


def _problem(name: str, probe: Probe) -> tuple[str, Severity, str]:
    """What is wrong ("" if nothing is), how much it matters, and what to do about it."""
    basic = name in {"help", "empty", "missing"}
    if probe.hung:
        return (f"does not finish within {probe.limit} seconds", Severity.MEDIUM if name != "empty" else Severity.LOW,
                "Do not wait for input that cannot arrive; stop with an error when stdin is closed.")
    if probe.crashed:
        return (f"crashes with an unhandled error ({_last_line(probe)[:120]})", Severity.MEDIUM if basic else Severity.LOW,
                "Catch the error, print a short message on stderr and exit with a nonzero code.")
    if name == "help":
        if probe.code:
            return f"exits with code {probe.code} instead of 0", Severity.LOW, "Exit with code 0 after printing help."
        if not (probe.out + probe.err).strip():
            return "prints nothing", Severity.LOW, "Print a description of the options."
    if name in {"unknown", "missing"}:
        if name == "missing" and probe.code == 0:
            if re.search(r"\busage\b", probe.out + probe.err, re.IGNORECASE):
                return "", Severity.INFO, ""  # it explains itself instead, which is a common choice
            return ("are accepted silently: the exit code is 0", Severity.LOW,
                    "Name the missing argument on stderr and exit with a nonzero code.")
        if probe.code == 0:
            return ("is accepted and exits with code 0", Severity.LOW,
                    "Reject unknown options with a nonzero exit code, so that typing mistakes are noticed.")
        if not probe.err.strip():
            where = "is reported on stdout, not stderr" if probe.out.strip() else "fails without any message"
            return where, Severity.LOW, "Print errors on stderr, so that they do not mix with the program's output."
    return "", Severity.INFO, ""
