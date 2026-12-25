"""Shared plumbing for the static scanner steps.

The scanned project is hostile. Everything here exists to stop it hiding findings from a scanner, making a
scanner run its code or reach the network, or getting its secrets copied into Shrike's own files.
"""

from __future__ import annotations

import json
import os
import re
import threading
from collections import Counter
from collections.abc import Collection, Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import yaml

from shrike.context import StepContext
from shrike.contracts import (
    Confidence,
    Evidence,
    Finding,
    Severity,
    StepResult,
    StepStatus,
    ToolRequest,
    fingerprint_of,
)
from shrike.paths import is_remote, real
from shrike.redaction import MASK, redact

AGENT = "security"
RULES = real(Path(__file__)).parent / "rules"
MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_EXCLUDES = 100
INSTALLED = ("node_modules", "site-packages")  # where package managers put other people's code
_last = threading.local()  # the file read last by each thread; see file_lines


class ToolFailure(Exception):
    """The scanner crashed, timed out or gave unusable output. The step must finish as ERROR."""


# --- files -----------------------------------------------------------------------------------------


@dataclass
class Tree:
    """Regular files inside the target, plus everything that was deliberately left out."""

    files: list[str] = field(default_factory=list)
    links: list[str] = field(default_factory=list)
    installed: list[str] = field(default_factory=list)  # see INSTALLED
    unreadable: list[str] = field(default_factory=list)
    git: bool = False

    def gaps(self) -> list[str]:
        return [*listed("Links are not followed", self.links),
                *listed("Installed third-party packages are not scanned as project source", self.installed),
                *listed("Directories could not be read", self.unreadable)]


def is_link(path: Path) -> bool:
    return path.is_symlink() or path.is_junction()


def walk(target: Path) -> Tree:
    tree = Tree()

    def unreadable(error: OSError) -> None:
        tree.unreadable.append(Path(error.filename or target).name)

    for directory, folders, names in os.walk(target, onerror=unreadable):
        base = Path(directory)
        keep = []
        for name in sorted(folders):
            path = base / name
            relative = path.relative_to(target).as_posix()
            if is_link(path):
                tree.links.append(relative)
            elif name == ".git":
                tree.git = True
            elif name in INSTALLED:
                tree.installed.append(relative)
            else:
                keep.append(name)
        folders[:] = keep
        for name in sorted(names):
            path = base / name
            relative = path.relative_to(target).as_posix()
            if is_link(path):
                tree.links.append(relative)
            elif path.is_file():
                tree.files.append(relative)
    return tree


def relative_path(ctx: StepContext, reported: str) -> str | None:
    """Turn a scanner's path into one relative to the target. None if it is really elsewhere, or not the project's."""
    path = Path(reported)
    # Opening a network path makes Windows log in to that server. Elsewhere such a name is just an odd file name.
    if os.name == "nt" and is_remote(reported) and not path.is_relative_to(ctx.target):
        return None
    path = path if path.is_absolute() else ctx.target / path
    try:
        if not real(path).is_relative_to(real(ctx.target)):
            return None
        relative = path.relative_to(ctx.target)
        return None if set(relative.parts[:-1]) & set(INSTALLED) else relative.as_posix()
    except (OSError, ValueError):
        return None


def read_text(ctx: StepContext, relative: str, limit: int = MAX_FILE_BYTES) -> str:
    """Contents of a project file, or "" when it is unreadable, too large or outside the target."""
    path = ctx.target / relative
    try:
        if relative_path(ctx, relative) is None or is_link(path) or path.stat().st_size > limit:
            return ""
        data = path.read_bytes()
    except OSError:
        return ""
    encoding = "utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
    return data.decode(encoding, "replace")


def file_lines(ctx: StepContext, relative: str) -> list[str]:
    """The lines of a project file. The last one is kept, because one file can have thousands of findings."""
    try:
        info = (ctx.target / relative).lstat()
    except OSError:
        return []
    key = (str(ctx.target / relative), info.st_mtime_ns, info.st_size)
    if getattr(_last, "key", None) != key:
        _last.lines = read_text(ctx, relative).splitlines()
        _last.key = key
    lines: list[str] = _last.lines
    return lines


def listed(label: str, items: Iterable[str], limit: int = 20) -> list[str]:
    """One coverage-gap line, or none."""
    unique = sorted(set(items))
    if not unique:
        return []
    more = f" and {len(unique) - limit} more" if len(unique) > limit else ""
    return [redact(f"{label} ({len(unique)}): {', '.join(unique[:limit])}{more}")]


# --- masking ---------------------------------------------------------------------------------------

SENSITIVE = r"[\w.-]*(?:passwd|password|passphrase|pwd|secret|token|api[ _-]?key|access[ _-]?key|private[ _-]?key|" \
            r"credential|connection[_-]?string)[\w.-]*"
CODE = {".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".java", ".go"}
# Configuration files do not quote values, so everything after a sensitive name goes.
CONFIG_VALUE = re.compile(rf"(?im)^(.*?{SENSITIVE}[\"']?[ \t]*[:= \t][ \t]*)(\S.*)$")
CODE_VALUE = re.compile(rf"(?i)({SENSITIVE}[\"'\]]*\s*(?::\s*\w+\s*)?(?::=|=|:|,)\s*)([\"'`])(?:(?!\2).)+\2")
STATED = re.compile(rf"(?i)({SENSITIVE}\s*(?:is|:|=)\s*)[^\s\"'`]{{4,}}")
# Any quoted run of letters and digits without spaces may be a key, whatever the variable is called.
OPAQUE = re.compile(r"([\"'`])(?=[^\"'`\s]*\d)(?=[^\"'`\s]*[A-Za-z])(?![a-z]+://)[^\"'`\s]{12,}\1")
OPAQUE_WORD = re.compile(r"([\"'`])(?=[\w+=-]*\d)(?=[\w+=-]*[A-Za-z])[\w+=-]{16,}\1")  # not a path
LONG = re.compile(r"[A-Za-z0-9+/=_-]{40,}")


def mask(text: str, code: bool = False) -> str:
    """Stronger than redact(): used wherever project text could be copied into Shrike's files."""
    text = redact(text)
    text = CODE_VALUE.sub(rf"\1\2{MASK}\2", text)
    text = STATED.sub(rf"\1{MASK}", text) if code else CONFIG_VALUE.sub(rf"\1{MASK}", text)
    return LONG.sub(MASK, OPAQUE.sub(rf"\1{MASK}\1", text))


def source_evidence(ctx: StepContext, step: str, fingerprint: str, relative: str, line: int | None,
                    context: int = 2) -> list[Evidence]:
    lines = file_lines(ctx, relative)
    if not line or not 0 < line <= len(lines):
        return []
    first = max(1, line - context)
    code = Path(relative).suffix.lower() in CODE
    # Mask before numbering, one line at a time, so line numbers stay right.
    shown = [f"{number:>6}  {mask(text[:400], code)}"
             for number, text in enumerate(lines[first - 1:line + context], first)]
    return [ctx.evidence("source", f"{relative}:{line}", f"{step}/{fingerprint[:20]}.txt",
                         f"{relative}\n" + "\n".join(shown) + "\n")]


def mask_log(text: str, target: Path | None = None) -> str:
    """Mask a tool's own messages but keep file paths readable. Trivy quotes the offending source as cause=."""
    if target:  # shorten to project-relative paths; OSV-Scanner leaves out the leading drive or slash
        posix, native = target.as_posix(), str(target)
        for prefix in (posix, posix.partition(":")[2] or posix, native.replace("\\", "\\\\"), native):
            text = text.replace(f"{prefix}/", "").replace(f"{prefix}\\", "")
        text = text.replace(f"{(posix.partition(':')[2] or posix).lstrip('/')}/", "")

    def long_run(match: re.Match[str]) -> str:
        parts = match[0].split("/")
        return match[0] if len(parts) > 3 and max(map(len, parts)) < 30 else MASK

    text = redact(re.sub(r'cause="(?:[^"\\\\]|\\\\.)*"', 'cause="..."', text))
    return LONG.sub(long_run, OPAQUE_WORD.sub(rf"\1{MASK}\1", CODE_VALUE.sub(rf"\1\2{MASK}\2", text)))


class Fingerprints:
    """Stable identity: what was found and where, not the line number. Repeats get a counter."""

    def __init__(self) -> None:
        self._seen: Counter[tuple[str, ...]] = Counter()

    def __call__(self, *parts: str) -> str:
        self._seen[parts] += 1
        return fingerprint_of(*parts, self._seen[parts])


def line_text(ctx: StepContext, relative: str, line: int | None) -> str:
    lines = file_lines(ctx, relative)
    return " ".join(lines[line - 1].split()) if line and 0 < line <= len(lines) else ""


# --- running a tool --------------------------------------------------------------------------------


@dataclass
class Report:
    data: Any
    exit_code: int
    stderr: str


def neutral(ctx: StepContext, name: str, content: str = "") -> str:
    """A policy file under Shrike's control, so a tool never falls back to one from the project."""
    ctx.store.save_text(ctx.scan_id, f"scanners/{name}", content)
    return str(real(ctx.run_dir / "scanners" / name))


def run_tool(ctx: StepContext, tool: str, args: Sequence[str], output_flag: str, name: str, purpose: str,
             accept: Collection[int], *, target: Path | None = None, timeout_s: int = 1500,
             env: dict[str, str] | None = None, subject: Sequence[str] | None = None) -> Report:
    """Run a scanner that writes JSON to a file. `accept` lists the exit codes that mean "it completed".
    `subject` replaces the last argument, which is otherwise the folder to scan.

    With any other code `data` is None, and the caller decides what the code means. The raw report and logs may
    quote project source, so the report is deleted once parsed and the logs are masked in place.
    """
    raw = real(ctx.run_dir / "scanners" / f"{name}.raw.json")
    raw.parent.mkdir(parents=True, exist_ok=True)
    raw.unlink(missing_ok=True)  # a report left by an earlier attempt must never be taken for this one
    request = ToolRequest(agent=AGENT, tool=tool, purpose=purpose, timeout_s=timeout_s, env=env or {},
                          args=[*args, output_flag, str(raw), *(subject or [str(target or ctx.target)])])
    try:
        outcome = ctx.gateway.run(request)
        stderr = mask_log(Path(outcome.stderr_path).read_bytes().decode("utf-8", "replace"), ctx.target)
        if outcome.timed_out:
            raise ToolFailure(f"{tool} did not finish within {timeout_s} seconds")
        if outcome.truncated:
            raise ToolFailure(f"{tool} produced too much output and was stopped")
        if outcome.exit_code not in accept:
            if raw.is_file():  # some tools explain the failure only in the report
                stderr += "\n" + mask(raw.read_bytes()[:2000].decode("utf-8", "replace"))
            return Report(None, outcome.exit_code, stderr)
        try:
            return Report(json.loads(raw.read_text(encoding="utf-8")), outcome.exit_code, stderr)
        except (OSError, ValueError) as error:
            raise ToolFailure(f"{tool} exited with {outcome.exit_code} but its report is missing or is not "
                              f"valid JSON ({type(error).__name__})") from error
    finally:
        raw.unlink(missing_ok=True)
        for log in (ctx.run_dir / "logs").glob(f"{AGENT}-{tool}-{request.digest[:10]}-*"):
            text = log.read_bytes().decode("utf-8", "replace")
            log.write_text(mask_log(text, ctx.target), encoding="utf-8")


def crashed(tool: str, report: Report) -> ToolFailure:
    detail = " ".join(report.stderr.split())[-400:]
    return ToolFailure(f"{tool} failed with exit code {report.exit_code}: {detail or 'no error message'}")


def output_evidence(ctx: StepContext, name: str, tool: str, data: Any) -> Evidence:
    """Keep what the scanner reported. The caller picks fields that hold no source text, so that advisory ids and
    paths survive; mask() would blank them."""
    return ctx.evidence("scanner_output", f"{tool} output", f"{name}/output.json", json.dumps(data, indent=1))


# --- results ---------------------------------------------------------------------------------------


def failure(title: str, error: ToolFailure, gaps: Sequence[str] = ()) -> StepResult:
    return StepResult(status=StepStatus.ERROR, summary=f"{title} did not complete", reason=redact(str(error)),
                      coverage_gaps=list(gaps))


def finished(summary: str, findings: list[Finding], gaps: Sequence[str], evidence: Sequence[Evidence] = (),
             metrics: dict[str, Any] | None = None) -> StepResult:
    findings.sort(key=lambda item: (-item.severity.rank, item.file or "", item.line or 0, item.rule_id))
    count = f"{len(findings)} finding{'' if len(findings) == 1 else 's'}" if findings else "no findings"
    return StepResult(status=StepStatus.FAILED if findings else StepStatus.PASSED, summary=f"{summary}: {count}",
                      findings=findings, coverage_gaps=list(dict.fromkeys(gaps)),
                      artifacts=[item.artifact for item in evidence if item.artifact], metrics=metrics or {})


def severity_of(value: object, default: Severity = Severity.MEDIUM) -> Severity:
    text = str(value or "").lower()
    return Severity({"moderate": "medium"}.get(text, text)) if text in {*Severity, "moderate"} else default


# --- Semgrep ---------------------------------------------------------------------------------------


def rule_file(ctx: StepContext, rules: str) -> str:
    """Combine a bundled rule directory into one file. Semgrep does not understand the YAML aliases used there."""
    combined = [rule for path in sorted((RULES / rules).glob("*.yaml"))
                for rule in yaml.safe_load(path.read_text(encoding="utf-8"))["rules"]]
    return neutral(ctx, f"rules-{rules}.yaml", json.dumps({"rules": combined}, indent=1))  # JSON is valid YAML


def escape_glob(relative: str) -> str:
    return "/" + re.sub(r"([\\*?\[\]!#])", r"\\\1", relative)


def semgrep(ctx: StepContext, step: str, rules: str, category: str, tree: Tree) -> StepResult:
    """Run one bundled rule directory. Raises ToolFailure."""
    expected = {name for name in tree.files if Path(name).suffix.lower() in CODE}
    # Semgrep follows Windows junctions, so linked directories are excluded by name as well as filtered below.
    linked = [name for name in tree.links if (ctx.target / name).is_dir()]
    excludes = [f"--exclude={escape_glob(name)}" for name in linked[:MAX_EXCLUDES]]
    report = run_tool(ctx, "semgrep", [
        "scan", "--config", rule_file(ctx, rules), "--json", "--quiet", "--metrics", "off", "--disable-version-check",
        # Besides ignoring .gitignore, this stops Semgrep calling git, which would run commands from .git/config.
        "--no-git-ignore",
        "--x-ignore-semgrepignore-files", "--disable-nosem", "--timeout", "30",
        "--max-target-bytes", str(MAX_FILE_BYTES), *(f"--exclude={name}" for name in (*INSTALLED, ".git")), *excludes,
    ], "--output", step, f"Static analysis with bundled {rules} rules", {0},
        env={"PYTHONUTF8": "1", "SEMGREP_SEND_METRICS": "off"})
    if report.data is None:
        raise crashed("semgrep", report)
    try:
        return _semgrep_result(ctx, step, category, tree, expected, report.data)
    except (KeyError, TypeError, AttributeError) as error:
        raise ToolFailure(f"semgrep's report has an unexpected shape ({type(error).__name__})") from error


def _semgrep_result(ctx: StepContext, step: str, category: str, tree: Tree, expected: set[str],
                    data: dict[str, Any]) -> StepResult:
    scanned = {path for item in data["paths"]["scanned"] if (path := relative_path(ctx, item))}
    if expected and not scanned & expected:
        raise ToolFailure(f"semgrep examined none of the {len(expected)} source files")
    problems = []
    for error in data["errors"]:
        kind = error["type"][0] if isinstance(error["type"], list) else error["type"]
        where = relative_path(ctx, error["path"]) if error.get("path") else None
        problems.append(f"{where or 'rules'}: {kind}")
    gaps = [*tree.gaps(), *listed("Source files Semgrep skipped (too large or not recognised)", expected - scanned),
            *listed("Files Semgrep could not fully analyse", problems)]

    best: dict[tuple[str, int, str], tuple[tuple[int, int], dict[str, Any], str]] = {}
    for item in data["results"]:
        relative = relative_path(ctx, item["path"])
        if relative is None:
            continue
        meta = item["extra"]["metadata"]
        rank = (severity_of(meta["severity"]).rank, ["low", "medium", "high"].index(meta["confidence"]))
        # Two rules can describe the same weakness on one line. Keep the more specific one.
        key = (relative, item["start"]["line"], meta["cwe"][0])
        if key not in best or rank > best[key][0]:
            best[key] = (rank, item, relative)
    output = output_evidence(ctx, step, "semgrep", {
        "version": data.get("version"), "errors": problems, "files_scanned": len(scanned),
        "results": [{"rule": item["check_id"].rsplit(".", 1)[-1], "file": name, "line": item["start"]["line"]}
                    for _, item, name in best.values()]})
    fingerprints = Fingerprints()
    findings = []
    for (relative, line, _), (_, item, _) in sorted(best.items(), key=lambda pair: pair[0]):
        meta, rule = item["extra"]["metadata"], item["check_id"].rsplit(".", 1)[-1]
        fingerprint = fingerprints(step, rule, relative, line_text(ctx, relative, line))
        findings.append(Finding(
            fingerprint=fingerprint, category=category, title=meta["title"], severity=severity_of(meta["severity"]),
            confidence=Confidence(meta["confidence"]), scanner="semgrep", rule_id=rule, file=relative, line=line,
            cwe=meta["cwe"], owasp=meta["owasp"], impact=item["extra"]["message"].strip(),
            recommendation=meta["fix"],
            evidence=[*source_evidence(ctx, step, fingerprint, relative, line), output]))
    return finished(f"Semgrep examined {len(scanned)} files", findings, gaps, [output],
                    {"files_scanned": len(scanned), "semgrep_version": data.get("version")})


# --- dependencies ----------------------------------------------------------------------------------

LOCKFILES = {
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "poetry.lock",
    "Pipfile.lock", "uv.lock", "pdm.lock", "pylock.toml", "requirements.txt", "go.mod", "Cargo.lock",
    "composer.lock", "Gemfile.lock", "pom.xml", "gradle.lockfile", "packages.lock.json", "packages.config",
    "pubspec.lock", "mix.lock", "conan.lock", "Package.resolved", "Podfile.lock",
}
# Manifests that only name version ranges, and the files that would pin them.
UNLOCKED = {
    "package.json": {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"},
    "pyproject.toml": {"poetry.lock", "uv.lock", "pdm.lock", "pylock.toml", "requirements.txt"},
    "Pipfile": {"Pipfile.lock"}, "Cargo.toml": {"Cargo.lock"}, "Gemfile": {"Gemfile.lock"},
    "composer.json": {"composer.lock"}, "build.gradle": {"gradle.lockfile"},
    "build.gradle.kts": {"gradle.lockfile"},
}
REQUIREMENTS = re.compile(r"requirements[^/]*\.txt$", re.IGNORECASE)
CVE = re.compile(r"CVE-\d{4}-\d{4,}")


def lockfiles(tree: Tree) -> list[str]:
    return [name for name in tree.files if Path(name).name in LOCKFILES or REQUIREMENTS.search(name)]


def unlocked(ctx: StepContext, tree: Tree) -> list[str]:
    """Manifests that declare dependencies with no lockfile beside them or in a parent directory."""
    present, found = set(tree.files), []
    for name in tree.files:
        path = Path(name)
        wanted = UNLOCKED.get(path.name)
        if not wanted or (path.suffix in {".json", ".toml"} and "ependencies" not in read_text(ctx, name)):
            continue
        if not any((folder / lock).as_posix() in present for folder in path.parents for lock in wanted):
            found.append(name)
    return found


def no_lockfiles(ctx: StepContext, title: str, tree: Tree) -> StepResult:
    if loose := unlocked(ctx, tree):
        return StepResult(status=StepStatus.UNSUPPORTED, summary=f"{title} needs exact dependency versions",
                          reason="Dependencies are declared but there is no lockfile, so their versions are unknown",
                          coverage_gaps=[*tree.gaps(), *listed("Manifests without a lockfile", loose)])
    return StepResult(status=StepStatus.SKIPPED, summary=f"{title}: nothing to check",
                      reason="No dependency manifests or lockfiles were found", coverage_gaps=tree.gaps())


def package_key(purl: str, name: str, ecosystem: str, version: str) -> tuple[str, str, str]:
    """Both SCA tools spell packages and versions differently, so reduce them to one form."""
    kind, body = ecosystem.lower(), name
    if purl.startswith("pkg:"):
        kind, _, body = purl[4:].partition("?")[0].partition("#")[0].partition("/")
        body = unquote(body.rpartition("@")[0] if "@" in body.lstrip("@") else body)
    if kind == "pypi":
        body = re.sub(r"[-_.]+", "-", body)
    version = version.removeprefix("v").split("+")[0]
    while version.endswith(".0"):
        version = version[:-2]
    return kind, body.lower(), version


def canonical_id(identifiers: Iterable[str]) -> str:
    """Smallest CVE, else smallest GHSA, else whatever the database calls it."""
    ids = sorted(set(identifiers))
    return next((i for i in ids if CVE.fullmatch(i)), None) or next(
        (i for i in ids if i.startswith("GHSA-")), None) or ids[0]


@dataclass
class Vulnerability:
    scanner: str
    package: str
    version: str
    ecosystem: str
    purl: str
    file: str
    identifiers: list[str]
    title: str
    severity: str
    fixed: str | None = None
    cvss: float | None = None
    cwe: list[str] = field(default_factory=list)
    note: str = ""


def dependency_findings(items: Iterable[Vulnerability], evidence: Evidence) -> list[Finding]:
    """One finding per package version and advisory. The fingerprint is the same whichever tool reports it."""
    found: dict[str, Finding] = {}
    files: dict[str, set[str]] = {}
    for item in items:
        advisory = canonical_id(item.identifiers)
        key = fingerprint_of("sca", *package_key(item.purl, item.package, item.ecosystem, item.version), advisory)
        files.setdefault(key, set()).add(item.file)
        if key in found:
            continue
        aliases = sorted(set(item.identifiers) - {advisory})
        known = item.severity.lower() in {*Severity, "moderate"}
        found[key] = Finding(
            fingerprint=key, category="SCA", title=f"{item.package} {item.version}: {item.title or advisory}"[:300],
            severity=severity_of(item.severity), confidence=Confidence.LOW if item.note else Confidence.HIGH,
            status_reason=" ".join(filter(None, [
                item.note or "The installed version is in the advisory's affected range.",
                "Whether the vulnerable code is reachable was not assessed.",
                "" if known else "The advisory gives no severity, so medium is assumed."])),
            scanner=item.scanner, rule_id=advisory, cwe=sorted(set(item.cwe)),
            owasp=["A06:2021 - Vulnerable and Outdated Components"], cvss=item.cvss, package=item.package,
            package_version=item.version, fixed_version=item.fixed, advisory=advisory,
            impact=f"Known vulnerability {advisory}" + (f" (also {', '.join(aliases)})" if aliases else ""),
            recommendation=f"Upgrade {item.package} to a fixed version: {item.fixed}" if item.fixed else
            f"No fixed version is listed. Replace {item.package}, or mitigate using the advisory.",
            evidence=[evidence])
    for key, finding in found.items():
        names = sorted(files[key])
        finding.file = names[0]
        if names[1:]:
            finding.impact += f". Also in {', '.join(names[1:10])}"
    return list(found.values())
