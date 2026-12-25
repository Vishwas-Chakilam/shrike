"""Decides which findings are proven. Deterministic checks first; a model may only comment.

VERIFIED needs one of: two independent scanners agreeing on weakness and place, a lockfile that pins the vulnerable
version, or behaviour that was observed at run time and stored as evidence. Severity never changes here, because
the only new input would be text from the repository. Nothing is ever deleted, and nothing here can turn a finding
into a FALSE_POSITIVE: the project can persuade a model, and can make live code look harmless to a simple check.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import tokenize
from collections.abc import Iterator
from pathlib import Path, PurePosixPath
from typing import Any

from shrike import source_state
from shrike.context import LLMError, StepContext
from shrike.contracts import (
    Confidence,
    Evidence,
    Finding,
    FindingKind,
    FindingStatus,
    Model,
    StepResult,
    StepStatus,
)
from shrike.paths import real
from shrike.redaction import MASK, mask_private_keys, redact

MAX_FILE_BYTES = 20 * 1024 * 1024
MAX_SOURCE = 2 * 1024 * 1024
NEARBY_LINES = 2
MAX_REVIEWED = 40
BATCH = 8
OBSERVED_KINDS = {"http", "test_result", "stack_trace", "container_log", "measurement", "reproduction", "screenshot"}
RUNTIME_CATEGORIES = {"DAST", "API", "UI", "FUNCTIONAL", "PERFORMANCE", "CLI", "ACCESSIBILITY"}
INSTRUCTIONS = """You review findings of a defensive security scan for the developers who own the code.
Each item holds a finding and, where available, the source around it. For every finding return its finding_id and:
- impact: one or two sentences on what could go wrong here. Say so if it depends on something you cannot see.
- recommendation: a concrete fix for this code.
- false_positive: true only if the code shown demonstrates that the finding is wrong.
- reasoning: the facts in the code behind your judgement. Do not guess about code you cannot see.
Do not restate or change severity. Do not add findings."""


class ReviewItem(Model):
    finding_id: str
    impact: str = ""
    recommendation: str = ""
    false_positive: bool = False
    reasoning: str = ""


class Review(Model):
    items: list[ReviewItem]


class Entry(Model):
    before: Finding
    after: list[str] = []  # digests of what this step turned `before` into


class Baseline(Model):
    """Lets a repeated run start from the original findings instead of adjusting its own output again."""

    entries: dict[str, Entry] = {}


class Source:
    """Reads files of the target as data, without following links out of it."""

    def __init__(self, root: Path) -> None:
        self.root = real(root)
        self._cache: dict[str, str | None] = {}
        self._counts: dict[str, int | None] = {}
        self._masked: dict[str, list[str]] = {}
        self._pins: dict[str, set[tuple[str, str]] | None] = {}
        self._comments: dict[str, set[int]] = {}

    def text(self, name: str) -> str | None:
        if name not in self._cache:
            self._cache[name] = self._read(name)
        return self._cache[name]

    def _read(self, name: str) -> str | None:
        relative = PurePosixPath(name)
        if relative.is_absolute() or ".." in relative.parts or ":" in name or "\\" in name or "\0" in name:
            return None
        path = self.root
        try:
            for part in relative.parts:
                path /= part
                if path.is_symlink() or path.is_junction():
                    return None
            if not path.is_file() or path.stat().st_size > MAX_FILE_BYTES:
                return None
            return path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None

    def line_count(self, name: str) -> int | None:
        if name not in self._counts:
            text = self.text(name)
            self._counts[name] = None if text is None else text.count("\n") + 1
        return self._counts[name]

    def masked(self, name: str) -> list[str] | None:
        """Lines without secrets. The whole file is masked before anything is cut from it, because half a key or
        a key with line numbers in it is no longer recognisable."""
        text = self.text(name)
        if text is None or len(text) > MAX_SOURCE:
            return None
        if name not in self._masked:
            lines = redact(mask_private_keys(text, keep_lines=True)).split("\n")
            total = text.count("\n") + 1
            # If a masked secret spanned lines, the numbers are off and nothing can be shown reliably.
            self._masked[name] = lines if len(lines) == total else [MASK] * total
        return self._masked[name]

    def pins(self, name: str) -> set[tuple[str, str]] | None:
        if name not in self._pins:
            self._pins[name] = pinned(name, self.text(name) or "")
        return self._pins[name]

    def comment_lines(self, name: str) -> set[int]:
        if name not in self._comments:
            self._comments[name] = python_comments(self.text(name) or "") if name.lower().endswith(".py") else set()
        return self._comments[name]


# --- lockfiles -----------------------------------------------------------------------------------


def _npm(data: dict[str, Any]) -> Iterator[tuple[str, str]]:
    for path, item in (data.get("packages") or {}).items():
        if path:
            yield item.get("name") or path.rpartition("node_modules/")[2], str(item.get("version") or "")
    waiting = [data.get("dependencies") or {}]
    while waiting:
        for name, item in waiting.pop().items():
            yield name, str(item.get("version") or "")
            if item.get("dependencies"):
                waiting.append(item["dependencies"])


def _yarn(text: str) -> Iterator[tuple[str, str]]:
    names: set[str] = set()
    for line in text.split("\n"):
        if line and not line[0].isspace() and line.rstrip().endswith(":"):
            names = {part.strip().strip('"').rpartition("@")[0] for part in line.rstrip()[:-1].strip('"').split(",")}
        elif match := re.match(r'\s+version:?\s+"?([^"\s]+)', line):
            yield from ((name, match.group(1)) for name in names)
            names = set()  # an entry has one version; repeating names for more would take quadratic time


def _toml_packages(text: str) -> Iterator[tuple[str, str]]:
    """The name and version lines of [[package]] tables. Lockfiles are generated, so they always look like this."""
    inside, package = False, ""
    for line in text.split("\n"):
        if line.startswith("["):
            inside, package = line.strip() == "[[package]]", ""
        elif inside and (match := re.match(r"""(name|version)\s*+=\s*+["']([^"'\s]++)["']""", line)):
            if match.group(1) == "name":
                package = match.group(2)
            elif package:
                yield package, match.group(2)


def pinned(name: str, text: str) -> set[tuple[str, str]] | None:
    """Exact (package, version) pairs a lockfile or pinned requirements file names. None if the format is unknown."""
    base = PurePosixPath(name).name.lower()
    pairs: list[tuple[str, str]] = []
    # These patterns stay on one line and never backtrack: a lockfile can hold megabytes of hostile text.
    try:
        if base in {"package-lock.json", "npm-shrinkwrap.json"}:
            pairs = list(_npm(json.loads(text)))
        elif base == "yarn.lock":
            pairs = list(_yarn(text))
        elif base == "pnpm-lock.yaml":
            pairs = re.findall(r"^[ \t]++['\"]?+/?+((?:@[^/\s'\"]++/)?+[^@/\s'\"]++)[@/](\d[^\s'\":(]*+)", text,
                               re.MULTILINE)
        elif base in {"poetry.lock", "uv.lock", "pdm.lock", "cargo.lock"}:
            pairs = list(_toml_packages(text))
        elif base == "pipfile.lock":
            data = json.loads(text)
            pairs = [(package, str(item.get("version", "")).removeprefix("==")) for part in ("default", "develop")
                     for package, item in (data.get(part) or {}).items()]
        elif base == "composer.lock":
            data = json.loads(text)
            pairs = [(item["name"], item["version"]) for part in ("packages", "packages-dev")
                     for item in data.get(part) or []]
        elif base == "gemfile.lock":
            pairs = re.findall(r"^ {4}(\S++) \(([^)\s]++)\)$", text, re.MULTILINE)
        elif base == "go.mod":  # go.sum also lists versions that were never selected
            pairs = [pair for pair in re.findall(r"^[ \t]*+(?:require[ \t]++)?+([\w./~-]++)[ \t]++(v\d[^\s/]*+)", text,
                                                 re.MULTILINE) if "." in pair[0]]
        elif base.startswith("requirements") or base.endswith("requirements.txt"):
            pairs = re.findall(r"^[ \t]*+([A-Za-z0-9][\w.-]*+)(?:\[[^\]\n]*+\])?+[ \t]*+={2,3}+[ \t]*+"
                               r"([^\s;#,*\\]++)[ \t]*+(?:[;#\\]|$)", text, re.MULTILINE)
        else:
            return None
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return set()
    python = base in {"poetry.lock", "uv.lock", "pdm.lock", "pipfile.lock"} or "requirements" in base
    return {(package_key(package, python), str(version).removeprefix("v")) for package, version in pairs if version}


def package_key(name: str, python: bool) -> str:
    # Python treats a-b, a_b and a.b as one name. Other ecosystems do not.
    return re.sub(r"[-_.]+", "-", name).lower() if python else name.lower()


# --- deterministic checks ------------------------------------------------------------------------


def tool_family(finding: Finding) -> str:
    """Two steps running the same program are one opinion, not two."""
    name = finding.scanner.lower()
    for family in ("semgrep", "gitleaks", "trivy", "osv", "zap"):
        if family in name:
            return family
    return "shrike" if "shrike" in name or "builtin" in name else name


def model_made(finding: Finding) -> bool:
    """Any model evidence counts. This sees findings as the steps made them, before this step adds a review."""
    return ("llm" in finding.scanner.lower() or finding.rule_id.lower().startswith("llm")
            or any(item.kind == "llm_reasoning" for item in finding.evidence))


def weaknesses(finding: Finding) -> set[str]:
    return {f"CWE-{int(number)}" for item in finding.cwe for number in re.findall(r"(?i)\bCWE-?(\d{1,6})\b", item)}


def python_comments(text: str) -> set[int]:
    """Line numbers that hold nothing but a comment, according to Python's own tokenizer. Empty when in doubt."""
    if len(text) > MAX_SOURCE or "\0" in text:
        return set()
    try:
        # Another declared encoding could decode a "comment" into a line break followed by code.
        if tokenize.detect_encoding(io.BytesIO(text.encode()).readline)[0] not in {"utf-8", "utf-8-sig"}:
            return set()
        return {token.start[0] for token in tokenize.generate_tokens(io.StringIO(text).readline)
                if token.type == tokenize.COMMENT and not token.line[:token.start[1]].strip()}
    except (tokenize.TokenError, SyntaxError, ValueError, RecursionError):
        return set()


def comment_only(finding: Finding, source: Source) -> bool:
    """Only for Python, the one language the standard library can tokenize: elsewhere a line that starts like a
    comment can hold live code. Secrets are excluded, since they leak from comments too. This keeps a finding from
    being verified. It never dismisses one."""
    return bool(finding.file and finding.line and finding.category.upper() == "SAST"
                and finding.line in source.comment_lines(finding.file))


def _location(finding: Finding, source: Source) -> str:
    """"" when the reported place exists, otherwise what is wrong with it."""
    if not finding.file:
        return "The finding names no file"
    count = source.line_count(finding.file)
    if count is None:
        return "The reported file cannot be read in the current tree (it may exist only in version history)"
    if finding.line is not None and not 0 < finding.line <= count:
        return f"The reported line {finding.line} does not exist; the file has {count} lines"
    return ""


# (file, line, weakness) -> one finding per program that reported it there
Reports = dict[tuple[str | None, int, str], dict[str, Finding]]


def index_reports(findings: list[Finding]) -> Reports:
    reports: Reports = {}
    for finding in findings:
        if finding.line is not None and not model_made(finding):
            for weakness in weaknesses(finding):
                reports.setdefault((finding.file, finding.line, weakness), {}).setdefault(tool_family(finding), finding)
    return reports


def _agreeing(finding: Finding, reports: Reports) -> Finding | None:
    if model_made(finding) or finding.line is None:
        return None
    family = tool_family(finding)
    for distance in sorted(range(-NEARBY_LINES, NEARBY_LINES + 1), key=abs):
        for weakness in sorted(weaknesses(finding)):
            for other, report in reports.get((finding.file, finding.line + distance, weakness), {}).items():
                if other != family:
                    return report
    return None


def _observed(ctx: StepContext, finding: Finding) -> Evidence | None:
    """Evidence recorded while something ran, whose stored file is still intact."""
    if model_made(finding) or finding.confidence is Confidence.LOW:
        return None
    kinds = set(OBSERVED_KINDS)
    if finding.category.upper() in RUNTIME_CATEGORIES and finding.confidence is Confidence.HIGH:
        kinds.add("scanner_output")  # the tool watched a live response, and rates its own certainty as high
    elif finding.category.upper() not in RUNTIME_CATEGORIES and finding.kind is FindingKind.SECURITY:
        return None
    base = real(ctx.run_dir)
    for item in finding.evidence:
        if item.kind not in kinds or not item.artifact:
            continue
        path = real(base / item.artifact)
        if item.sha256 and path.is_relative_to(base) and path.is_file() and (
                hashlib.sha256(path.read_bytes()).hexdigest() == item.sha256):
            return item
    return None


def judge(ctx: StepContext, finding: Finding, reports: Reports, source: Source) -> tuple[FindingStatus, str]:
    if finding.status is FindingStatus.FALSE_POSITIVE:
        return finding.status, finding.status_reason or "Marked as a false positive by the reporting step"
    if observed := _observed(ctx, finding):
        seen = finding.status_reason.rstrip(". ") if finding.status is FindingStatus.VERIFIED else ""
        return FindingStatus.VERIFIED, f"{seen or 'Observed at run time'}; see evidence {observed.artifact}"
    if not finding.file and finding.status is FindingStatus.UNVERIFIED and finding.status_reason:
        return finding.status, finding.status_reason  # the step that saw the application knows best what is uncertain
    problem = _location(finding, source)
    if finding.package and finding.package_version and (finding.advisory or finding.category.upper() == "SCA"):
        if problem:
            return FindingStatus.UNVERIFIED, problem
        assert finding.file is not None
        pairs = source.pins(finding.file)
        if pairs is None:
            return FindingStatus.UNVERIFIED, f"{finding.file} is not a lockfile format Shrike can check"
        version = finding.package_version.removeprefix("v")
        named = f"{finding.package} {finding.package_version}"
        if not finding.advisory:
            return FindingStatus.UNVERIFIED, "The scanner named no advisory"
        if any((package_key(finding.package, python), version) in pairs for python in (True, False)):
            return FindingStatus.VERIFIED, (f"{finding.file} pins {named}, which {finding.advisory} lists as affected. "
                                            "Whether the vulnerable code is reachable was not assessed")
        return FindingStatus.UNVERIFIED, f"{finding.file} does not pin exactly {named}, so another version may be used"
    if problem:
        return FindingStatus.UNVERIFIED, problem
    if comment_only(finding, source):
        return FindingStatus.UNVERIFIED, "The reported line is only a comment"
    if other := _agreeing(finding, reports):
        shared = ", ".join(sorted(weaknesses(finding) & weaknesses(other)))
        return FindingStatus.VERIFIED, (f"{finding.scanner} and {other.scanner} independently report {shared} at "
                                        f"{finding.file}:{finding.line}")
    if model_made(finding):
        return FindingStatus.UNVERIFIED, "Proposed by a model, with nothing deterministic to confirm it"
    return FindingStatus.UNVERIFIED, f"The location exists, but only {finding.scanner} reports it"


# --- model review --------------------------------------------------------------------------------


def _excerpt(finding: Finding, source: Source) -> str:
    if finding.category.upper() == "SECRETS":
        return "(withheld, because it holds a suspected secret)"
    lines = source.masked(finding.file) if finding.file and finding.line else None
    if not lines or not finding.line:
        return "(no source available)"
    start = max(0, finding.line - 9)
    return "\n".join(f"{number}: {line[:300]}" for number, line in
                     enumerate(lines[start:finding.line + 8], start + 1))


def _tidy(text: str) -> str:
    return redact("".join(c for c in text if c.isprintable() or c == "\n")).strip()[:2000]


def _apply(ctx: StepContext, finding: Finding, item: ReviewItem) -> None:
    """Merge one review. A model's claim is recorded as an opinion and can never dismiss the finding."""
    impact, recommendation, reasoning = _tidy(item.impact), _tidy(item.recommendation), _tidy(item.reasoning)
    finding.impact = finding.impact or impact  # what the scanner said takes precedence
    finding.recommendation = finding.recommendation or recommendation
    summary = "Model review; not proof"
    if item.false_positive:
        summary = "A model considers this a false positive"
        if finding.status is FindingStatus.VERIFIED:
            summary += "; ignored, because deterministic evidence confirms the finding"
        else:
            finding.confidence = Confidence.MEDIUM if finding.confidence is Confidence.HIGH else Confidence.LOW
            finding.status_reason += ". A model considers it a false positive; a person has to decide that"
    body = f"{summary}\n\nReasoning: {reasoning}\n\nImpact: {impact}\n\nRecommendation: {recommendation}\n"
    finding.evidence.append(
        ctx.evidence("llm_reasoning", summary, f"verify/{finding.fingerprint[:16]}-review.txt", body))


def _digest(finding: Finding) -> str:
    return hashlib.sha256(finding.model_dump_json().encode()).hexdigest()


def run(ctx: StepContext) -> StepResult:
    baseline = ctx.load("verify_baseline", Baseline) or Baseline()
    findings: list[Finding] = []
    entries: dict[str, Entry] = {}
    for stored in ctx.store.findings(ctx.scan_id):
        known = baseline.entries.get(stored.fingerprint)
        mine = known is not None and _digest(stored) in known.after
        entry = known if known is not None and mine else Entry(before=stored)
        entries[stored.fingerprint] = entry
        findings.append(entry.before.model_copy(deep=True))
    baseline = Baseline(entries=entries)

    def store(changed: list[Finding]) -> None:
        # Write the intention first: after a crash in between, the originals are still recognisable.
        for finding in changed:
            digest, entry = _digest(finding), entries[finding.fingerprint]
            if digest not in entry.after:
                entry.after.append(digest)
        ctx.save("verify_baseline", baseline)
        ctx.store.update_findings(ctx.scan_id, changed)

    source = Source(ctx.target)
    reports = index_reports(findings)
    # Judge against the originals, so the result does not depend on order.
    verdicts = [judge(ctx, finding, reports, source) for finding in findings]
    for finding, (status, reason) in zip(findings, verdicts, strict=True):
        finding.status, finding.status_reason = status, reason
    store(findings)

    gaps = source_state.changes(ctx)
    reviewed = 0
    candidates = [finding for finding in findings if finding.status is not FindingStatus.FALSE_POSITIVE]
    chosen = candidates[:MAX_REVIEWED]  # the store returns the most severe first
    try:
        for start in range(0, len(chosen), BATCH):
            batch = {finding.finding_id: finding for finding in chosen[start:start + BATCH]}
            untrusted = {}
            for identifier, finding in batch.items():
                facts = finding.model_dump(mode="json", include={
                    "finding_id", "category", "title", "severity", "status", "status_reason", "scanner", "rule_id",
                    "file", "line", "url", "cwe", "package", "package_version", "fixed_version", "advisory", "impact",
                    "recommendation"})
                untrusted[identifier] = f"{json.dumps(facts, indent=1)}\n\nSource:\n{_excerpt(finding, source)}"
            review = ctx.llm.complete("verification", "review findings", INSTRUCTIONS, untrusted, Review)
            changed = []
            for item in review.items:
                match = batch.pop(item.finding_id, None)  # ignores invented and repeated ids
                if match:
                    _apply(ctx, match, item)
                    changed.append(match)
            store(changed)
            reviewed += len(changed)
    except LLMError as error:  # deterministic verdicts are already stored
        gaps.append(f"Model review of findings stopped after {reviewed} of {len(candidates)}: {redact(str(error))}")
    else:
        if reviewed < len(candidates):
            gaps.append(f"A model reviewed {reviewed} of {len(candidates)} findings, most severe first")

    counts = {status.value: sum(finding.status is status for finding in findings) for status in FindingStatus}
    return StepResult(
        status=StepStatus.COMPLETED,
        summary=f"{len(findings)} findings: {counts['verified']} verified, {counts['unverified']} unverified, "
                f"{counts['false_positive']} false positives",
        coverage_gaps=gaps, metrics={**counts, "reviewed_by_model": reviewed})
