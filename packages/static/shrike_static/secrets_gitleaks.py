"""Secret scanning. The secret itself is never written anywhere: not to a finding, a log or evidence."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from shrike.catalog import BY_NAME, exclusion
from shrike.context import StepContext
from shrike.contracts import Confidence, Finding, Severity, StepResult, StepStatus
from shrike.redaction import PATTERNS
from shrike_static.scanning import (
    MAX_FILE_BYTES,
    Fingerprints,
    Report,
    ToolFailure,
    crashed,
    failure,
    finished,
    is_link,
    listed,
    neutral,
    output_evidence,
    read_text,
    relative_path,
    run_tool,
    walk,
)

STEP = "secrets.gitleaks"
TITLE = "Secret scanning"
LEAKS = 3  # Gitleaks exits with 1 both for findings and for its own errors, so findings get their own code
MAX_RESCANS = 50
CONFIG = 'title = "Shrike"\n[extend]\nuseDefault = true\n'
# Paths the default rules pass over, found by experiment with Gitleaks 8.30.1. A project could hide a key in one.
PASSED_OVER = re.compile(
    r"(?i)(?:^|/)(?:\.?gitleaks\.toml|go\.(?:mod|sum)|gradlew|mvnw|javascript\.json|npm-shrinkwrap\.json|"
    r"package-lock\.json|pnpm-lock\.yaml|(?:poetry|pipfile|yarn|deno)\.lock|verification-metadata\.xml|"
    r"(?:jquery|swagger-ui)[^/]*\.js|Database\.refactorlog)$|"
    r"\.(?:svg|png|jpe?g|gif|bmp|tiff?|eot|[ot]tf|woff2?|gltf|suo|v2|socket|bin|exe|dll|pdb)$|"
    r"(?:^|/)(?:vendor|bower_components|site-packages)/")
ARCHIVES = re.compile(r"(?i)\.(?:zip|tar|tgz|gz|bz2|xz|7z|rar|jar|war|ear|whl|docx|xlsx|pptx|pdf)$")


def _scan(ctx: StepContext, name: str, target: Path) -> Report:
    report = run_tool(ctx, "gitleaks", [
        "dir", "--config", neutral(ctx, "gitleaks.toml", CONFIG),
        "--gitleaks-ignore-path", neutral(ctx, "gitleaksignore"), "--ignore-gitleaks-allow",
        "--redact", "--no-banner", "--no-color", "--exit-code", str(LEAKS), "--report-format", "json",
    ], "--report-path", name, "Scan for committed secrets", {0, LEAKS}, target=target)
    if report.data is None:
        raise crashed("gitleaks", report)
    if not isinstance(report.data, list):
        raise ToolFailure("gitleaks' report has an unexpected shape")
    return report


def _named_by_ignore_file(ctx: StepContext) -> list[str]:
    """Gitleaks always obeys .gitleaksignore in the directory it scans, and no option turns that off.

    Entries look like path:rule:line. Scanning a named file on its own avoids the ignore file.
    """
    names = set()
    for line in read_text(ctx, ".gitleaksignore").splitlines():
        parts = line.strip().rsplit(":", 2)
        if len(parts) == 3 and not line.lstrip().startswith("#"):
            # A commit fingerprint puts a hash in front of the path.
            for path in {parts[0], re.sub(r"^[0-9a-f]{7,64}:", "", parts[0])}:
                relative = relative_path(ctx, path.replace("\\", "/"))
                if relative and (ctx.target / relative).is_file():
                    names.add(relative)
    return sorted(names)


def _well_known_tokens(ctx: StepContext, names: list[str]) -> list[dict[str, Any]]:
    """Look for unmistakable token formats in the files Gitleaks passes over. Records only the line."""
    hits: list[dict[str, Any]] = []
    for name in names:
        text = read_text(ctx, name)
        for pattern in PATTERNS:
            line, counted = 1, 0
            for match in pattern.finditer(text):
                # Count on from the previous match. Starting over each time would take minutes on a hostile file.
                line += text.count("\n", counted, match.start())
                counted = match.start()
                hits.append({"File": name, "StartLine": line, "RuleID": "shrike-token",
                             "Description": "Well-known credential format"})
    return hits


def _utf16(path: Path) -> bool:
    try:
        with path.open("rb") as stream:
            return stream.read(2) in (b"\xff\xfe", b"\xfe\xff")
    except OSError:
        return False


def run(ctx: StepContext) -> StepResult:
    tree = walk(ctx.target)
    if not tree.files:
        return StepResult(status=StepStatus.SKIPPED, summary=f"{TITLE}: nothing to check",
                          reason="The project has no files", coverage_gaps=tree.gaps())
    gaps = tree.gaps()
    passed_over = [name for name in tree.files if PASSED_OVER.search(name) or _utf16(ctx.target / name)]
    gaps += listed("Gitleaks' default rules skip these files; only well-known token formats were checked",
                   passed_over)
    gaps += listed("Archives and documents were not opened", [n for n in tree.files if ARCHIVES.search(n)])
    gaps += listed("Skipped by Gitleaks and too large for Shrike's own check", [
        name for name in passed_over if (ctx.target / name).stat().st_size > MAX_FILE_BYTES])
    if tree.git and exclusion(BY_NAME["secrets.history"], ctx.config.scan):
        gaps.append("Git history was not scanned, so a secret that was committed and later deleted is not reported")
    try:
        main = _scan(ctx, STEP, ctx.target)
        reports, suppressed = [main], _named_by_ignore_file(ctx)
        if suppressed:
            gaps += listed("The project's .gitleaksignore names these files; each was scanned again on its own",
                           suppressed[:MAX_RESCANS])
            gaps += listed("Named in .gitleaksignore but not scanned again (too many)", suppressed[MAX_RESCANS:])
            reports += [_scan(ctx, f"{STEP}-{number}", ctx.target / name)
                        for number, name in enumerate(suppressed[:MAX_RESCANS])]
        ignore_file = ctx.target / ".gitleaksignore"
        unchecked = is_link(ignore_file) or (ignore_file.is_file()
                                             and ignore_file.stat().st_size > MAX_FILE_BYTES)
        size = re.search(r"scanned ~(\d+) bytes", main.stderr)
        readable = any(name not in passed_over and (ctx.target / name).stat().st_size for name in tree.files)
        if (not size or size[1] == "0") and readable and not main.data:
            raise ToolFailure("gitleaks reported that it read no data")
        skipped = [line for report in reports for line in report.stderr.splitlines() if "skipping" in line]
        gaps += listed("Gitleaks could not read", [re.sub(r"^\S+ WRN ", "", line)[:200] for line in skipped])

        leaks = {}
        for item in [*(i for report in reports for i in report.data), *_well_known_tokens(ctx, passed_over)]:
            name = relative_path(ctx, item["File"])
            if name:
                leaks[name, item["StartLine"], item["RuleID"]] = item["Description"]
        if unchecked:
            problem = "The project's .gitleaksignore is a link or too large to read, so it may be hiding secrets"
            if not leaks:
                raise ToolFailure(problem)
            gaps.append(problem)
    except (KeyError, TypeError) as error:
        return failure(TITLE, ToolFailure(f"gitleaks' report has an unexpected shape ({type(error).__name__})"), gaps)
    except ToolFailure as error:
        return failure(TITLE, error, gaps)

    # Location and rule only. Gitleaks' own "Match" can still contain a neighbouring secret.
    output = output_evidence(ctx, STEP, "gitleaks", [
        {"rule": rule, "file": name, "line": line} for name, line, rule in sorted(leaks)])
    fingerprints = Fingerprints()
    findings = [Finding(
        fingerprint=fingerprints(STEP, rule, name), category="SECRETS", title=f"Possible secret: {rule}",
        severity=Severity.HIGH, confidence=Confidence.MEDIUM if "generic" in rule else Confidence.HIGH,
        status_reason="Matched by format. Shrike never tries a credential to see whether it works.",
        scanner="shrike" if rule == "shrike-token" else "gitleaks", rule_id=rule, file=name, line=line,
        cwe=["CWE-798"], owasp=["A07:2021 - Identification and Authentication Failures"],
        impact=f"{leaks[name, line, rule].rstrip('.')}. Anyone who can read the source can use it.",
        recommendation="Revoke and replace the credential first, then load it from the environment or a secret "
                       "manager. Deleting the line is not enough if it was ever committed.",
        evidence=[output]) for name, line, rule in sorted(leaks)]
    return finished(f"Gitleaks scanned {len(tree.files)} files", findings, gaps, [output])
