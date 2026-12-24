"""Shrike's own Python checks, which need no external tool."""

from __future__ import annotations

import json
from pathlib import Path

from shrike.context import StepContext
from shrike.contracts import Confidence, Finding, StepResult, StepStatus
from shrike.legacy import IGNORED, review
from shrike_static.scanning import Fingerprints, finished, listed, severity_of, source_evidence, walk

STEP = "sast.builtin"
CWE = {"SHR001": ["CWE-78"], "SHR002": ["CWE-502"], "SHR003": ["CWE-295"]}
OWASP = {"SHR001": ["A03:2021 - Injection"], "SHR002": ["A08:2021 - Software and Data Integrity Failures"],
         "SHR003": ["A02:2021 - Cryptographic Failures"]}
IMPACT = {
    "SHR001": "If any part of the command comes from outside, an attacker can run other commands.",
    "SHR002": "Loading untrusted YAML this way can create arbitrary objects and run code.",
    "SHR003": "Anyone on the network path can read or change the traffic without being noticed.",
}


def _left_out(name: str) -> bool:
    """review() passes over hidden files and common build directories without saying so."""
    parts = Path(name).parts
    return any(part.startswith(".") for part in parts) or any(part in IGNORED for part in parts[:-1])


def run(ctx: StepContext) -> StepResult:
    tree = walk(ctx.target)
    python = [name for name in tree.files if name.endswith(".py")]
    left_out = [name for name in python if _left_out(name)]
    gaps = [*tree.gaps(), *listed("Hidden, vendored or build files not covered by the built-in checks", left_out)]
    if not python:
        return StepResult(status=StepStatus.SKIPPED, summary="Built-in checks: nothing to check",
                          reason="The project has no Python files", coverage_gaps=gaps)
    found, issues, analysed = review(ctx.target)
    problems = [f"{issue['path']}: {issue['reason']}" for issue in issues if issue["path"] != "."]
    gaps += listed("Python files not analysed", problems)
    if not analysed:
        if problems:
            return StepResult(status=StepStatus.ERROR, summary="Built-in checks did not complete",
                              reason="None of the Python files could be analysed", coverage_gaps=gaps)
        return StepResult(status=StepStatus.SKIPPED, summary="Built-in checks: nothing to check",
                          reason="All Python files are in hidden, vendored or build directories", coverage_gaps=gaps)

    output = ctx.evidence("scanner_output", "Built-in check output", f"{STEP}/output.json", json.dumps({
        "files_analysed": analysed, "issues": issues,
        "findings": [{"rule": item.rule.id, "file": item.path, "line": item.line} for item in found]}, indent=1))
    fingerprints = Fingerprints()
    findings = []
    for item in found:
        # Identical calls in one file share a fingerprint, and the store would keep only one of them.
        fingerprint = fingerprints(STEP, item.fingerprint)
        findings.append(Finding(
            fingerprint=fingerprint, category="SAST", title=item.rule.title, severity=severity_of(item.rule.severity),
            confidence=Confidence.HIGH, scanner="shrike", rule_id=item.rule.id, file=item.path, line=item.line,
            cwe=CWE[item.rule.id], owasp=OWASP[item.rule.id], impact=IMPACT[item.rule.id],
            recommendation=item.rule.remediation,
            evidence=[*source_evidence(ctx, STEP, fingerprint, item.path, item.line), output]))
    return finished(f"Built-in checks analysed {analysed} Python files", findings, gaps, [output],
                    {"files_scanned": analysed})
