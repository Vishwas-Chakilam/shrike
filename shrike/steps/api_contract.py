"""API behaviour: documented responses for safe requests, and orderly rejection of invalid input."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import yaml

from shrike import provisioning as p
from shrike.context import StepContext
from shrike.contracts import (
    CaseStatus,
    Confidence,
    Finding,
    FindingKind,
    FindingStatus,
    RequirementSet,
    Severity,
    StepResult,
    StepStatus,
    TestCase,
    fingerprint_of,
)

NAME = "api.contract"
MAX_SPEC = 5 * 1024 * 1024
PROBLEMS = {
    "server_error": (Severity.MEDIUM, "answers with a server error", ["CWE-755"],
                     "Unhandled errors make the API unreliable and can disclose internals.",
                     "Validate the input and return a 4xx response with a clear message."),
    "invalid_accepted": (Severity.LOW, "accepts invalid input", ["CWE-20"],
                         "Invalid data can reach storage or later processing.",
                         "Validate requests against the documented schema."),
    "schema": (Severity.LOW, "does not match its documented response", [],
               "Clients built from the documentation can fail.", "Align the implementation and the OpenAPI file."),
    "unprotected": (Severity.HIGH, "answers although credentials are documented as required", ["CWE-306"],
                    "Anyone who can reach the API can use a protected operation.",
                    "Enforce authentication on the server for this operation."),
    "undocumented": (Severity.LOW, "returns an undocumented status", [],
                     "Clients cannot handle a response they were not told about.", "Document the status code."),
}


def run(ctx: StepContext) -> StepResult:
    target = p.find_target(ctx)
    if isinstance(target, StepResult):
        return target
    manifest = ctx.manifest()
    gaps: list[str] = []
    spec, spec_file = _openapi(ctx, manifest.openapi_files, gaps)
    endpoints = [{"method": item.method.upper(), "path": item.path, "auth": bool(item.auth_hint)}
                 for item in manifest.endpoints if item.path.startswith("/")]
    graphql = [item.path for item in manifest.endpoints if "graphql" in item.path.lower()]
    with p.account_for(ctx, "api", "api-contract", target) as login:
        seen = p.run_probe(ctx, "api", "api-contract", "contract", {
            "openapi": spec, "openapi_file": spec_file, "endpoints": endpoints, "graphql": graphql,
            # Invalid bodies should be refused, but a faulty server may store them. Only Shrike's own copy is risked.
            "write": not target.external, "max_operations": 60},
            "Check API responses and the handling of invalid input", target, timeout_s=900, login=login)
    if isinstance(seen, StepResult):
        return seen
    if not seen["alive_after"]:
        return StepResult(status=StepStatus.ERROR, summary="The application stopped answering during the check",
                          reason=f"No response after the probe: {seen['last_error']}", coverage_gaps=gaps)
    cases: list[TestCase] = []
    findings: list[Finding] = []
    proves = _requirements(ctx, seen["cases"])
    if login:
        case, gap = login.case("API-000", seen["login"])
        cases.append(case)
        gaps += [gap] if gap else []
    if not seen["cases"] and not seen["graphql"]:
        return StepResult(status=StepStatus.SKIPPED, summary="No API operations to check", coverage_gaps=gaps, cases=cases,
                          reason="There is no OpenAPI description and discovery found no endpoints")

    if not seen["source"]:
        gaps.append("There is no OpenAPI description, so response schemas and field validation were not checked")
    if seen["operations"] > 60:
        gaps.append(f"Only 60 of {seen['operations']} operations were checked")
    if seen["skipped"]:
        gaps.append("Not called because they may change or remove data: " + ", ".join(seen["skipped"][:20]))
    for index, item in enumerate(seen["cases"], 1):
        case = TestCase(case_id=f"API-{index:03d}", title=item["title"], category=item["category"],
                        status=CaseStatus(item["status"]), detail=item["detail"], duration_ms=item["ms"],
                        requirement_ids=proves.get(index, []))
        if item["status"] in {"failed", "partial"}:
            case.evidence = [ctx.evidence("http", item["title"], f"api-{index:03d}.txt", item["exchange"])]
        cases.append(case)
        if item["problem"]:
            findings.append(_finding(item, case, target))
    failed = sum(case.status is CaseStatus.FAILED for case in cases)
    locked = sum(item["status"] == "blocked" for item in seen["cases"])
    signed_in = bool(login and seen["login"] and seen["login"]["ok"])
    if locked:
        gaps.append(f"{locked} of {len(seen['cases'])} checks were refused "
                    + ("although the test account was signed in; it may lack a role or a CSRF token" if signed_in
                       else "for lack of credentials"))
        if not login:
            gaps.append(p.LOGIN_HELP)
    # Refusing an unknown method says nothing about the operations themselves.
    judged = [item for item in seen["cases"] if item["method"] != "SHRIKE" and item["status"] != "blocked"]
    if locked and not failed and not judged and not any(item["problem"] for item in seen["cases"]) and not seen["graphql"]:
        return StepResult(status=StepStatus.BLOCKED, summary="Every API operation needs credentials", cases=cases,
                          reason="The API answered 401 or 403 to every operation, so nothing could be judged",
                          coverage_gaps=gaps)
    if seen["graphql"]:
        findings.append(_introspection(ctx, seen["graphql"], target))
    problems = [item for item in findings if item.severity is not Severity.INFO]
    return StepResult(
        status=StepStatus.FAILED if problems or failed else StepStatus.PASSED, findings=findings, cases=cases,
        coverage_gaps=gaps, summary=f"{len(cases)} API checks, {failed} failed",
        metrics={"operations": seen["operations"], "openapi": seen["source"], "checks": len(cases),
                 "signed_in": signed_in})


def _requirements(ctx: StepContext, seen: list[dict[str, Any]]) -> dict[int, list[str]]:
    """Which cases (by number) show whether an inferred "GET /x answers valid requests" holds.

    Only the plain request and the one without credentials say something about that. Free text is never matched here.
    """
    def key(name: str) -> str:  # /items/{id} in the source may be /items/{item_id} in the description
        return re.sub(r"\{[^{}]*\}", "{}", name)

    numbers = {key(item["title"]): index for index, item in enumerate(seen, 1)}
    linked: dict[int, list[str]] = {}
    for need in (ctx.load("requirements", RequirementSet) or RequirementSet()).requirements:
        name, found, guard = need.text.partition(" answers valid requests")
        valid, refused = numbers.get(key(name)), numbers.get(f"{key(name)} without credentials")
        if need.origin != "inferred" or not found or not valid or (guard and not refused):
            continue
        # A 404 can be the right answer for an invented identifier, but it does not show that valid requests work.
        if seen[valid - 1]["status"] == "passed" and not 200 <= seen[valid - 1]["code"] < 300:
            continue
        for number in (valid, refused if guard else None):
            if number:
                linked.setdefault(number, []).append(need.requirement_id)
    return linked


def _openapi(ctx: StepContext, files: list[str], gaps: list[str]) -> tuple[dict[str, Any] | None, str]:
    """The project's own API description. It is data: servers and external references in it are not followed."""
    for name in files:
        path: Path = ctx.target / name
        if not p.inside(path, ctx.target) or not path.is_file():
            continue
        if path.stat().st_size > MAX_SPEC:
            gaps.append(f"{name} is larger than 5 MiB and was not read")
            continue
        try:
            text = path.read_text(encoding="utf-8")
            data = json.loads(text) if name.endswith(".json") else yaml.safe_load(text)
            if isinstance(data, dict) and isinstance(data.get("paths"), dict):
                # Round trip: YAML dates and numeric keys such as 200 must become plain JSON.
                return json.loads(json.dumps(data, default=str)), name
            gaps.append(f"{name} has no paths")
        except (OSError, ValueError, TypeError, RecursionError, yaml.YAMLError) as error:
            gaps.append(f"{name} could not be parsed: {str(error).splitlines()[0][:200]}")
    return None, ""


def _finding(item: dict[str, Any], case: TestCase, target: p.Target) -> Finding:
    severity, title, cwe, impact, recommendation = PROBLEMS[item["problem"]]
    return Finding(
        fingerprint=fingerprint_of(NAME, item["problem"], item["title"]), category="API",
        kind=FindingKind.SECURITY if item["problem"] == "unprotected" else FindingKind.FUNCTIONAL,
        owasp=["API2:2023 Broken Authentication"] if item["problem"] == "unprotected" else [],
        title=f"{item['title']} {title}", severity=severity, confidence=Confidence.HIGH,
        status=FindingStatus.VERIFIED, status_reason=f"Observed: {item['detail']}", scanner="shrike-api",
        rule_id=item["problem"], url=target.shown_url + item["path"], cwe=cwe, impact=f"{impact} {item['detail']}.",
        recommendation=recommendation, evidence=case.evidence)


def _introspection(ctx: StepContext, seen: dict[str, Any], target: p.Target) -> Finding:
    return Finding(
        fingerprint=fingerprint_of(NAME, "graphql-introspection", seen["path"]), category="API",
        title="GraphQL introspection is enabled", severity=Severity.INFO, confidence=Confidence.HIGH,
        status=FindingStatus.VERIFIED, status_reason="The server described its schema", scanner="shrike-api",
        rule_id="graphql-introspection", url=target.shown_url + seen["path"], cwe=["CWE-200"],
        owasp=["API8:2023 Security Misconfiguration"], impact="Anyone can list every type and operation.",
        recommendation="Disable introspection in production if the API is not public.",
        evidence=[ctx.evidence("http", "Introspection response", "api-graphql.txt", seen["exchange"])])
