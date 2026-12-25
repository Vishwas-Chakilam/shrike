"""Generated functional tests for a running HTTP application.

Cases are data, never code: a rule or a model fills in a typed specification, this module checks it, and a small
fixed script sends the requests from a container that can reach nothing but the application under test.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Literal
from urllib.parse import quote, urlencode, urlsplit

from pydantic import ValidationError

from shrike import target as p
from shrike import toolspecs
from shrike.context import LLMError, StepContext
from shrike.contracts import (
    CaseStatus,
    Confidence,
    Endpoint,
    Evidence,
    Finding,
    FindingKind,
    Model,
    RequirementSet,
    Severity,
    StepResult,
    StepStatus,
    TestCase,
    fingerprint_of,
)
from shrike.packages import CORE
from shrike.paths import real
from shrike.redaction import redact
from shrike.sandbox import Sandbox, tail
from shrike.sidecar.probe import UNSAFE

IMAGE = toolspecs.PYTHON_IMAGE
SIDECAR = Path(__file__).resolve().parent / "sidecar"
AGENT = "functional"
METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE")
MAX_RULE_CASES = 100
MAX_MODEL_CASES = 40
MAX_BODY = 16 * 1024
TIME_LIMIT_S = 900
PARAMETER = re.compile(r"\{[^{}/]+\}|<[^<>/]+>|\[[^\[\]/]+\]|:[A-Za-z_]\w*")
UNKNOWN_PATH = "/shrike-path-that-does-not-exist"
# Headers that change framing, routing or connection handling would test the HTTP library, not the application.
FORBIDDEN_HEADERS = {"host", "content-length", "transfer-encoding", "connection", "expect", "upgrade", "te",
                     "trailer", "keep-alive", "cookie"}
Category = Literal["positive", "negative", "boundary", "business"]

INSTRUCTIONS = f"""You are a QA engineer. Design functional test cases for a running web application.
The endpoints were discovered in its source code. Use only their ids; you cannot test anything else.
For each case choose an endpoint_id and method, fill every path parameter, and add query, headers and json_body where
useful. State the HTTP status codes that a correct application may return in expected_status, and in
expected_json_keys only keys you have a reason to expect at the top level of the JSON response.
Cover positive, negative, boundary and business cases. Prefer cases that check a supplied requirement, and list the
ids of the requirements a case checks in requirement_ids. Use invented, obviously synthetic data: never real people,
addresses or credentials. Test behaviour only, and do not send attack payloads. Give at most {MAX_MODEL_CASES} cases."""


SIGNED_IN = """
A test account exists. Set signed_in to true for cases that need its session, and leave it false to test how the
application treats somebody who has not signed in. Do not design cases that sign in or out."""


class ProposedCase(Model):
    """What the model may choose. It names an endpoint, never a URL."""

    title: str
    endpoint_id: str
    method: str
    category: Category
    path_params: dict[str, str] = {}
    query: dict[str, str] = {}
    headers: dict[str, str] = {}
    json_body: Any = None
    signed_in: bool = False
    expected_status: list[int]
    expected_json_keys: list[str] = []
    requirement_ids: list[str] = []


class Proposal(Model):
    cases: list[ProposedCase]


class CaseSpec(Model):
    case_id: str
    title: str
    category: Category
    source: Literal["rule", "model"]
    rule: Literal["no_server_error", "unknown_path", "malformed_json", "expectation"]
    method: Literal["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]
    path: str
    template: str
    headers: dict[str, str] = {}
    body: str | None = None
    signed_in: bool = False
    expected_status: list[int] = []
    expected_json_keys: list[str] = []
    requirement_ids: list[str] = []
    file: str | None = None
    line: int | None = None


class ModelCases(Model):
    """Kept so that a repeated run sends the same requests and does not pay for the model again."""

    key: str
    cases: list[CaseSpec]
    rejected: int = 0


class Observation(Model):
    case_id: str
    status: int | None
    error: str | None
    detail: str
    headers: dict[str, str]
    body: str
    keys: list[str] | None
    duration_ms: float


class SidecarOutput(Model):
    reachable: bool
    alive_after: bool
    results: list[Observation]
    login: dict[str, Any] | None = None


# --- building cases ------------------------------------------------------------------------------


def requestable(endpoint: Endpoint) -> bool:
    path = endpoint.path
    return (path.startswith("/") and not path.startswith("//") and path.isascii() and path.isprintable()
            and not re.search(r"[\s?#*\\%]", path) and ".." not in path.split("/") and len(path) < 500)


def methods_of(endpoint: Endpoint) -> list[str]:
    named = [item for item in re.split(r"[^A-Z]+", endpoint.method.upper()) if item]
    return [item for item in METHODS if item in named] or (["GET"] if set(named) & {"ANY", "ALL"} or not named else [])


def rule_cases(endpoints: list[Endpoint], signed_in: bool = False) -> list[CaseSpec]:
    """With `signed_in`, protected endpoints are requested a second time by the test account."""
    cases: dict[tuple[str, str, str, bool], CaseSpec] = {}

    def add(rule: Literal["no_server_error", "unknown_path", "malformed_json"], method: Literal["GET", "POST"],
            path: str, title: str, category: Category, endpoint: Endpoint | None = None, **extra: Any) -> None:
        key = rule, method, path, bool(extra.get("signed_in"))
        if key not in cases and len(cases) < MAX_RULE_CASES:
            cases[key] = CaseSpec(
                case_id=f"GEN-{len(cases) + 1:03d}", title=title, category=category, source="rule", rule=rule,
                method=method, path=path, template=endpoint.path if endpoint else path,
                file=endpoint.file if endpoint else None, line=endpoint.line if endpoint else None, **extra)

    add("unknown_path", "GET", UNKNOWN_PATH, "An unknown path returns 404", "negative")
    for endpoint in sorted(endpoints, key=lambda item: (item.path, item.method)):
        methods = methods_of(endpoint)
        if "GET" in methods and not PARAMETER.search(endpoint.path):
            add("no_server_error", "GET", endpoint.path, f"GET {endpoint.path} does not fail with a server error",
                "positive", endpoint)
        if "POST" in methods:
            add("malformed_json", "POST", PARAMETER.sub("1", endpoint.path),
                f"POST {endpoint.path} handles malformed JSON", "negative", endpoint,
                headers={"Content-Type": "application/json"}, body='{"shrike": ')
        if not signed_in or not endpoint.auth_hint or UNSAFE.search(endpoint.path):  # not a logout, for example
            continue
        if "GET" in methods and not PARAMETER.search(endpoint.path):
            add("no_server_error", "GET", endpoint.path,
                f"GET {endpoint.path}, signed in, does not fail with a server error", "positive", endpoint, signed_in=True)
        if "POST" in methods:
            add("malformed_json", "POST", PARAMETER.sub("1", endpoint.path),
                f"POST {endpoint.path}, signed in, handles malformed JSON", "negative", endpoint, signed_in=True,
                headers={"Content-Type": "application/json"}, body='{"shrike": ')
    add("no_server_error", "GET", "/", "GET / does not fail with a server error", "positive")
    return list(cases.values())


def compile_case(item: ProposedCase, number: int, endpoints: dict[str, Endpoint], requirements: set[str],
                 account: bool = False) -> CaseSpec:
    """Turn a proposal into a request, or raise ValueError. This is where a model's choices are bounded."""
    endpoint = endpoints.get(item.endpoint_id)
    method = item.method.upper()
    if endpoint is None:
        raise ValueError("unknown endpoint")
    if method not in methods_of(endpoint):
        raise ValueError("the endpoint does not have this method")
    if item.signed_in and (not account or UNSAFE.search(endpoint.path)):
        raise ValueError("this cannot be requested by the test account")

    def fill(match: re.Match[str]) -> str:
        name = re.split(r"[:=]", match.group(0).strip("{}<>[]:"))
        value = next((item.path_params[part] for part in name if part in item.path_params), None)
        if value is None or value in {"", ".", ".."} or len(value) > 1000:
            raise ValueError("a path parameter is missing or unusable")
        return quote(value, safe="")

    path = PARAMETER.sub(fill, endpoint.path)
    if item.query:
        path += "?" + urlencode(item.query)
    headers = {}
    for name, value in item.headers.items():
        if not re.fullmatch(r"[A-Za-z0-9-]{1,60}", name) or name.lower() in FORBIDDEN_HEADERS:
            raise ValueError("a header is not allowed")
        if not value.isascii() or not value.isprintable() or len(value) > 1000:
            raise ValueError("a header value is not allowed")
        headers[name] = value
    body = None
    if item.json_body is not None:
        if method in {"GET", "HEAD"}:
            raise ValueError("a GET request has no body")
        body = json.dumps(item.json_body)
        headers = {name: value for name, value in headers.items() if name.lower() != "content-type"}
        headers["Content-Type"] = "application/json"
    if len(path) > 4000 or len(body or "") > MAX_BODY:
        raise ValueError("the request is too large")
    if not item.expected_status or any(not 100 <= status <= 599 for status in item.expected_status):
        raise ValueError("expected_status is not usable")
    return CaseSpec.model_validate({
        "case_id": f"GEN-M{number:03d}", "title": redact(item.title)[:200], "category": item.category,
        "source": "model", "rule": "expectation", "method": method, "path": path, "template": endpoint.path,
        "headers": headers, "body": body, "signed_in": item.signed_in, "expected_status": sorted(set(item.expected_status)),
        "expected_json_keys": [] if method == "HEAD" else item.expected_json_keys[:50],
        "requirement_ids": [name for name in item.requirement_ids if name in requirements],
        "file": endpoint.file, "line": endpoint.line})


def model_cases(ctx: StepContext, endpoints: list[Endpoint], account: bool = False) -> ModelCases:
    named = {f"E{number}": item for number, item in
             enumerate(sorted(endpoints, key=lambda item: (item.path, item.method))[:200], 1)}
    requirements = (ctx.load("requirements", RequirementSet) or RequirementSet()).requirements
    listing = "\n".join(f"{name}: {'/'.join(methods_of(item))} {item.path}"
                        + (f" (auth: {item.auth_hint})" if item.auth_hint else "") for name, item in named.items())
    wanted = "\n".join(f"{item.requirement_id} ({item.origin}): {item.text}" for item in requirements)
    key = fingerprint_of(listing, wanted, account)
    saved = ctx.load("generated_cases", ModelCases)
    if saved and saved.key == key:
        return saved
    proposal = ctx.llm.complete(AGENT, "design functional tests", INSTRUCTIONS + (SIGNED_IN if account else ""),
                                {"endpoints": listing, "requirements": wanted or "None supplied"}, Proposal)
    cases: list[CaseSpec] = []
    rejected = max(0, len(proposal.cases) - MAX_MODEL_CASES)
    for item in proposal.cases[:MAX_MODEL_CASES]:
        try:
            cases.append(compile_case(item, len(cases) + 1, named, {need.requirement_id for need in requirements}, account))
        except ValueError:
            rejected += 1
    result = ModelCases(key=key, cases=cases, rejected=rejected)
    ctx.save("generated_cases", result)
    return result


# --- judging results -----------------------------------------------------------------------------


def _problem(case: CaseSpec, seen: Observation) -> tuple[CaseStatus, str, str]:
    """(status, detail, finding rule or "")."""
    if seen.error == "disconnected":
        return CaseStatus.FAILED, "The application closed the connection without answering", "no-response"
    if seen.status is None:
        return CaseStatus.BLOCKED, f"No answer ({seen.error}) {seen.detail}".strip(), ""
    if seen.status >= 500:  # a server error is a defect even if a model expected it
        return CaseStatus.FAILED, f"The application answered {seen.status}", "server-error"
    if case.rule == "unknown_path":
        if seen.status in {404, 410}:
            return CaseStatus.PASSED, f"Answered {seen.status}", ""
        if seen.status < 300:
            return CaseStatus.FAILED, f"An unknown path answered {seen.status}, not 404", "unknown-path"
        return CaseStatus.PARTIAL, f"Answered {seen.status}, so the handling of unknown paths is not visible", ""
    if case.rule == "expectation":
        if seen.status not in case.expected_status:
            expected = " or ".join(map(str, case.expected_status))
            return CaseStatus.FAILED, f"Answered {seen.status}, but {expected} was expected", "llm-expectation"
        if missing := [key for key in case.expected_json_keys if key not in (seen.keys or [])]:
            return CaseStatus.FAILED, f"Missing JSON keys: {', '.join(missing)[:300]}", "llm-expectation"
    return CaseStatus.PASSED, f"Answered {seen.status}", ""


def _finding(case: CaseSpec, seen: Observation, rule: str, detail: str, base_url: str, evidence: Evidence) -> Finding:
    where = f"{case.method} {case.template}"
    severity, confidence = Severity.MEDIUM, Confidence.HIGH
    title = f"{where} fails with a server error"
    impact = "Users get an unhandled failure for this request."
    advice = "Handle this input or state explicitly and return a 4xx status with a clear message."
    if rule == "server-error" and seen.status in {502, 503, 504}:
        severity, confidence = Severity.LOW, Confidence.LOW
        impact = "The route is not available. The sandbox has no internet access, so a missing service may be the cause."
        advice = "Check whether the route degrades cleanly when a service it depends on is missing."
    elif rule == "no-response":
        title = f"{where} closes the connection without a response"
    elif rule == "unknown-path":
        severity, confidence = Severity.LOW, Confidence.MEDIUM
        title = "Unknown paths do not return 404"
        impact = "Clients, monitoring and crawlers cannot tell a missing page from a real one."
        advice = "Return 404 for unknown paths. A single-page application may intend this for its own routes."
    elif rule == "llm-expectation":
        severity, confidence = Severity.LOW, Confidence.LOW
        title = f"{where} did not behave as a generated test expected"
        impact = "The expectation was proposed by a model, so the test may be wrong and not the application."
        advice = "Compare the evidence with the intended behaviour."
    if case.signed_in:
        detail = f"{detail} for the signed-in test account"
    # One finding per endpoint and problem, however many cases hit it. Expectations differ, so those stay apart.
    identity = case.path + detail if rule == "llm-expectation" else ""
    return Finding(
        fingerprint=fingerprint_of("func.generated", rule, case.method, case.template, identity),
        kind=FindingKind.FUNCTIONAL, category="FUNCTIONAL", title=title, severity=severity, confidence=confidence,
        scanner="shrike-functional", rule_id=rule, file=case.file, line=case.line,
        url=redact(base_url.rstrip("/") + case.path), impact=impact, recommendation=f"{detail}. {advice}",
        evidence=[evidence])


def _evidence(ctx: StepContext, case: CaseSpec, seen: Observation, detail: str) -> Evidence:
    request = [f"{case.method} {case.path}", *(["(sent with the session of the test account)"] if case.signed_in else []), *(f"{name}: {value}" for name, value in case.headers.items()), "",
               case.body or ""]
    answer = [f"Status: {seen.status}" if seen.status else f"Error: {seen.error} {seen.detail}",
              *(f"{name}: {value}" for name, value in seen.headers.items()), "", seen.body]
    text = f"{case.case_id}: {case.title}\n{detail}\n\n--- request\n" + "\n".join(request) + \
           "\n\n--- response\n" + "\n".join(answer) + "\n"
    return ctx.evidence("http", f"{case.method} {case.path}: {detail}"[:300],
                        f"func-generated/{case.case_id}.txt", text)


# --- the step ------------------------------------------------------------------------------------


def own_app(ctx: StepContext) -> p.Target | StepResult:
    """The copy that Shrike started itself, never a --target-url: these tests may write data."""
    app = ctx.app()
    if app is None or not app.base_url:
        return StepResult(status=StepStatus.SKIPPED, summary="No generated tests were run",
                          reason="No application is running in the sandbox")
    base = urlsplit(app.base_url)
    if base.scheme != "http" or not base.hostname:
        return StepResult(status=StepStatus.UNSUPPORTED, summary="No generated tests were run",
                          reason="Only plain HTTP applications in the sandbox can be tested")
    url = p.without_default_port(app.base_url.rstrip("/"))
    return p.Target(url, f"{url}/", url, urlsplit(url).netloc, False)


def run(ctx: StepContext) -> StepResult:
    target = own_app(ctx)
    if isinstance(target, StepResult):
        return target
    with p.account_for(ctx, AGENT, "func-generated", target) as login:
        return _run(ctx, target, login)


def _run(ctx: StepContext, target: p.Target, login: p.Login | None) -> StepResult:
    app, signed_in = ctx.app(), bool(login and login.folder)
    probe_path = (app.health_path if app else None) or "/"
    gaps: list[str] = []
    discovered = ctx.manifest().endpoints
    endpoints = [item for item in discovered if requestable(item) and methods_of(item)]
    if skipped := len(discovered) - len(endpoints):
        gaps.append(f"{skipped} discovered endpoints have a path or method that cannot be requested directly")
    cases = rule_cases(endpoints, signed_in)
    if len(cases) == MAX_RULE_CASES:
        gaps.append(f"Rule-based cases were limited to {MAX_RULE_CASES}")
    if endpoints:
        try:
            proposed = model_cases(ctx, endpoints, signed_in)
            cases += proposed.cases
            if proposed.rejected:
                gaps.append(f"{proposed.rejected} cases proposed by the model were rejected as invalid")
        except LLMError as error:
            gaps.append(f"Only rule-based cases were run: {redact(str(error))}")
    else:
        gaps.append("No endpoints were discovered, so only general cases were run")

    job = {"base_url": target.base_url, "probe_path": probe_path, "time_limit_s": TIME_LIMIT_S,
           "cases": [case.model_dump(include={"case_id", "method", "path", "headers", "body", "signed_in"}) for case in cases]}
    relative, _ = ctx.store.save_text(ctx.scan_id, "generated/http_cases.json", json.dumps(job, indent=1))
    job_file = real(ctx.run_dir / relative)
    job_file.chmod(0o644)  # the container reads it as another user; it holds only synthetic data
    sandbox = Sandbox(ctx.gateway, AGENT)
    sandbox.check()
    sandbox.ensure_image(IMAGE)
    outcome = sandbox.run(
        "generated-tests", IMAGE, ["python", "/work/http_cases.py", "/work/cases.json",
                                   *(["--account", "/login/account.json"] if signed_in else [])],
        "Run generated HTTP tests against the sandboxed application", network="app", user="65534:65534",
        read_only=True, timeout_s=TIME_LIMIT_S + 120,
        mounts=[(SIDECAR / "http_cases.py", "/work/http_cases.py", True),
                (CORE / "redaction.py", "/work/redaction.py", True),
                (CORE / "sidecar" / "probe.py", "/work/probe.py", True), *(login.mounts if login else []), (job_file, "/work/cases.json", True)])
    if login:
        login.clean_logs(outcome)
    if outcome.exit_code or outcome.timed_out or outcome.truncated:
        why = "timed out" if outcome.timed_out else f"exited with code {outcome.exit_code}"
        return StepResult(status=StepStatus.ERROR, summary="Generated tests did not finish", coverage_gaps=gaps,
                          reason=redact(f"The test container {why}: {tail(outcome.stderr_path, 1000)}"))
    try:
        output = SidecarOutput.model_validate_json(Path(outcome.stdout_path).read_bytes())
    except ValidationError:
        return StepResult(status=StepStatus.ERROR, summary="Generated tests did not finish", coverage_gaps=gaps,
                          reason="The test container returned output that could not be read")
    if not output.reachable:
        return StepResult(status=StepStatus.ERROR, summary="No generated tests were run", coverage_gaps=gaps,
                          reason=f"The application did not answer at {target.base_url}")
    return _report(ctx, cases, output, target.base_url, gaps, login)


def _report(ctx: StepContext, cases: list[CaseSpec], output: SidecarOutput, base_url: str,
            gaps: list[str], login: p.Login | None = None) -> StepResult:
    seen = {item.case_id: item for item in output.results}
    results: list[TestCase] = []
    entry: list[TestCase] = []
    if login:
        signing_in, gap = login.case("GEN-000", output.login)
        entry, gaps = [signing_in], [*gaps, *([gap] if gap else [])]
        if not (output.login or {}).get("ok"):  # the gap above says that these were not run
            cases = [case for case in cases if not case.signed_in]
    findings: dict[str, Finding] = {}
    for case in cases:
        observation = seen.get(case.case_id)
        if observation is None:
            results.append(TestCase(case_id=case.case_id, title=case.title, category=case.category,
                                    status=CaseStatus.SKIPPED, detail="Not run: the time limit was reached",
                                    requirement_ids=case.requirement_ids))
            continue
        status, detail, rule = _problem(case, observation)
        evidence = _evidence(ctx, case, observation, detail)
        if rule:
            finding = _finding(case, observation, rule, detail, base_url, evidence)
            findings.setdefault(finding.fingerprint, finding)
        results.append(TestCase(case_id=case.case_id, title=case.title, category=case.category, status=status,
                                detail=detail, duration_ms=observation.duration_ms,
                                requirement_ids=case.requirement_ids, evidence=[evidence]))
    if not output.alive_after:
        evidence = ctx.evidence("test_result", "The application stopped answering while tests ran",
                                "func-generated/unresponsive.txt",
                                "\n".join(f"{item.case_id} {item.status} {item.detail}" for item in results))
        fingerprint = fingerprint_of("func.generated", "stopped-answering")
        findings[fingerprint] = Finding(
            fingerprint=fingerprint, kind=FindingKind.FUNCTIONAL, category="FUNCTIONAL",
            title="The application stopped answering during functional tests", severity=Severity.MEDIUM,
            confidence=Confidence.LOW, scanner="shrike-functional", rule_id="stopped-answering", url=base_url,
            impact="An ordinary request may be able to take the application down. Other tests ran at the same time, "
                   "so they may have contributed.",
            recommendation="Find the last request in the evidence that got an answer, and check the container log.",
            evidence=[evidence])
    refused = {case.case_id for case in cases if case.case_id in seen and seen[case.case_id].status in {401, 403}}
    inside = {(case.method, case.template) for case in cases if case.signed_in and case.case_id not in refused}
    walled = sum(case.case_id in refused and (case.method, case.template) not in inside for case in cases)
    if walled and not login:
        gaps.append(p.LOGIN_HELP)
    if walled:
        gaps.append(f"{walled} cases were answered with 401 or 403, so the code behind the login was not exercised")
    counts = {status.value: sum(item.status is status for item in results) for status in CaseStatus}
    missing = counts["blocked"] + counts["skipped"]
    total, results = len(results), entry + results
    metrics = {**counts, "from_rules": sum(case.source == "rule" for case in cases),
               "from_model": sum(case.source == "model" for case in cases)}
    summary = f"{counts['passed']} of {total} generated cases passed, {counts['failed']} failed"
    if missing:  # what was found still counts, but an unfinished run is neither a pass nor a complete failure
        return StepResult(status=StepStatus.ERROR, summary=summary, findings=list(findings.values()), cases=results,
                          coverage_gaps=gaps, metrics=metrics,
                          reason=f"{missing} of {total} generated cases were not answered or not run")
    if findings or counts["failed"] or any(case.status is CaseStatus.FAILED for case in entry):
        return StepResult(status=StepStatus.FAILED, summary=summary, findings=list(findings.values()), cases=results,
                          coverage_gaps=gaps, metrics=metrics)
    if not counts["passed"]:
        return StepResult(status=StepStatus.ERROR, summary=summary, cases=results, coverage_gaps=gaps,
                          metrics=metrics, reason="No case produced a usable result")
    return StepResult(status=StepStatus.PASSED, summary=summary, cases=results, coverage_gaps=gaps, metrics=metrics)
