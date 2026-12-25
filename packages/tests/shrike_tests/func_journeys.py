"""Journeys of several steps through the running application: sign in and out, and the life of an item.

The rules recognise journeys in the API description and a model may propose more, both as data. A fixed script sends
the requests, twice, from a container that reaches nothing but Shrike's own copy of the application. It writes data,
so a --target-url is never used. What cannot be judged is reported as a gap, not as a pass.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from pydantic import Field, ValidationError

from shrike import target as p
from shrike.context import LLMError, StepContext
from shrike.contracts import (
    CaseStatus,
    Confidence,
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
from shrike_tests import journey_plan as plan
from shrike_tests.func_generated import AGENT, IMAGE, PARAMETER, SIDECAR, own_app

NAME = "func.journeys"
TIME_LIMIT_S = 600
MAX_MODEL_JOURNEYS = 8
MAX_MODEL_STEPS = 10
SAVED = re.compile(r"[a-z][a-z0-9_]{0,20}")
RESTART_GAP = "Whether data survives a restart of the application was not tested: Shrike has no check for it"
INSTRUCTIONS = f"""You are a QA engineer. Design journeys of several requests through a running web application.
Use only the operations in the list, by their ids. Each step names an operation_id and fills its path_params, query and
json_body. The text {{{{unique}}}} stands for a new value in every run: use it in names and addresses. To use a value
from an answer later, save it: {{"task": "id"}} saves the JSON field id as {{{{task}}}}, for later steps to use.
PUT, PATCH and DELETE may only be used on an item that an earlier POST step of the same journey created and saved.
State in expected_status which HTTP status codes a correct application may return, and in expected_fields only values
that the answer must repeat. List the ids of the requirements that a journey checks in requirement_ids. Use invented,
obviously synthetic data, and do not send attack payloads. Do not sign in or out: signed_in chooses whether the test
account's session is used. Give at most {MAX_MODEL_JOURNEYS} journeys of at most {MAX_MODEL_STEPS} steps."""


class ProposedStep(Model):
    operation_id: str
    path_params: dict[str, str] = {}
    query: dict[str, str] = {}
    json_body: Any = None
    signed_in: bool = True
    save: dict[str, str] = {}
    expected_status: list[int]
    expected_fields: dict[str, str | int | float | bool] = {}


class ProposedJourney(Model):
    title: str
    steps: list[ProposedStep]
    requirement_ids: list[str] = []


class JourneyProposal(Model):
    journeys: list[ProposedJourney] = []


class ModelJourneys(Model):
    """Kept so that a repeated run follows the same journeys and does not pay for the model again."""

    key: str
    journeys: list[plan.Journey]
    rejected: int = 0


class Seen(Model):
    status: int
    error: str
    ms: float
    json_: bool = Field(alias="json")
    asks_password: bool
    fallback: bool
    saved: dict[str, str]
    fields: dict[str, str]
    markers: list[str]
    listed: bool | None
    soft_delete: bool
    exchange: str


class SessionSeen(Model):
    login: bool
    page: str
    template: str
    refused: bool
    sign_out: int | None
    known: bool
    still_shown: bool | None
    token: bool
    exchanges: list[tuple[str, str]]
    after: int = 0
    refused_after: bool = False


class Output(Model):
    reachable: bool
    error: str = ""
    login: dict[str, Any] | None = None
    sessions: list[SessionSeen] = []
    rounds: dict[str, list[list[Seen]]] = {}
    alive_after: bool = False


class Verdict(Model):
    status: CaseStatus
    detail: str
    rule: str = ""  # set only for a defect
    step: int = 0


RULES: dict[str, tuple[Severity, Confidence, str, str, list[str]]] = {
    # rule: severity, confidence, title, impact and advice, CWE
    "server-error": (Severity.MEDIUM, Confidence.HIGH, "fails with a server error during an ordinary journey",
                     "Users get an unhandled failure.|Handle this input or state and return a clear answer.", []),
    "unavailable": (Severity.MEDIUM, Confidence.HIGH, "is documented but not available",
                    "Clients built from the description fail.|Implement the operation or remove it from the description.", []),
    "unprotected-write": (Severity.HIGH, Confidence.HIGH, "creates data without signing in",
                          ("Anyone who can reach the API can add data, although the description requires credentials."
                          "|Enforce authentication on the server for this operation."), ["CWE-306"]),
    "not-readable": (Severity.MEDIUM, Confidence.HIGH, "does not find an item that was just created",
                     ("Users lose what they entered, or cannot reach it.|Check that creating stores the item, and that the "
                     "identifier in the answer is the one this address expects."), []),
    "not-stored": (Severity.MEDIUM, Confidence.MEDIUM, "returns other values than were stored",
                   "Users find something else than they entered.|Check how the creation stores the named fields.", []),
    "update-lost": (Severity.MEDIUM, Confidence.HIGH, "reports success but changes nothing",
                    "Users believe a change was saved, but it was lost.|Store the change, or refuse the request.", []),
    "still-there": (Severity.MEDIUM, Confidence.HIGH, "reports success but the item can still be read",
                    "Data that users deleted stays available.|Remove the item, or return 404 or 410 for it.", []),
    "limit-ignored": (Severity.LOW, Confidence.HIGH, "accepts values outside its documented limits",
                      "Invalid data can reach storage or later processing.|Validate requests against the documented limits.",
                      ["CWE-20"]),
    "refused-but-stored": (Severity.MEDIUM, Confidence.HIGH, "stores data although it refuses the request",
                           ("Invalid data is stored, and a user who tries again creates duplicates."
                           "|Validate before storing, or undo the change when the request fails."), ["CWE-20"]),
    "sign-out-ineffective": (Severity.MEDIUM, Confidence.HIGH, "does not end the session",
                             ("The next person at a shared computer can continue as the user."
                             "|End the session on the server and clear its cookie."), ["CWE-613"]),
    "llm-expectation": (Severity.LOW, Confidence.LOW, "did not behave as a proposed journey expected",
                        ("The expectation was proposed by a model, so the journey may be wrong and not the application."
                        "|Compare the evidence with the intended behaviour."), []),
}


# --- journeys proposed by a model ----------------------------------------------------------------


def compile_journey(item: ProposedJourney, number: int, known: dict[str, plan.Operation], requirements: set[str],
                    account: bool) -> plan.Journey:
    """Turn a proposal into requests, or raise ValueError. This is where a model's choices are bounded."""
    if not 1 < len(item.steps) <= MAX_MODEL_STEPS:
        raise ValueError("a journey needs several steps, but not too many")
    saved: set[str] = set()
    created: dict[str, str] = {}  # saved name -> the address where the item was created
    steps = []

    def checked(value: Any) -> Any:
        """Every {{name}} must be the marker or something an earlier step saved."""
        text = json.dumps(value)
        if len(text) > plan.MAX_BODY or set(re.findall(r"\{\{(.*?)\}\}", text)) - saved - {"unique"}:
            raise ValueError("a value is too large or uses an unknown name")
        return value

    for step in item.steps:
        operation = known.get(step.operation_id)
        if operation is None or UNSAFE.search(operation.path) or plan.SIGN_IN.search(operation.path):
            raise ValueError("unknown or unsuitable operation")
        if step.signed_in and not account:
            step.signed_in = False

        def fill(match: re.Match[str], given: dict[str, str] = step.path_params,
                 available: frozenset[str] = frozenset(saved | {"unique"})) -> str:
            names = re.split(r"[:=]", match[0].strip("{}<>[]:"))
            value = next((given[name] for name in names if name in given), "")
            whole = re.fullmatch(r"\{\{(\w+)\}\}", value)
            if whole and whole[1] in available:
                return value
            if not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", value):
                raise ValueError("a path parameter is missing or unusable")
            return value

        path = PARAMETER.sub(fill, operation.path)
        if operation.method in {"PUT", "PATCH", "DELETE"} and path.rstrip("/") not in {
                f"{place}/{{{{{name}}}}}" for name, place in created.items()}:
            raise ValueError("only items created in the same journey may be changed")
        place = path.rstrip("/")
        for index, (name, value) in enumerate(step.query.items()):
            if not re.fullmatch(r"[A-Za-z0-9_.\[\]-]{1,60}", name) or not re.fullmatch(r"[\w .,:@{}-]{0,200}", value, re.ASCII):
                raise ValueError("a query is not allowed")
            path += ("&" if index else "?") + f"{name}={checked(value).replace(' ', '%20')}"
        if step.json_body is not None and operation.method in {"GET", "HEAD"}:
            raise ValueError("a GET request has no body")
        if not step.expected_status or any(not 100 <= status <= 499 for status in step.expected_status):
            raise ValueError("expected_status is not usable")
        compare = checked(dict(list(step.expected_fields.items())[:20]))
        steps.append(plan.JourneyStep(
            label=f"{operation.method} {operation.path}", check="model", method=operation.method, path=path,
            template=operation.path, signed_in=step.signed_in, body=checked(step.json_body), compare=compare,
            expect="status", status=sorted(set(step.expected_status)), save={key: [name] for key, name in step.save.items()}))
        if any(not SAVED.fullmatch(name) or name in {"unique", "changed", "other"} or len(field) > 100
               for name, field in step.save.items()):
            raise ValueError("a saved value has an unusable name")
        saved |= step.save.keys()
        # A name saved again from something else no longer stands for an item of this journey.
        created = {name: at for name, at in created.items() if name not in step.save}
        if operation.method == "POST":
            created |= dict.fromkeys(step.save, place)
    return plan.Journey(journey_id=f"JRN-M{number:03d}", title=redact(item.title)[:200], source="model", steps=steps,
                        requirement_ids=[name for name in item.requirement_ids if name in requirements])


def model_journeys(ctx: StepContext, known: list[plan.Operation], account: bool) -> ModelJourneys:
    named = {f"O{number}": item for number, item in enumerate(known[:200], 1)}

    def fields(item: plan.Operation) -> str:
        if not isinstance(item.body, dict):
            return ""
        required = item.body.get("required") or []
        names = [f"{name[:60]}{'*' if name in required else ''}" for name in list(item.body.get("properties") or {})[:30]]
        return f" (JSON fields, * is required: {', '.join(names)})" if names else ""

    listing = "\n".join(f"{name}: {item.method} {item.path}{' (needs signing in)' if item.secured else ''}{fields(item)}"
                        for name, item in named.items())
    needs = (ctx.load("requirements", RequirementSet) or RequirementSet()).requirements
    wanted = "\n".join(f"{item.requirement_id} ({item.origin}): {item.text}" for item in needs)
    key = fingerprint_of(listing, wanted, account)
    saved = ctx.load("model_journeys", ModelJourneys)
    if saved and saved.key == key:
        return saved
    proposal = ctx.llm.complete(AGENT, "design journeys", INSTRUCTIONS, {
        "operations": listing, "requirements": wanted or "None supplied",
        "test account": "configured" if account else "none, so every request is anonymous"}, JourneyProposal)
    journeys: list[plan.Journey] = []
    rejected = max(0, len(proposal.journeys) - MAX_MODEL_JOURNEYS)
    for item in proposal.journeys[:MAX_MODEL_JOURNEYS]:
        try:
            journeys.append(compile_journey(item, len(journeys) + 1, named, {need.requirement_id for need in needs}, account))
        except ValueError:
            rejected += 1
    result = ModelJourneys(key=key, journeys=journeys, rejected=rejected)
    ctx.save("model_journeys", result)
    return result


# --- judging -------------------------------------------------------------------------------------


def judge(journey: plan.Journey, seen: list[Seen]) -> Verdict:
    """What one round shows. Only behaviour that contradicts the description or plain sense is a failure."""
    doubts: list[str] = []
    fields: dict[str, str] = {}
    source, note, later, fallback = "", "", False, False
    index = 0

    def stop(status: CaseStatus, detail: str, rule: str = "") -> Verdict:
        return Verdict(status=status, detail=detail, rule=rule, step=index)

    for index, (step, answer) in enumerate(zip(journey.steps, seen, strict=False)):
        code, check = answer.status, step.check
        good = 200 <= code < 300
        unfinished = CaseStatus.PARTIAL if index and journey.steps[index - 1].check != "denied" else CaseStatus.BLOCKED
        if not code:
            return stop(CaseStatus.BLOCKED, f"{step.label}: no answer ({answer.error})")
        if code >= 500 and code != 501:
            if code in {502, 503, 504}:  # the sandbox has no internet access, so a missing service may be the cause
                return stop(CaseStatus.BLOCKED, f"{step.label}: answered {code}, so a service it needs may be missing")
            return stop(CaseStatus.FAILED, f"{step.label}: answered {code}", "server-error")
        if check == "model":
            if code not in step.status:
                return stop(CaseStatus.FAILED, f"{step.label}: answered {code}, but "
                            f"{' or '.join(map(str, step.status))} was expected", "llm-expectation")
            if wrong := [name for name, state in answer.fields.items() if state != "same"]:
                return stop(CaseStatus.FAILED, f"{step.label}: {', '.join(wrong)[:200]} was not as expected", "llm-expectation")
            if missing := step.save.keys() - answer.saved.keys():
                return stop(CaseStatus.PARTIAL, f"{step.label}: the answer has no value for {', '.join(sorted(missing))}")
            continue
        if check == "denied":
            if good and not answer.asks_password and "unique" in answer.markers:
                return stop(CaseStatus.FAILED, f"{step.label}: answered {code} and created the item", "unprotected-write")
            if not (code in {401, 403} or 300 <= code < 400 or answer.asks_password):
                doubts.append(f"{step.label}: answered {code}, so protection is not visible")
            continue
        if code in {401, 403} and check not in {"gone", "unstored"}:
            if step.optional:
                doubts.append(f"{step.label}: answered {code}")
                continue
            return stop(unfinished, f"{step.label}: answered {code}, so a sign-in, a role or a CSRF token is missing")
        if code in {405, 501} and not step.documented:
            return stop(CaseStatus.PARTIAL, f"{step.label}: answered {code}")
        if code in {405, 501} and not step.optional:
            return stop(CaseStatus.FAILED, f"{step.label}: answered {code}", "unavailable")
        if check == "limit":
            if good:
                return stop(CaseStatus.FAILED, f"{step.label}: answered {code} instead of refusing it", "limit-ignored")
            if code in {404, 405, 409, 415, 429} or code < 400:
                doubts.append(f"{step.label}: answered {code}, which does not show a check of the value")
        elif check in {"create", "valid"}:
            if not good:
                return stop(CaseStatus.BLOCKED, f"{step.label}: answered {code}, so Shrike's sample data was not accepted "
                                                "and nothing further can be concluded")
            later, fallback = code == 202, answer.fallback
            if step.save and not answer.saved:
                return stop(CaseStatus.PARTIAL, f"{step.label}: the answer does not identify the new item, so it was not "
                                                "followed further")
            source = answer.saved.get("id", "")
        elif check in {"read", "reread"} and not good:
            certain = source in {"parameter", "location"} or re.search(r"(?i)id$|^num|number$|^pk$", journey.parameter)
            if check == "read" and code in {404, 410} and certain and not later:
                return stop(CaseStatus.FAILED, f"{step.label}: answered {code} for the item that was just created",
                            "not-readable")
            return stop(CaseStatus.PARTIAL, f"{step.label}: answered {code}")
        elif check == "read":
            fields = answer.fields
            wrong = [name for name, state in fields.items() if state == "differs"]
            # The marker may still be there in another form, for example inside a longer text.
            if wrong and not fallback and "unique" not in answer.markers and not later:
                return stop(CaseStatus.FAILED, f"{step.label}: {', '.join(wrong)[:200]} is not what was sent", "not-stored")
            if step.compare and "same" not in fields.values():
                doubts.append(f"{step.label}: the answer does not show the values that were sent")
        elif check == "reread":
            shown = [name for name, state in answer.fields.items() if state == "differs" and fields.get(name) == "same"]
            if shown and "unique" in answer.markers and "changed" not in answer.markers and not later and not fallback:
                return stop(CaseStatus.FAILED, f"{step.label}: {', '.join(shown)[:200]} still has the old value", "update-lost")
            if "same" not in answer.fields.values():
                doubts.append(f"{step.label}: the change is not visible")
        elif check == "list":
            if not good:
                doubts.append(f"{step.label}: answered {code}")
            elif not answer.listed and not {"unique", "changed"} & set(answer.markers):
                doubts.append(f"{step.label}: the item is not in the answer, which may be paged or filtered")
        elif check in {"update", "delete"}:
            if not good:
                return stop(CaseStatus.PARTIAL, f"{step.label}: answered {code}, so the journey ended here")
            later = later or code == 202
        elif check == "gone":
            if good and {"unique", "changed"} & set(answer.markers):
                if later or answer.soft_delete:
                    doubts.append(f"{step.label}: the item can still be read, but may be marked as deleted")
                else:
                    return stop(CaseStatus.FAILED, f"{step.label}: answered {code} with the deleted item", "still-there")
            elif code not in {404, 410}:
                doubts.append(f"{step.label}: answered {code}, so it is not visible whether the item is gone")
        elif check == "unstored":
            if "other" in answer.markers:
                return stop(CaseStatus.FAILED, f"{step.label}: the list holds an item whose creation was refused",
                            "refused-but-stored")
            if not good or "unique" not in answer.markers or fallback:
                note = ". Whether refused items were stored is not visible"  # the limits themselves were checked
    if len(seen) < len(journey.steps):
        return stop(CaseStatus.PARTIAL, "The journey ended early")
    if doubts:
        return stop(CaseStatus.PARTIAL, "; ".join(doubts))
    return stop(CaseStatus.PASSED, f"All {len(seen)} steps behaved as expected{note}")


def judge_session(seen: SessionSeen) -> Verdict:
    def verdict(status: CaseStatus, detail: str, rule: str = "") -> Verdict:
        return Verdict(status=status, detail=detail, rule=rule)

    if not seen.login:
        return verdict(CaseStatus.BLOCKED, "The test account could not sign in again")
    if not seen.page:
        return verdict(CaseStatus.PARTIAL, "Signed in, but no page was found that only a signed-in user sees")
    if seen.sign_out is None:
        return verdict(CaseStatus.PARTIAL, f"{seen.page} needs signing in, but no way to sign out was found")
    if not seen.sign_out or seen.sign_out >= 400:
        return verdict(CaseStatus.PARTIAL, f"Signing out was refused with {seen.sign_out}")
    if seen.still_shown and seen.token:
        return verdict(CaseStatus.PARTIAL, "The token is still accepted after signing out, which is usual unless the client "
                                           "drops it")
    if seen.still_shown and not seen.known:
        return verdict(CaseStatus.PARTIAL, "No sign-out link or endpoint is known, and the usual address had no effect")
    if seen.still_shown and seen.sign_out != 204 and not 300 <= seen.sign_out < 400:
        return verdict(CaseStatus.PARTIAL, f"{seen.page} is still shown, but the answer {seen.sign_out} does not show that "
                                           "the application took this as signing out")
    if seen.still_shown:
        return verdict(CaseStatus.FAILED, f"{seen.page} is still shown after signing out", "sign-out-ineffective")
    if not seen.refused:
        return verdict(CaseStatus.PARTIAL, f"{seen.page} differs for a signed-in user, but does not ask others to sign in")
    if not seen.refused_after:
        return verdict(CaseStatus.PARTIAL, f"{seen.page} answered {seen.after} after signing out")
    return verdict(CaseStatus.PASSED, f"{seen.page} is shown to the signed-in user only, and refused after signing out")


def agree(verdicts: list[Verdict]) -> Verdict:
    """A defect counts only if it shows in both rounds: a job of the application may change an item, too."""
    failed = next((item for item in verdicts if item.rule), None)
    if failed and (len(verdicts) < 2 or any(item.rule != failed.rule for item in verdicts)):
        return Verdict(status=CaseStatus.PARTIAL, step=failed.step,
                       detail=f"Seen in one of two rounds only, so it may be a coincidence: {failed.detail}")
    order = [CaseStatus.FAILED, CaseStatus.BLOCKED, CaseStatus.PARTIAL, CaseStatus.PASSED]
    return min(verdicts, key=lambda item: order.index(item.status))


# --- the step ------------------------------------------------------------------------------------


def run(ctx: StepContext) -> StepResult:
    if ctx.options.get("target_url"):
        return StepResult(status=StepStatus.SKIPPED, summary="No journeys were followed",
                          reason="Journeys write data, so they run only against the copy that Shrike starts itself, "
                                 "never against a target URL")
    target = own_app(ctx)
    if isinstance(target, StepResult):
        return target.model_copy(update={"summary": "No journeys were followed"})
    with p.account_for(ctx, AGENT, "func-journeys", target) as login:
        return _run(ctx, target, login)


def _run(ctx: StepContext, target: p.Target, login: p.Login | None) -> StepResult:
    gaps = [RESTART_GAP]
    manifest = ctx.manifest()
    sandbox = Sandbox(ctx.gateway, AGENT)
    sandbox.check()
    if blocked := p.tool_image(ctx, sandbox, IMAGE):
        return blocked
    spec = plan.read_spec(ctx, manifest.openapi_files, gaps)
    if spec is None:
        found = _send(ctx, sandbox, target, {"mode": "describe"}, None)
        if isinstance(found, StepResult):
            return found
        try:
            live = plan.plain(found.get("openapi"))
        except (ValueError, RecursionError):
            live = None
            gaps.append("The API description that the application serves is too large and was not used")
        spec = live if isinstance(live, dict) and isinstance(live.get("paths"), dict) else None
    known = plan.list_operations(spec, manifest.endpoints, gaps)
    try:
        journeys = plan.recognise(known, plan.optional_security(spec), gaps)
    except (AttributeError, KeyError, TypeError, ValueError, OverflowError, RecursionError):
        journeys = []
        gaps.append("The API description has an unexpected structure, so no journeys were recognised in it")
    if not any(item.category == "journey" for item in journeys):
        gaps.append("No item that can be created and read back was recognised, so its life cycle was not tested")
    for number, item in enumerate(journeys, 1):
        item.journey_id = f"JRN-{number:03d}"
    account = bool(login and login.folder)
    if known:
        try:
            proposed = model_journeys(ctx, known, account)
            journeys += proposed.journeys
            if proposed.rejected:
                gaps.append(f"{proposed.rejected} journeys proposed by the model were rejected as invalid")
        except LLMError as error:
            gaps.append(f"Only journeys found by rules were followed: {redact(str(error))}")
    if not login:
        gaps.append("Signing in and out was not tested, because no test account is configured")
        if any(item.secured for item in known):
            gaps.append(p.LOGIN_HELP)
        if not journeys:
            return StepResult(status=StepStatus.SKIPPED, summary="No journeys were followed", coverage_gaps=gaps,
                              reason="No journey was recognised and no test account is configured")
    job = {"mode": "run", "time_limit_s": TIME_LIMIT_S, "journeys": [item.model_dump() for item in journeys],
           "protected": [item.path for item in known if item.method == "GET" and item.secured
                         and not UNSAFE.search(item.path)][:30],
           "endpoints": [{"method": item.method, "path": item.path} for item in known]}
    data = _send(ctx, sandbox, target, job, login)
    if isinstance(data, StepResult):
        return data.model_copy(update={"coverage_gaps": gaps})
    try:
        output = Output.model_validate(data)
    except ValidationError:
        return StepResult(status=StepStatus.ERROR, summary="The journeys did not finish", coverage_gaps=gaps,
                          reason="The test container returned output that could not be read")
    return _report(ctx, target, journeys, output, login, gaps)


def _send(ctx: StepContext, sandbox: Sandbox, target: p.Target, job: dict[str, Any],
          login: p.Login | None) -> dict[str, Any] | StepResult:
    mode = job["mode"]
    relative, _ = ctx.store.save_text(ctx.scan_id, f"generated/journeys_{mode}.json", json.dumps(job, indent=1))
    job_file = real(ctx.run_dir / relative)
    job_file.chmod(0o644)  # the container reads it as another user; it holds only synthetic data
    signed_in = bool(login and login.folder)
    outcome = sandbox.run(
        f"journeys-{mode}", IMAGE, ["python", "-B", "/work/journeys.py", "/work/job.json", "--base", target.base_url,
                                    *(["--account", "/login/account.json"] if signed_in else [])],
        "Follow generated journeys through the sandboxed application", network="app", user="65534:65534", read_only=True,
        timeout_s=TIME_LIMIT_S + 300,
        mounts=[(SIDECAR / "journeys.py", "/work/journeys.py", True),
                (CORE / "redaction.py", "/work/redaction.py", True),
                (CORE / "sidecar" / "probe.py", "/work/probe.py", True), *(login.mounts if login else []),
                (job_file, "/work/job.json", True)])
    if login:
        login.clean_logs(outcome)
    failed = StepResult(status=StepStatus.ERROR, summary="The journeys did not finish", reason="")
    if outcome.exit_code or outcome.timed_out or outcome.truncated:
        why = "timed out" if outcome.timed_out else f"exited with code {outcome.exit_code}"
        return failed.model_copy(update={
            "reason": redact(f"The test container {why}: {tail(outcome.stderr_path, 1000)}")})
    try:
        data = json.loads(Path(outcome.stdout_path).read_bytes())
    except (ValueError, RecursionError):
        data = None
    if not isinstance(data, dict):
        return failed.model_copy(update={"reason": "The test container returned output that could not be read"})
    if not data.get("reachable"):
        return failed.model_copy(update={"reason": f"The application did not answer at {target.base_url}"})
    result: dict[str, Any] = login.clean(data) if login else data
    return result


def _report(ctx: StepContext, target: p.Target, journeys: list[plan.Journey], output: Output, login: p.Login | None,
            gaps: list[str]) -> StepResult:
    cases: list[TestCase] = []
    findings: dict[str, Finding] = {}
    links = _requirements(ctx)
    if login:
        case, gap = login.case("JRN-000", output.login)
        cases.append(case)
        gaps += [gap] if gap else []
        if output.sessions:
            cases.append(_session_case(ctx, target, output.sessions, links, findings))
    for journey in journeys:
        case = TestCase(case_id=journey.journey_id, title=journey.title, category=journey.category,
                        status=CaseStatus.SKIPPED, detail="Not run: the time limit was reached",
                        requirement_ids=journey.requirement_ids)
        if rounds := output.rounds.get(journey.journey_id):
            verdict = agree([judge(journey, seen) for seen in rounds])
            case.status, case.detail = verdict.status, redact(verdict.detail)[:500]
            case.duration_ms = round(sum(seen.ms for seen in rounds[0]), 1)
            case.evidence = [_evidence(ctx, journey, rounds, verdict)]
            if journey.source == "rule":
                case.requirement_ids = _linked(journey, rounds[0], verdict, links)
            if verdict.rule:
                step = journey.steps[verdict.step]
                finding = _finding(target, verdict, f"{step.method} {step.template}", case)
                findings.setdefault(finding.fingerprint, finding)
        cases.append(case)
    unclear = [case for case in cases if case.status in {CaseStatus.PARTIAL, CaseStatus.BLOCKED, CaseStatus.SKIPPED}
               and case.case_id != "JRN-000"]
    gaps += [f"{case.title}: {case.detail}"[:400] for case in unclear[:20]]
    if not output.alive_after:
        gaps.append("The application stopped answering while journeys were followed")
    counts = {status.value: sum(case.status is status for case in cases) for status in CaseStatus}
    metrics = {**counts, "from_rules": sum(item.source == "rule" for item in journeys),
               "from_model": sum(item.source == "model" for item in journeys)}
    # Signing in is only the way in: on its own it does not make a journey.
    passed = sum(case.status is CaseStatus.PASSED and case.case_id != "JRN-000" for case in cases)
    total = len(cases) - bool(login)
    result = StepResult(status=StepStatus.PASSED, summary=f"{passed} of {total} journeys passed, {len(unclear)} could not be "
                        f"judged completely, {len(findings)} problems", findings=list(findings.values()), cases=cases,
                        coverage_gaps=gaps, metrics=metrics)
    if findings or counts["failed"]:
        result.status = StepStatus.FAILED
    elif not output.alive_after:
        result.status, result.reason = StepStatus.ERROR, "The application stopped answering while journeys were followed"
    elif not passed:
        result.status, result.reason = StepStatus.BLOCKED, "No journey could be followed to its end"
    return result


def _session_case(ctx: StepContext, target: p.Target, sessions: list[SessionSeen], links: dict[tuple[str, str], list[tuple[str, bool]]],
                  findings: dict[str, Finding]) -> TestCase:
    verdict = agree([judge_session(seen) for seen in sessions])
    seen = sessions[0]
    title = "Sign in, open a protected page, sign out, and be refused"
    text = f"{title}\n{verdict.detail}\n" + "".join(f"\n--- {label}\n{exchange}\n" for label, exchange in seen.exchanges)
    case = TestCase(case_id="JRN-S01", title=title, category="authentication", status=verdict.status,
                    detail=redact(verdict.detail)[:500],
                    evidence=[ctx.evidence("http", f"{title}: {verdict.detail}"[:300], "func-journeys/JRN-S01.txt", text)])
    if verdict.status is CaseStatus.PASSED:  # the page answered the user and refused an anonymous request
        case.requirement_ids = [name for name, _ in links.get(("GET", plan.shape(seen.template)), [])]
    if verdict.rule:
        finding = _finding(target, verdict, "Signing out", case)
        findings[finding.fingerprint] = finding
    return case


def _evidence(ctx: StepContext, journey: plan.Journey, rounds: list[list[Seen]], verdict: Verdict) -> Evidence:
    lines = [f"{journey.journey_id}: {journey.title}", verdict.detail, ""]
    for number, seen in enumerate(rounds, 1):
        answers = ", ".join(f"{step.label} {answer.status or answer.error}"
                            for step, answer in zip(journey.steps, seen, strict=False))
        lines.append(f"Round {number}: {answers}")
    for index, (step, answer) in enumerate(zip(journey.steps, rounds[0], strict=False), 1):
        lines += ["", f"--- step {index}: {step.label}", *(["(sent a second time with the documented examples)"]
                                                         if answer.fallback else []), answer.exchange]
    return ctx.evidence("http", f"{journey.title}: {verdict.detail}"[:300], f"func-journeys/{journey.journey_id}.txt",
                        "\n".join(lines) + "\n")


def _finding(target: p.Target, verdict: Verdict, where: str, case: TestCase) -> Finding:
    severity, confidence, title, text, cwe = RULES[verdict.rule]
    impact, _, advice = text.partition("|")
    guess = verdict.rule == "llm-expectation"
    return Finding(
        fingerprint=fingerprint_of(NAME, verdict.rule, where, case.title + verdict.detail if guess else ""),
        kind=FindingKind.SECURITY if verdict.rule in {"unprotected-write", "sign-out-ineffective"} else FindingKind.FUNCTIONAL,
        category="FUNCTIONAL", title=f"{where} {title}", severity=severity, confidence=confidence,
        scanner="shrike-functional", rule_id=verdict.rule, cwe=cwe,
        url=redact(target.shown_url + (where.partition(" ")[2] if where.partition(" ")[2].startswith("/") else "/")),
        impact=impact, recommendation=f"{redact(verdict.detail)}. {advice}", evidence=case.evidence)


# --- requirements --------------------------------------------------------------------------------


def _requirements(ctx: StepContext) -> dict[tuple[str, str], list[tuple[str, bool]]]:
    """Inferred "GET /x answers valid requests" by operation, and whether it also promises to refuse anonymous ones.

    Free text is never matched here: only a model may link a journey to a supplied requirement.
    """
    linked: dict[tuple[str, str], list[tuple[str, bool]]] = {}
    for need in (ctx.load("requirements", RequirementSet) or RequirementSet()).requirements:
        name, found, guard = need.text.partition(" answers valid requests")
        method, _, path = name.partition(" ")
        if need.origin == "inferred" and found and path.startswith("/"):
            linked.setdefault((method, plan.shape(path)), []).append((need.requirement_id, bool(guard)))
    return linked


def _linked(journey: plan.Journey, seen: list[Seen], verdict: Verdict,
            links: dict[tuple[str, str], list[tuple[str, bool]]]) -> list[str]:
    """A case's status counts for every requirement it names, so a failure names only the operation that failed."""
    if verdict.rule in {"server-error", "unavailable", "not-readable", "unprotected-write"}:
        step = journey.steps[verdict.step]
        return [name for name, _ in links.get((step.method, plan.shape(step.template)), [])]
    if verdict.status is not CaseStatus.PASSED or journey.category != "journey":
        return []
    pairs = [(step, answer) for step, answer in zip(journey.steps, seen, strict=False)]
    refused = {(step.method, plan.shape(step.template)) for step, _ in pairs if step.check == "denied"}
    answered = {(step.method, plan.shape(step.template)) for step, answer in pairs
                if step.check not in {"denied", "gone"} and 200 <= answer.status < 300}
    return sorted({name for place in answered for name, guard in links.get(place, []) if not guard or place in refused})
