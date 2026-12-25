import copy
import importlib.util
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
import yaml
from shrike_tests import func_generated, func_journeys, journey_plan
from shrike_tests.sidecar import http_cases, journeys

from shrike.config import Config, SecurityConfig, TestAccount
from shrike.contracts import (
    Action,
    AppRuntime,
    CaseStatus,
    Confidence,
    Endpoint,
    Manifest,
    Requirement,
    RequirementSet,
    StepStatus,
    ToolOutcome,
)
from shrike.gateway import ApprovalRequired
from shrike.sandbox import Sandbox

FIXTURES = Path(__file__).resolve().parents[3] / "tests" / "fixtures"
SPEC = yaml.safe_load((FIXTURES / "taskboard" / "openapi.yaml").read_text(encoding="utf-8"))
WORD = "taskboard+demo/only"  # quoting changes it, so every spelling has to be masked
ACCOUNT = TestAccount(username="demo", password="${TASKBOARD_WORD}", username_field="user")
APPROVED = Config(test_account=ACCOUNT, security=SecurityConfig(pre_approved=[Action.PROVIDE_CREDENTIALS]))


def load(name, path):
    spec: Any = importlib.util.spec_from_file_location(name, path)
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def serve():
    servers = []

    def start(handler):
        handler.log_message = lambda *args: None
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        servers.append(server)
        threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True).start()
        return f"http://127.0.0.1:{server.server_port}"

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


@pytest.fixture
def taskboard(serve, monkeypatch):
    """taskboard(route=..., Board=...) starts the sample application, with parts of it replaced by faulty ones."""
    monkeypatch.setenv("DEMO_WORD", WORD)
    monkeypatch.setenv("TASKBOARD_WORD", WORD)
    module = load("taskboard_server", FIXTURES / "taskboard" / "board" / "server.py")

    def start(board=None, **methods):
        store = type("Store", (module.Board,), board or {})()
        handler = type("App", (module.Handler,), {"board": store, "sessions": set(), **methods})
        return serve(handler), module

    return start


@pytest.fixture(autouse=True)
def in_process(monkeypatch, tmp_path):
    """Replaces only the container: the real sidecars run here, on the real job and account files."""
    commands = []

    def fake_run(self, suffix, image, command, purpose, **options):
        commands.append((suffix, command, options))
        paths = {target: str(source) for source, target, _ in options["mounts"]}

        def host(argument):
            folder = next((name for name in paths if argument == name or argument.startswith(name + "/")), None)
            return argument.replace(folder, paths[folder], 1) if folder else argument

        arguments = [host(item) for item in command if item not in {"python", "-B"}]
        out = tmp_path / f"{suffix}.json"
        with out.open("w", encoding="utf-8") as file, monkeypatch.context() as patch:
            patch.setattr("sys.argv", arguments)
            patch.setattr("sys.stdout", file)
            code = (http_cases if "http_cases" in arguments[0] else journeys).main()
        return ToolOutcome(exit_code=code or 0, stdout_path=str(out), stderr_path=str(out), duration_s=0)

    monkeypatch.setattr(Sandbox, "check", lambda self: "28")
    monkeypatch.setattr(Sandbox, "ensure_image", lambda self, image: None)
    monkeypatch.setattr(Sandbox, "run", fake_run)
    return commands


ENDPOINTS = [Endpoint(method=method, path=path, file="server.py", auth_hint="cookie") for method, path in (
    ("GET", "/api/tasks"), ("POST", "/api/tasks"), ("GET", "/api/tasks/{task_id}"), ("PATCH", "/api/tasks/{task_id}"),
    ("DELETE", "/api/tasks/{task_id}"), ("POST", "/logout"))]


def prepare(make_ctx, url, spec: Any = SPEC, config=APPROVED, endpoints=ENDPOINTS, **extra):
    files = {"openapi.json": json.dumps(spec)} if spec else {}
    ctx = make_ctx(files, config=config, **extra)
    ctx.save("manifest", Manifest(target=str(ctx.target), endpoints=endpoints, openapi_files=list(files)))
    texts = [(item, "inferred", f"{item.method} {item.path} answers valid requests and refuses unauthenticated ones")
             for item in endpoints]
    ctx.save("requirements", RequirementSet(requirements=[
        *(Requirement(requirement_id=f"REQ-{number}", text=text, origin=origin)
          for number, (_, origin, text) in enumerate(texts, 1)),
        Requirement(requirement_id="REQ-S", text="POST /api/tasks answers valid requests", origin="supplied")]))
    ctx.save("app_runtime", AppRuntime(network=ctx.gateway.network, base_url=url))
    return ctx


def cases(result):
    return {case.case_id: case for case in result.cases}


def rules(result):
    return {item.rule_id for item in result.findings}


# --- the sample application works ----------------------------------------------------------------


def test_a_working_application_passes_every_journey(make_ctx, taskboard):
    result = func_journeys.run(prepare(make_ctx, taskboard()[0]))
    assert result.status is StepStatus.PASSED, [(case.title, case.detail) for case in result.cases]
    assert {case.status for case in result.cases} == {CaseStatus.PASSED} and not result.findings
    found = cases(result)
    assert found["JRN-001"].title == "/api/tasks: create, read back, update, list, delete, read after deleting"
    assert found["JRN-002"].category == "validation" and found["JRN-S01"].category == "authentication"
    assert any("restart of the application was not tested" in gap for gap in result.coverage_gaps)


def test_requirements_are_linked_only_to_what_was_shown(make_ctx, taskboard):
    found = cases(func_journeys.run(prepare(make_ctx, taskboard()[0])))
    assert found["JRN-001"].requirement_ids == ["REQ-2"], "only for creation was the anonymous refusal seen"
    assert found["JRN-S01"].requirement_ids == ["REQ-1"]
    assert found["JRN-002"].requirement_ids == found["JRN-000"].requirement_ids == []


def test_credentials_and_sessions_leave_no_trace(make_ctx, taskboard, tmp_path):
    issued = []
    url, module = taskboard()
    original = module.secrets.token_urlsafe
    module.secrets = type("Tokens", (), {"token_urlsafe": staticmethod(lambda size: issued.append(original(size)) or issued[-1])})
    ctx = prepare(make_ctx, url)
    for step in (func_journeys, func_generated):
        step.run(ctx)
    assert issued
    secrets = [form for value in [WORD, *issued] for form in journeys.probe.disguises(value)]
    files = [path for path in tmp_path.rglob("*") if path.is_file()]
    assert files
    for path in files:
        data = path.read_bytes()
        assert not [item for item in secrets if item.encode() in data], path
    assert not list(tmp_path.rglob("account.json"))


# --- defects -------------------------------------------------------------------------------------


def lose_update(self, number, values):
    return self.get(number)


def fail_change(self, number, values):
    raise RuntimeError("no answer")


def forget(self, values):
    self.last += 1
    return {"id": self.last, **values}


def swap(self, values):
    self.last += 1
    self.tasks[self.last] = {"id": self.last, **values, "title": "something else"}
    return self.tasks[self.last]


@pytest.mark.parametrize(("board", "rule", "where"), [
    ({"change": lose_update}, "update-lost", "PATCH"), ({"add": forget}, "not-readable", "GET"),
    ({"add": swap}, "not-stored", "GET"), ({"remove": lambda self, number: True}, "still-there", "GET"),
])
def test_faulty_storage_is_found(make_ctx, taskboard, board, rule, where):
    result = func_journeys.run(prepare(make_ctx, taskboard(board)[0]))
    assert result.status is StepStatus.FAILED and rule in rules(result), [case.detail for case in result.cases]
    finding = next(item for item in result.findings if item.rule_id == rule)
    assert finding.evidence and cases(result)["JRN-001"].status is CaseStatus.FAILED
    assert "/api/tasks/{task_id}" in finding.title


def test_ignored_limits_and_open_writes_are_found(make_ctx, taskboard):
    def values(self, body, required):
        return json.loads(body)

    def route(self, method, path, body):
        if path == "/api/tasks" and method == "POST":
            return self.tasks(method, "", body)
        return type(self).__mro__[1].route(self, method, path, body)

    result = func_journeys.run(prepare(make_ctx, taskboard(values=values, route=route)[0]))
    assert rules(result) == {"limit-ignored", "unprotected-write"}


def test_refused_but_stored_is_found(make_ctx, taskboard):
    def tasks(self, method, name, body):
        if method == "POST":
            self.board.add(json.loads(body))
        return type(self).__mro__[1].tasks(self, method, name, body)

    assert rules(func_journeys.run(prepare(make_ctx, taskboard(tasks=tasks)[0]))) == {"refused-but-stored"}


def test_sign_out_without_effect_is_found(make_ctx, taskboard):
    result = func_journeys.run(prepare(make_ctx, taskboard(
        logout=lambda self: self.reply(303, headers=[("Location", "/login")]))[0]))
    assert rules(result) == {"sign-out-ineffective"}
    assert cases(result)["JRN-S01"].status is CaseStatus.FAILED and not cases(result)["JRN-S01"].requirement_ids


def test_a_defect_seen_once_is_not_a_finding(make_ctx, taskboard):
    """Another test may have removed the item in the meantime."""
    seen = []

    def add(self, values):
        seen.append(values)
        return forget(self, values) if len(seen) == 1 else type(self).__mro__[1].add(self, values)

    result = func_journeys.run(prepare(make_ctx, taskboard({"add": add})[0]))
    assert not result.findings and cases(result)["JRN-001"].status is CaseStatus.PARTIAL
    assert any("one of two rounds" in gap for gap in result.coverage_gaps)


def test_an_unreadable_list_does_not_undo_the_checked_limits(make_ctx, taskboard):
    def tasks(self, method, name, body):
        if method == "GET" and not name:
            return self.reply(403, {"error": "managers only"})
        return type(self).__mro__[1].tasks(self, method, name, body)

    found = cases(func_journeys.run(prepare(make_ctx, taskboard(tasks=tasks)[0])))
    assert found["JRN-001"].status is CaseStatus.PARTIAL
    assert found["JRN-002"].status is CaseStatus.PASSED and "not visible" in found["JRN-002"].detail


# --- behaviour that must not be called a defect --------------------------------------------------


def shout(self, values):
    self.last += 1
    self.tasks[self.last] = {"id": self.last, **values, "title": f"  {values['title'].upper()} "}
    return self.tasks[self.last]


def mark_deleted(self, number):
    self.tasks[number] = self.tasks[number] | {"deleted_at": "today"}
    return True


def reuse(self, number):
    self.tasks[number] = {"id": number, "title": "made by somebody else", "effort": 3}
    return True


@pytest.mark.parametrize("board", [
    {"add": shout}, {"all": lambda self: []}, {"remove": mark_deleted}, {"remove": reuse},
    {"get": lambda self, number: self.tasks.get(number) and {"id": number}},
], ids=["normalised", "paged", "soft-delete", "reused-id", "write-only"])
def test_other_designs_are_no_defects(make_ctx, taskboard, board):
    result = func_journeys.run(prepare(make_ctx, taskboard(board)[0]))
    assert not result.findings and result.status is StepStatus.PASSED, [case.detail for case in result.cases]


def test_refused_sample_data_is_a_gap(make_ctx, taskboard):
    def values(self, body, required):
        raise load("other", FIXTURES / "taskboard" / "board" / "server.py").Refused(422, "unknown project")

    def route(self, method, path, body):
        if method == "POST" and path == "/api/tasks" and self.session():
            return self.reply(422, {"error": "unknown project"})
        return type(self).__mro__[1].route(self, method, path, body)

    result = func_journeys.run(prepare(make_ctx, taskboard(route=route)[0]))
    found = cases(result)
    assert found["JRN-001"].status is found["JRN-002"].status is CaseStatus.BLOCKED and not result.findings
    assert any("sample data was not accepted" in gap for gap in result.coverage_gaps)


def test_the_clean_sample_stays_clean(make_ctx, serve):
    folder = FIXTURES / "cleanapp"
    with pytest.MonkeyPatch.context() as patch:
        patch.syspath_prepend(str(folder))
        url = serve(importlib.import_module("library.server").Handler)
        spec = yaml.safe_load((folder / "openapi.yaml").read_text(encoding="utf-8"))
        result = func_journeys.run(prepare(make_ctx, url, spec, Config(), []))
    assert result.status is StepStatus.PASSED and not result.findings, [case.detail for case in result.cases]
    assert [case.title for case in result.cases] == ["/api/books: create, read back, list",
                                                     "POST /api/books enforces its documented limits"]


def test_a_list_that_needs_a_login_is_not_judged(make_ctx, serve):
    folder = FIXTURES / "webshop"
    with pytest.MonkeyPatch.context() as patch:
        patch.syspath_prepend(str(folder))
        shop = importlib.import_module("shop.server")
        shop.database.create()
        spec = yaml.safe_load((folder / "openapi.yaml").read_text(encoding="utf-8"))
        result = func_journeys.run(prepare(make_ctx, serve(shop.handler_for(shop.site)), spec, Config(), []))
    shop.database.PATH.unlink(missing_ok=True)
    assert [case.status for case in result.cases] == [CaseStatus.PARTIAL, CaseStatus.PASSED] and not result.findings
    assert "answered 401" in result.cases[0].detail


def test_a_number_in_another_field_is_not_the_item():
    data = [{"id": 7, "effort": 1}]
    assert journeys.listed(data, 1, {"task_id", "id"}) is False and journeys.listed(data, 7, {"task_id", "id"})


def test_limits_are_tested_with_the_body_that_was_accepted(make_ctx, taskboard):
    """Only titles from the description are accepted. A refusal of other titles says nothing about effort."""
    def values(self, body, required):
        given = json.loads(body)
        if given.get("title") != "Documented":
            raise self.refuse(400, "unknown title")
        return given  # any effort is accepted

    url, module = taskboard(values=values)
    spec = copy.deepcopy(SPEC)
    spec["components"]["schemas"]["NewTask"]["properties"] = {
        "title": {"type": "string", "example": "Documented"}, "effort": {"type": "integer", "maximum": 100}}
    module.Handler.refuse = module.Refused
    assert rules(func_journeys.run(prepare(make_ctx, url, spec))) == {"limit-ignored"}


def test_an_operation_described_as_public_may_be_open(make_ctx, taskboard):
    """Discovery guesses from the source that creation is protected, but the description says otherwise."""
    def route(self, method, path, body):
        if path == "/api/tasks" and method == "POST":
            return self.tasks(method, "", body)
        return type(self).__mro__[1].route(self, method, path, body)

    spec = copy.deepcopy(SPEC)
    spec["paths"]["/api/tasks"]["post"]["security"] = []
    result = func_journeys.run(prepare(make_ctx, taskboard(route=route)[0], spec))
    assert not result.findings and result.status is StepStatus.PASSED


def test_an_undocumented_operation_is_not_called_documented(make_ctx, taskboard):
    def tasks(self, method, name, body):
        if method == "DELETE":
            return self.reply(405, {"error": "no"})
        return type(self).__mro__[1].tasks(self, method, name, body)

    spec, url = copy.deepcopy(SPEC), taskboard(tasks=tasks)[0]
    assert rules(func_journeys.run(prepare(make_ctx, url, spec))) == {"unavailable"}
    del spec["paths"]["/api/tasks/{task_id}"]["delete"]
    result = func_journeys.run(prepare(make_ctx, url, spec))
    assert not result.findings and cases(result)["JRN-001"].status is CaseStatus.PARTIAL


def test_a_page_that_disappears_is_not_a_refusal(make_ctx, taskboard):
    """404 for anonymous visitors neither proves protection nor links the requirement that promises it."""
    def route(self, method, path, body):
        if path.startswith("/api/tasks") and not self.session() or path == "/" and not self.session():
            return self.reply(404, {"error": "Not found"})
        return type(self).__mro__[1].route(self, method, path, body)

    case = cases(func_journeys.run(prepare(make_ctx, taskboard(route=route)[0])))["JRN-S01"]
    assert case.status is CaseStatus.PARTIAL and not case.requirement_ids


def test_a_logout_that_only_shows_a_page_is_no_finding(make_ctx, taskboard):
    result = func_journeys.run(prepare(make_ctx, taskboard(logout=lambda self: self.page("Goodbye?", ""))[0]))
    assert not result.findings and cases(result)["JRN-S01"].status is CaseStatus.PARTIAL


def test_authors_are_not_a_sign_in():
    assert not journey_plan.SIGN_IN.search("/api/authors") and not journey_plan.SIGN_IN.search("/tokenizers")
    assert all(journey_plan.SIGN_IN.search(path) for path in ("/login", "/api/auth/sign-in", "/users/register", "/token"))


# --- permission and scope ------------------------------------------------------------------------


def test_the_account_needs_approval(make_ctx, taskboard, in_process):
    ctx = prepare(make_ctx, taskboard()[0], config=Config(test_account=ACCOUNT))
    for step in (func_journeys, func_generated):
        with pytest.raises(ApprovalRequired) as asked:
            step.run(ctx)
        assert WORD not in asked.value.summary and "'demo'" in asked.value.summary
    assert not in_process


def test_a_denied_account_is_reported_and_nothing_is_called_passed(make_ctx, taskboard):
    ctx = prepare(make_ctx, taskboard()[0], config=Config(test_account=ACCOUNT))
    with pytest.raises(ApprovalRequired) as asked:
        func_journeys.run(ctx)
    ctx.store.answer_approval(ctx.scan_id, asked.value.decision.request_digest, False)
    result = func_journeys.run(ctx)
    assert result.status is StepStatus.BLOCKED and cases(result)["JRN-000"].status is CaseStatus.BLOCKED
    assert not result.findings and not any(case.status is CaseStatus.PASSED for case in result.cases)


def test_a_target_url_is_never_used(make_ctx, taskboard, in_process):
    result = func_journeys.run(prepare(make_ctx, taskboard()[0], options={"target_url": "http://example.com"}))
    assert result.status is StepStatus.SKIPPED and not in_process
    from shrike.catalog import BY_NAME
    assert BY_NAME["func.journeys"].unsuitable(Manifest(target="x", app_types=["web"]), True)


def test_nothing_recognised_is_skipped_not_passed(make_ctx, taskboard):
    result = func_journeys.run(prepare(make_ctx, taskboard()[0], None, Config()))
    assert result.status is StepStatus.SKIPPED
    assert any("no API description says which JSON" in gap for gap in result.coverage_gaps)


def test_a_wrong_password_is_reported(make_ctx, taskboard, monkeypatch):
    url = taskboard()[0]
    monkeypatch.setenv("TASKBOARD_WORD", "mistyped")
    result = func_journeys.run(prepare(make_ctx, url))
    assert cases(result)["JRN-000"].status is CaseStatus.FAILED and result.status is StepStatus.FAILED
    assert not result.findings, "the configuration may be wrong, not the application"


# --- descriptions --------------------------------------------------------------------------------


def test_a_description_served_by_the_application_is_used(make_ctx, serve):
    folder = FIXTURES / "cleanapp"
    spec = json.dumps(yaml.safe_load((folder / "openapi.yaml").read_text(encoding="utf-8"))).encode()
    with pytest.MonkeyPatch.context() as patch:
        patch.syspath_prepend(str(folder))
        base = importlib.import_module("library.server").Handler

        class Live(base):
            def get(self):
                return self.reply(200, spec, "application/json") if self.path == "/openapi.json" else super().get()

        result = func_journeys.run(prepare(make_ctx, serve(Live), None, Config(), []))
    assert result.status is StepStatus.PASSED and len(result.cases) == 2


@pytest.mark.parametrize("change", [
    lambda spec: spec.update(paths=[]), lambda spec: spec["paths"].update({"/api/tasks": 7}),
    lambda spec: spec["components"]["schemas"].update(NewTask={"$ref": "#/components/schemas/NewTask"}),
    lambda spec: spec["components"]["schemas"]["NewTask"].update(properties=[1], required="title"),
    lambda spec: spec["components"]["schemas"]["NewTask"]["properties"].update(title={"type": {"a": 1}, "maxLength": "x"}),
    lambda spec: spec["components"]["schemas"]["NewTask"]["properties"]["title"].update(allOf="x"),
], ids=["no-paths", "odd-item", "endless", "odd-properties", "odd-types", "odd-allof"])
def test_malformed_descriptions_do_not_break_the_step(make_ctx, taskboard, change):
    spec = copy.deepcopy(SPEC)
    change(spec)
    result = func_journeys.run(prepare(make_ctx, taskboard()[0], spec))
    assert result.status in {StepStatus.PASSED, StepStatus.BLOCKED} and not result.findings


def test_a_small_file_that_expands_enormously_is_refused(make_ctx):
    lines = ["a0: &a0 [x, x, x, x, x, x, x, x, x, x]"]
    lines += [f"a{n}: &a{n} [{', '.join([f'*a{n - 1}'] * 10)}]" for n in range(1, 12)]
    ctx = make_ctx({"openapi.yaml": "\n".join([*lines, "paths: {/x: *a11}"])})
    started, gaps = time.monotonic(), []
    assert journey_plan.read_spec(ctx, ["openapi.yaml"], gaps) is None
    assert time.monotonic() - started < 10 and "too large" in gaps[0]


def test_values_respect_the_schema():
    body, marks = journey_plan.body_for({"required": ["name", "mail", "kind", "count", "code"], "properties": {
        "name": {"type": "string", "minLength": 30}, "mail": {"type": "string", "format": "email"},
        "kind": {"type": "string", "enum": ["a", "b"]}, "count": {"type": "integer", "minimum": 5, "multipleOf": 4},
        "code": {"type": "string", "maxLength": 3}, "id": {"type": "integer", "readOnly": True}}}, "unique")
    assert len(body["name"].replace("{{unique}}", "12345678")) >= 30
    assert body["kind"] == "a" and body["count"] == 8 and body["code"] == "xxx" and "id" not in body
    assert set(marks) == {"name", "mail"}


# --- a model -------------------------------------------------------------------------------------


def model_step(operation, **extra):
    return {"operation_id": operation, "expected_status": [200], **extra}


@pytest.fixture
def ids():
    known = journey_plan.list_operations(SPEC, ENDPOINTS, [])
    return {f"{item.method} {item.path}": f"O{number}" for number, item in enumerate(known, 1)}


def test_proposed_journeys_run_and_link(make_ctx, taskboard, fake_llm, ids):
    create = model_step(ids["POST /api/tasks"], json_body={"title": "Plan {{unique}}", "effort": 2}, save={"task": "id"},
                        expected_status=[201])
    place = {"path_params": {"task_id": "{{task}}"}}
    llm = fake_llm({"journeys": [
        {"title": "A task is kept", "requirement_ids": ["REQ-S", "REQ-404"], "steps": [
            create, model_step(ids["GET /api/tasks/{task_id}"], expected_fields={"title": "Plan {{unique}}"}, **place)]},
        {"title": "Wrong guess", "steps": [
            create, model_step(ids["GET /api/tasks/{task_id}"], expected_fields={"effort": 99}, **place)]},
        {"title": "Touches others' data", "steps": [
            create, model_step(ids["DELETE /api/tasks/{task_id}"], path_params={"task_id": "1"})]},
    ]})
    ctx = prepare(make_ctx, taskboard()[0], llm=llm)
    result = func_journeys.run(ctx)
    found = {case.title: case for case in result.cases}
    assert found["A task is kept"].status is CaseStatus.PASSED and found["A task is kept"].requirement_ids == ["REQ-S"]
    assert found["Wrong guess"].status is CaseStatus.FAILED
    assert rules(result) == {"llm-expectation"} and result.findings[0].confidence is Confidence.LOW
    assert any("1 journeys proposed" in gap for gap in result.coverage_gaps)
    assert WORD not in str(llm.calls)
    func_journeys.run(ctx)  # the queue is empty, so this would fail if it asked the model again


def test_a_missing_value_ends_only_that_journey(make_ctx, taskboard, fake_llm, ids):
    llm = fake_llm({"journeys": [{"title": "Saves nothing", "steps": [
        model_step(ids["POST /api/tasks"], json_body={"title": "x", "effort": 2}, save={"task": "reference"},
                   expected_status=[201]),
        model_step(ids["GET /api/tasks/{task_id}"], path_params={"task_id": "{{task}}"})]}]})
    result = func_journeys.run(prepare(make_ctx, taskboard()[0], llm=llm))
    assert cases(result)["JRN-M001"].status is CaseStatus.PARTIAL and cases(result)["JRN-001"].status is CaseStatus.PASSED


def test_only_the_created_item_may_be_changed():
    known = {name: journey_plan.Operation(method=method, path=path) for name, method, path in (
        ("O1", "POST", "/tags"), ("O2", "DELETE", "/users/{id}"), ("O3", "DELETE", "/tags/{id}"), ("O4", "POST", "/login"))}

    def build(first, second):
        return func_journeys.compile_journey(func_journeys.ProposedJourney.model_validate({"title": "t", "steps": [
            model_step(first, save={"x": "id"}), model_step(second, path_params={"id": "{{x}}"})]}), 1, known, set(), True)

    assert build("O1", "O3")
    for first, second in (("O1", "O2"), ("O4", "O2")):
        with pytest.raises(ValueError):
            build(first, second)


@pytest.mark.parametrize("bad", [
    {"operation_id": "O999"}, {"path_params": {}}, {"path_params": {"task_id": "../x"}},
    {"path_params": {"task_id": "{{nothing}}"}}, {"path_params": {"task_id": "7"}}, {"path_params": {"task_id": "{{unique}}"}},
    {"expected_status": []}, {"expected_status": [500]}, {"query": {"a&b": "1"}}, {"query": {"a": "1&b=2"}},
    {"json_body": {"title": "{{secret}}"}}, {"json_body": "x" * 20_000}, {"save": {"unique": "id"}},
])
def test_unsafe_proposals_are_rejected(ids, bad):
    known = {name: operation for name, operation in zip(ids.values(), journey_plan.list_operations(SPEC, ENDPOINTS, []),
                                                        strict=True)}
    good = model_step(ids["PATCH /api/tasks/{task_id}"], path_params={"task_id": "{{task}}"}, json_body={"effort": 3})
    first = model_step(ids["POST /api/tasks"], save={"task": "id"}, json_body={"title": "x", "effort": 1})

    def build(step):
        proposal = func_journeys.ProposedJourney.model_validate({"title": "t", "steps": [first, step]})
        return func_journeys.compile_journey(proposal, 1, known, set(), True)

    assert build(good).steps[1].path == "/api/tasks/{{task}}"
    with pytest.raises(ValueError):
        build(good | bad)


# --- generated tests, signed in ------------------------------------------------------------------


def test_generated_tests_go_behind_the_login(make_ctx, taskboard, in_process):
    ctx = prepare(make_ctx, taskboard()[0])
    result = func_generated.run(ctx)
    titles = {case.title: case for case in result.cases}
    assert titles["Sign in with the test account"].status is CaseStatus.PASSED
    assert titles["GET /api/tasks does not fail with a server error"].detail == "Answered 401"
    assert titles["GET /api/tasks, signed in, does not fail with a server error"].detail == "Answered 200"
    assert titles["POST /api/tasks, signed in, handles malformed JSON"].detail == "Answered 400"
    assert not any("/logout, signed in" in title for title in titles)
    assert result.status is StepStatus.PASSED and not any("not exercised" in gap for gap in result.coverage_gaps)
    assert result.summary.startswith(f"{len(result.cases) - 1} of {len(result.cases) - 1} "), "signing in is not a test"
    assert in_process[0][1][-2:] == ["--account", "/login/account.json"]
    job = json.loads(Path(in_process[0][2]["mounts"][-1][0]).read_text(encoding="utf-8"))
    assert not {"cookie", "authorization"} & {name.lower() for case in job["cases"] for name in case["headers"]}


def test_generated_tests_without_a_working_login_say_so(make_ctx, taskboard, monkeypatch):
    url = taskboard()[0]
    monkeypatch.delenv("TASKBOARD_WORD")
    result = func_generated.run(prepare(make_ctx, url))
    assert cases(result)["GEN-000"].status is CaseStatus.BLOCKED
    assert not any("signed in," in case.title for case in result.cases)
    assert any("without signing in" in gap for gap in result.coverage_gaps)


def test_the_session_is_only_masked_not_sent_for_anonymous_cases(taskboard, serve):
    seen = []

    class Echo(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.headers.get("Cookie"))
            self.send_response(200)
            self.send_header("Set-Cookie", "session=renewed-value-123")
            self.end_headers()
            self.wfile.write(b"x" * (http_cases.BODY_SHOWN - 4) + b"sensitive-value")

    base = http_cases.urlsplit(serve(Echo))
    reply = http_cases.send(base, "GET", "/", {}, None, secrets=["sensitive-value"])
    assert seen == [None] and "sens" not in reply["body"] and "renewed" not in str(reply)
