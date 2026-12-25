import json
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

import pytest
from shrike_quality import STEPS, robustness
from shrike_quality.sidecar import fuzz

from shrike.config import Config, ScanConfig
from shrike.contracts import AppRuntime, CaseStatus, Manifest, PlannedStep, ScanPlan, StepResult, StepStatus
from shrike.sidecar import probe

LIMITS = {"requests": 3000, "per_second": 5000, "seconds": 40, "timeout_s": 1}


def answer(schema, status="200"):
    return {status: {"description": "", "content": {"application/json": {"schema": schema}}},
            "400": {"description": "Refused"}, "404": {"description": "Missing"}}


def parameter(name, where, **schema):
    return {"name": name, "in": where, "required": True, "schema": schema}


OBJECT = {"type": "object"}
API = {"openapi": "3.0.3", "paths": {
    "/items/{id}": {
        "get": {"parameters": [parameter("id", "path", type="integer")], "responses": answer(OBJECT)},
        "delete": {"parameters": [parameter("id", "path", type="integer")], "responses": answer(OBJECT)}},
    "/orders": {"post": {"requestBody": {"required": True, "content": {"application/json": {"schema": {
        "type": "object", "required": ["name", "quantity"], "properties": {
            "name": {"type": "string"}, "quantity": {"type": "integer", "minimum": 1},
            "address": {"type": "object", "required": ["city"], "properties": {"city": {"type": "string"}}}}}}}},
        "responses": answer(OBJECT, "201")}},
    "/search": {"get": {"parameters": [parameter("q", "query", type="string")], "responses": answer(OBJECT)}},
    "/report": {"get": {"parameters": [parameter("days", "query", type="integer", example=7)], "responses": answer(OBJECT)}},
    "/profile": {"get": {"parameters": [parameter("lang", "query", type="string")], "responses": answer(
        {"type": "object", "properties": {"age": {"type": "integer"}}})}},
    "/logout": {"get": {"responses": answer(OBJECT)}},
    "/account": {"post": {"operationId": "deleteAccount", "responses": answer(OBJECT)}}}}


class Api:
    """A small API. `bugs` names what is wrong with it; without any it is correct."""

    def __init__(self, *bugs):
        self.bugs, self.seen, self.up = bugs, [], True

    def __call__(self, method, path, query, body):  # -> (status, value or text)
        self.seen.append((method, path, query, body))
        if path.startswith("/items/"):
            number = path.removeprefix("/items/")
            if not number.lstrip("-").isdecimal():
                return 400, {}
            return (500, {}) if "number" in self.bugs and int(number) >= 2**63 else (200, {}) if number == "1" else (404, {})
        if path == "/orders":
            return self.order(body)
        if path == "/search":
            text = query.get("q", "")
            if "hang" in self.bugs and "ë" in text:
                time.sleep(2.5)
            return 200, {"found": text}
        if path == "/report":
            days = query.get("days", "")
            if not days.lstrip("-").isdecimal():
                return 400, {}
            return 200, '{"mean": NaN}' if "nan" in self.bugs and int(days) <= 0 else {"mean": 1}
        if path == "/profile":
            return 200, {"age": "forty" if "schema" in self.bugs else 40}
        return (200, {}) if path == "/" else (404, {})

    def order(self, body):
        try:
            if body.count(b"[") > 1000:  # Python's own limit differs between versions and systems
                raise RecursionError
            data = json.loads(body)
        except RecursionError:
            return (500, {}) if "nesting" in self.bugs else (400, {})
        except ValueError:
            return 400, {}
        if not isinstance(data, dict) or not isinstance(data.get("name"), str) or type(data.get("quantity")) is not int:
            return (500, {}) if "type" in self.bugs else (400, {})
        if "crash" in self.bugs and len(data["name"]) > 4000:
            self.up = False
        if "long" in self.bugs and len(data["name"]) > 255:
            return 500, {}
        if "flaky" in self.bugs and "Brien" in data["name"] and "flaked" not in self.bugs:
            self.bugs += ("flaked",)
            return 500, {}
        city = (data.get("address") or {}).get("city", "") if isinstance(data.get("address"), dict | None) else 0
        return (201, {}) if data["quantity"] >= 1 and isinstance(city, str) else (400, {})


@contextmanager
def serve(api):
    class Handler(BaseHTTPRequestHandler):
        def respond(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            parts = urlsplit(self.path)
            query = {name: values[0] for name, values in parse_qs(parts.query, keep_blank_values=True).items()}
            status, value = api(self.command, unquote(parts.path), query, body) if api.up else (0, "")
            if not api.up:
                self.close_connection = True
                return
            data = (value if isinstance(value, str) else json.dumps(value)).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = do_DELETE = do_SHRIKE = respond

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()


def test_run(*bugs, only=None, limits=None, contract=False, api=None):
    api = api or Api(*bugs)
    paths = {path: item for path, item in API["paths"].items() if only is None or path in only}
    spec = {"openapi": API | {"paths": paths}, "openapi_file": "openapi.json", "seed": 1, "alive_s": 3, "health": "/",
            "limits": LIMITS | (limits or {}), "contract_runs": contract}
    with serve(api) as base:
        output = fuzz.fuzz(fuzz.Paced(base, None, spec["limits"]), spec)
    return api, robustness.Output.model_validate_json(json.dumps(output))


fuzz_api = test_run
fuzz_api.__test__ = False


def failures(output):
    return {(item.name, failure.problem, failure.kind): failure for item in output.results for failure in item.failures}


def test_a_correct_api_has_no_failures():
    api, output = fuzz_api()
    assert output.alive_after and not failures(output) and not output.broken and not output.not_reached
    assert len(output.results) == 5 and not any(item.unrepeated for item in output.results)
    assert {kind for item in output.results for kind in item.counts} == set(fuzz.KINDS) - {"date"}
    # What removes data or logs out is never called, whichever name gives it away.
    assert set(output.skipped) == {"DELETE /items/{id}", "GET /logout", "POST /account"}
    assert not [seen for seen in api.seen if seen[0] == "DELETE" or seen[1] in {"/logout", "/account"}]


def test_planted_bugs_are_found_with_the_smallest_input():
    _, output = fuzz_api("number", "long", "nesting", "nan", "schema")
    found = failures(output)
    assert set(found) == {
        ("GET /items/{id}", "server-error", "number"), ("POST /orders", "server-error", "long"),
        ("POST /orders", "server-error", "nesting"), ("GET /report", "invalid-json", "number"),
        ("GET /profile", "contradiction", "valid")}
    number = found["GET /items/{id}", "server-error", "number"]
    assert number.input == f"id = {2**63}" and number.worked == f"id = {2**63 - 1}"
    long = found["POST /orders", "server-error", "long"]
    assert (long.input, long.worked) == ("name = 256 characters", "name = 255 characters")
    assert "name = 5,000 characters" in long.also or "name = 100,000 characters" in long.also
    assert "NaN" in found["GET /report", "invalid-json", "number"].detail
    assert "POST /orders HTTP/1.1" in long.exchange and "HTTP/1.1 500" in long.exchange


def test_a_hang_is_found():
    _, output = fuzz_api("hang", only=["/search"])
    (failure,), = [item.failures for item in output.results]
    assert (failure.problem, failure.kind) == ("hang", "text") and output.alive_after


def test_a_failure_that_does_not_repeat_is_not_a_finding():
    _, output = fuzz_api("flaky", only=["/orders"])
    assert not failures(output) and [item.kind for item in output.results[0].unrepeated] == ["text"]


def test_the_same_seed_sends_the_same_requests():
    first, second = (fuzz_api(only=["/orders", "/search"])[0].seen for _ in range(2))
    assert first == second and len(first) > 50


def test_defects_that_api_contract_reports_are_marked():
    _, output = fuzz_api("type", "schema", "long", contract=True)
    assert {key[2]: item.reported for key, item in failures(output).items()} == {
        "type": True, "missing": True, "valid": True, "long": False}


def test_a_crash_ends_the_run():
    _, output = fuzz_api("crash", only=["/orders", "/search"])
    assert not output.alive_after and output.not_reached == ["GET /search"]
    assert "POST /orders with body" in output.last[-1] and len(output.last[-1]) < 400


def test_limits_hold():
    _, output = fuzz_api(limits={"requests": 30})
    assert output.requests <= 30 and not output.not_reached
    assert len(output.results) == 5 and all("valid" in item.counts and item.note for item in output.results)
    _, output = fuzz_api(limits={"requests": 3})
    assert output.requests <= 3 and output.not_reached
    _, output = fuzz_api(limits={"seconds": 0.5, "per_second": 20})
    assert output.requests <= 15 and all("limit" in item.note for item in output.results)  # each got a fair share


def test_a_dripping_answer_counts_as_a_hang(monkeypatch):
    def drip(self, *args):
        time.sleep(5)

    monkeypatch.setattr(probe.Client, "_request", drip)
    client = fuzz.Paced("http://127.0.0.1:9", None, LIMITS | {"timeout_s": 0.1})
    started = time.monotonic()
    assert client.request("GET", "/")["error"].startswith("TimeoutError") and time.monotonic() - started < 4


@pytest.mark.parametrize("schema", [
    {"$ref": "#/components/schemas/Loop"}, {"type": ["string", "null"]}, {"anyOf": [{"type": "null"}, {"type": "integer"}]},
    {"allOf": [{"type": "object", "properties": {"a": {"type": "string"}}}]}, {}, {"type": "array", "items": {"type": "number"}}])
def test_unusual_schemas_give_inputs(schema):
    root = {"components": {"schemas": {"Loop": {"type": "object", "required": ["next"], "properties": {
        "next": {"$ref": "#/components/schemas/Loop"}, "size": {"type": "integer"}}}}}}
    operation = fuzz.Operation({"method": "POST", "path": "/x", "parameters": [], "body": schema, "responses": {}}, root)
    inputs, _ = operation.inputs(1)
    assert inputs and len(inputs) <= fuzz.MAX_INPUTS
    for changes in inputs:
        try:
            operation.request(changes)
        except fuzz.Misfit:
            assert len(changes) > 1


def test_names_that_tell_what_an_operation_does_belong_to_the_right_path():
    paths = {path: {"post": {"operationId": name, "summary": summary, "responses": answer(OBJECT)}} for path, name, summary in (
        ("/items", "createItem", "Add one"), ("/admin/items", "wipeItems", ""), ("/bulk", "bulk", "Removes the selected items"))}
    api = Api()
    spec = {"openapi": {"servers": [{"url": "/v1"}], "paths": paths}, "openapi_file": "a", "seed": 1, "alive_s": 3,
            "health": "/", "limits": LIMITS, "contract_runs": True}
    with serve(api) as base:
        output = fuzz.fuzz(fuzz.Paced(base, None, LIMITS), spec)
    assert output["skipped"] == ["POST /v1/admin/items", "POST /v1/bulk"]
    assert {path for _, path, *_ in api.seen} == {"/", "/v1/items"}


def test_no_input_looks_like_an_attack():
    text = " ".join(fuzz.TEXTS).lower()
    assert not any(part in text for part in ("<script", "union", "select", "../", "$(", "`", ";", "|", "&&", "{{"))


# --- the step --------------------------------------------------------------------------------------


@pytest.fixture
def step(make_ctx, monkeypatch):
    """Run the step with the sidecar in this process, against a local server instead of a container."""
    def factory(*bugs, spec=API, only=None, options=None, **output):
        ctx = make_ctx({"openapi.json": json.dumps(spec)}, options=options, config=Config(
            scan=ScanConfig(mode="deep", only=only or ["quality.robustness"])))
        ctx.save("manifest", Manifest(target=str(ctx.target), openapi_files=["openapi.json"]))
        ctx.save("app_runtime", AppRuntime(network="n", base_url="http://app:8000"))

        def send(_, target, job):
            job["alive_s"] = 3
            with serve(Api(*bugs)) as base:
                return robustness.Output.model_validate_json(json.dumps(
                    fuzz.fuzz(fuzz.Paced(base, None, LIMITS), job)))

        monkeypatch.setattr(robustness, "_send", send)
        return ctx, robustness.run(ctx)
    return factory


def test_findings_have_evidence(step):
    ctx, result = step("number", "schema")
    assert result.status is StepStatus.FAILED
    assert {(item.rule_id, item.title.split()[1]) for item in result.findings} == {
        ("server-error", "/items/{id}"), ("contradiction", "/profile")}
    text = (ctx.run_dir / result.findings[0].evidence[0].artifact).read_text(encoding="utf-8")
    assert "GET /items/9223372036854775808" in text and "Still works" in text
    assert any("DELETE /items/{id}" in gap for gap in result.coverage_gaps)
    assert len({case.case_id for case in result.cases}) == len(result.cases)


def test_a_defect_that_api_contract_reports_is_a_failed_case_but_no_second_finding(step):
    _, result = step("schema", only=["quality.robustness", "api.contract"])
    assert result.status is StepStatus.FAILED and result.findings == []
    assert ["api.contract" in case.detail for case in result.cases if case.status is CaseStatus.FAILED] == [True]


def test_a_correct_api_passes(step):
    _, result = step()
    assert result.status is StepStatus.PASSED and not result.findings
    assert {case.status for case in result.cases} == {CaseStatus.PASSED}


def test_a_crash_is_an_error_that_names_the_last_request(step):
    ctx, result = step("crash")
    assert result.status is StepStatus.ERROR and "POST /orders" in result.reason
    case = next(case for case in result.cases if case.case_id == "ROB-alive")
    assert "POST /orders" in (ctx.run_dir / case.evidence[0].artifact).read_text(encoding="utf-8")


def test_never_against_a_target_url(step):
    _, result = step(options={"target_url": "https://staging.example.com"})
    assert result.status is StepStatus.SKIPPED and "never" in result.reason
    spec = next(item for item in STEPS if item.name == "quality.robustness")
    assert spec.modes == {"deep"} and spec.needs_app and spec.unsuitable(Manifest(target="x", openapi_files=["a"]), True)


def test_nothing_to_send_is_skipped(step):
    assert step(spec={"paths": {"/a": {"delete": {"responses": {}}}}})[1].status is StepStatus.SKIPPED
    _, result = step(spec={"openapi": "3.0.3"})
    assert result.status is StepStatus.SKIPPED and "no paths" in result.coverage_gaps[0]


def test_every_operation_behind_a_login_is_blocked(step, monkeypatch):
    monkeypatch.setattr(Api, "__call__", lambda *_: (401, {}))
    _, result = step()
    assert result.status is StepStatus.BLOCKED and not result.findings


def test_a_yaml_bomb_is_not_expanded(make_ctx):
    lines = ["paths: {}", "a0: &a0 [x, x, x, x, x, x, x, x, x]"]
    lines += [f"a{n}: &a{n} [{', '.join([f'*a{n - 1}'] * 9)}]" for n in range(1, 9)]
    ctx = make_ctx({"openapi.yaml": "\n".join(lines)})
    ctx.save("manifest", Manifest(target=str(ctx.target), openapi_files=["openapi.yaml", "../secret.json"]))
    gaps = []
    assert robustness._description(ctx, gaps) == (None, "") and "aliases" in gaps[0]


@pytest.mark.parametrize(("enabled", "expected"), [(True, True), (False, False)])
def test_the_plan_decides_whether_api_contract_runs(make_ctx, enabled, expected):
    ctx = make_ctx()
    ctx.save("plan", ScanPlan(steps=[PlannedStep(name="api.contract", enabled=enabled)]))
    assert robustness._runs(ctx, "api.contract") is expected


def test_an_unusable_container_result_is_an_error(make_ctx, monkeypatch):
    ctx = make_ctx()
    ctx.save("app_runtime", AppRuntime(network="n", base_url="http://app:8000"))
    monkeypatch.setattr(robustness, "_send", lambda *_: StepResult(status=StepStatus.ERROR, summary="", reason="x"))
    assert robustness.run(ctx).status is StepStatus.ERROR
