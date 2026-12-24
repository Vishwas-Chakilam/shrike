import importlib.util
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest
from shrike_tests import func_generated as step
from shrike_tests.sidecar import http_cases

from shrike.context import LLMUnavailable
from shrike.contracts import (
    AppRuntime,
    CaseStatus,
    Confidence,
    Endpoint,
    FindingStatus,
    Manifest,
    Requirement,
    RequirementSet,
    StepStatus,
    ToolOutcome,
)
from shrike.sandbox import Sandbox, cleanup
from shrike.steps import verify
from shrike.toolspecs import PYTHON_IMAGE

# A small application with one good, one broken and one crashing route.
APP = '''
import json, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class App(BaseHTTPRequestHandler):
    def answer(self, status, body, **headers):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)
    def do_GET(self):
        path = self.path.partition("?")[0]
        if path == "/":
            self.answer(200, {"ok": True})
        elif path == "/broken":
            self.answer(500, {"error": "boom", "password": "hunter2" + "hunter2"})
        elif path == "/crash":
            raise RuntimeError("no answer at all")
        elif path == "/moved":
            self.answer(302, {}, Location="http://example.com/")
        elif path.startswith("/items/") and path[7:].isdigit():
            self.answer(200, {"id": int(path[7:]), "name": "thing"})
        else:
            self.answer(404, {"error": "not found"})
    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path == "/fragile":
            try:
                json.loads(raw)
            except ValueError:
                return self.answer(500, {"error": "unhandled"})
        try:
            json.loads(raw)
        except ValueError:
            return self.answer(400, {"error": "bad json"})
        self.answer(201, {"id": 1})
    def log_message(self, *args):
        pass

if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8000), App).serve_forever()
'''

ENDPOINTS = [
    Endpoint(method="GET", path="/broken", file="app.py", line=23), Endpoint(method="GET", path="/crash", file="app.py"),
    Endpoint(method="GET", path="/moved", file="app.py"), Endpoint(method="GET", path="/items/{id}", file="app.py"),
    Endpoint(method="POST", path="/items", file="app.py"), Endpoint(method="POST", path="/fragile", file="app.py"),
    Endpoint(method="GET", path="//evil.example/x", file="app.py"),
]


def proposal(**extra):
    # Endpoint ids follow the sorted list: E1 /broken, E2 /crash, E3 /fragile, E4 /items, E5 /items/{id}, E6 /moved
    return {"title": "Read an item", "endpoint_id": "E5", "method": "GET", "category": "positive",
            "path_params": {"id": "7"}, "expected_status": [200], **extra}


def prepare(make_ctx, base_url="http://app:8000", llm=None, endpoints=ENDPOINTS):
    ctx = make_ctx({"app.py": APP}, llm=llm)
    ctx.save("manifest", Manifest(target=str(ctx.target), endpoints=endpoints))
    ctx.save("requirements", RequirementSet(requirements=[
        Requirement(requirement_id="REQ-1", text="Users can read an item", origin="supplied")]))
    if base_url:
        ctx.save("app_runtime", AppRuntime(network=ctx.gateway.network, base_url=base_url))
    return ctx


@pytest.fixture
def local_app(tmp_path):
    """The same application, started in this process instead of a container."""
    path = tmp_path / "sample_app.py"
    path.write_text(APP, encoding="utf-8")
    spec: Any = importlib.util.spec_from_file_location("sample_app", path)
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    server = ThreadingHTTPServer(("127.0.0.1", 0), module.App)
    threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()


@pytest.fixture
def in_process(monkeypatch, tmp_path):
    """Replaces only the container: the real sidecar runs here, on the real job file."""
    runs = []

    def fake_run(self, suffix, image, command, purpose, **options):
        runs.append((suffix, image, command, options))
        job = options["mounts"][-1][0]
        out = tmp_path / "sidecar.json"
        with out.open("w", encoding="utf-8") as file, monkeypatch.context() as patch:
            patch.setattr("sys.argv", ["http_cases.py", str(job)])
            patch.setattr("sys.stdout", file)
            http_cases.main()
        return ToolOutcome(exit_code=0, stdout_path=str(out), stderr_path=str(out), duration_s=0)

    monkeypatch.setattr(Sandbox, "check", lambda self: None)
    monkeypatch.setattr(Sandbox, "ensure_image", lambda self, image: None)
    monkeypatch.setattr(Sandbox, "run", fake_run)
    return runs


def by_title(result):
    return {case.title: case for case in result.cases}


def test_nothing_running_is_skipped(make_ctx):
    result = step.run(prepare(make_ctx, base_url=None))
    assert result.status is StepStatus.SKIPPED and "No application" in result.reason


def test_https_target_is_unsupported(make_ctx):
    assert step.run(prepare(make_ctx, "https://example.com")).status is StepStatus.UNSUPPORTED


def test_rules_without_a_model(make_ctx, local_app, in_process, tmp_path):
    ctx = prepare(make_ctx, local_app)
    result = step.run(ctx)
    assert result.status is StepStatus.FAILED
    assert {(item.rule_id, item.title.split(" fails")[0].split(" closes")[0]) for item in result.findings} == {
        ("server-error", "GET /broken"), ("server-error", "POST /fragile"), ("no-response", "GET /crash")}
    cases = by_title(result)
    assert cases["An unknown path returns 404"].status is CaseStatus.PASSED
    assert cases["POST /items handles malformed JSON"].status is CaseStatus.PASSED
    assert cases["GET /moved does not fail with a server error"].detail == "Answered 302", "redirects are not followed"
    assert any("rule-based" in gap for gap in result.coverage_gaps)
    assert any("1 discovered endpoints" in gap for gap in result.coverage_gaps)
    broken = next(item for item in result.findings if "/broken" in item.title)
    text = (ctx.run_dir / broken.evidence[0].artifact).read_text(encoding="utf-8")
    assert "Status: 500" in text and "hunter2" not in text
    assert "hunter2" not in (tmp_path / "sidecar.json").read_text(encoding="utf-8")


def test_container_is_locked_down(make_ctx, local_app, in_process):
    step.run(prepare(make_ctx, local_app))
    _, image, command, options = in_process[0]
    assert image == PYTHON_IMAGE and command == ["python", "/work/http_cases.py", "/work/cases.json"]
    assert options["network"] == "app" and options["read_only"] and options["user"] == "65534:65534"
    assert all(readonly for _, _, readonly in options["mounts"])


def test_model_cases_run_and_link_to_requirements(make_ctx, local_app, in_process, fake_llm):
    llm = fake_llm({"cases": [
        proposal(expected_json_keys=["id", "name"], requirement_ids=["REQ-1", "REQ-404"]),
        proposal(title="Price is shown", expected_json_keys=["price"]),
        proposal(title="Wrong guess", path_params={"id": "abc"}),
        proposal(title="Expects failure", endpoint_id="E1", path_params={}, expected_status=[500]),
        proposal(title="Create", endpoint_id="E4", method="post", json_body={"name": "x"}, expected_status=[201]),
        proposal(title="No such endpoint", endpoint_id="E99"),
    ]})
    ctx = prepare(make_ctx, local_app, llm)
    result = step.run(ctx)
    cases = by_title(result)
    assert cases["Read an item"].status is CaseStatus.PASSED
    assert cases["Read an item"].requirement_ids == ["REQ-1"]
    assert cases["Create"].status is CaseStatus.PASSED
    assert cases["Price is shown"].status is cases["Wrong guess"].status is CaseStatus.FAILED
    assert cases["Expects failure"].status is CaseStatus.FAILED, "a server error is never acceptable"
    guesses = [item for item in result.findings if item.rule_id == "llm-expectation"]
    assert len(guesses) == 2 and all(item.confidence is Confidence.LOW for item in guesses)
    assert sum(item.title.startswith("GET /broken") for item in result.findings) == 1
    assert any("1 cases proposed by the model were rejected" in gap for gap in result.coverage_gaps)
    assert "//evil" not in str(llm.calls)
    again = step.run(ctx)  # the queue is empty, so this would fail if it asked the model again
    assert [case.case_id for case in again.cases] == [case.case_id for case in result.cases]


def test_verification_trusts_observations_but_not_model_expectations(make_ctx, local_app, in_process, fake_llm):
    ctx = prepare(make_ctx, local_app, fake_llm({"cases": [proposal(expected_status=[418])]}))
    ctx.store.step_finished(ctx.scan_id, "func.generated", "functional", step.run(ctx))

    class Silent:
        def complete(self, *args):
            raise LLMUnavailable("none")

    ctx.llm = Silent()
    verify.run(ctx)
    status = {item.rule_id: item.status for item in ctx.store.findings(ctx.scan_id)}
    assert status["server-error"] is FindingStatus.VERIFIED
    assert status["llm-expectation"] is FindingStatus.UNVERIFIED


@pytest.mark.parametrize("bad", [
    {"path_params": {}}, {"path_params": {"id": ".."}}, {"method": "DELETE"}, {"method": "CONNECT"},
    {"headers": {"Host": "evil.example"}}, {"headers": {"X-A": "1\r\nHost: evil"}}, {"headers": {"Transfer-Encoding": "x"}},
    {"expected_status": []}, {"expected_status": [9999]}, {"json_body": {"a": 1}}, {"query": {"q": "x" * 5000}},
])
def test_invalid_proposals_are_rejected(bad):
    endpoints = {"E5": ENDPOINTS[3]}
    step.compile_case(step.ProposedCase(**proposal()), 1, endpoints, set())
    with pytest.raises(ValueError):
        step.compile_case(step.ProposedCase(**proposal(**bad)), 1, endpoints, set())


@pytest.mark.parametrize("template", ["/a/{id}/b", "/a/<int:id>/b", "/a/:id/b", "/a/[id]/b", "/a/{id:path}/b"])
def test_values_cannot_leave_their_path_segment(template):
    endpoint = {"E5": Endpoint(method="GET", path=template, file="a")}
    case = step.compile_case(step.ProposedCase(**proposal(path_params={"id": "../x?y#z@evil"})), 1, endpoint, set())
    assert case.path == "/a/..%2Fx%3Fy%23z%40evil/b"


def test_unreachable_application_is_an_error(make_ctx, in_process, monkeypatch):
    monkeypatch.setattr(http_cases, "answers", lambda *args: False)
    result = step.run(prepare(make_ctx, "http://127.0.0.1:9"))
    assert result.status is StepStatus.ERROR and "did not answer" in result.reason


@pytest.mark.parametrize(("code", "text"), [(1, "Traceback"), (0, "not json")])
def test_broken_sidecar_is_an_error(make_ctx, in_process, monkeypatch, tmp_path, code, text):
    path = tmp_path / "out"
    path.write_text(text)
    monkeypatch.setattr(Sandbox, "run", lambda *args, **options: ToolOutcome(
        exit_code=code, stdout_path=str(path), stderr_path=str(path), duration_s=0))
    assert step.run(prepare(make_ctx)).status is StepStatus.ERROR


def test_application_that_dies_is_reported(make_ctx, in_process):
    class Fatal(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/die":
                stop()  # before answering, so that the next request is certain to be refused
            self.send_response(200 if self.path == "/" else 404)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Fatal)

    def stop():
        server.shutdown()
        server.server_close()

    threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True).start()
    ctx = prepare(make_ctx, f"http://127.0.0.1:{server.server_port}",
                  endpoints=[Endpoint(method="GET", path="/die", file="app.py")])
    result = step.run(ctx)
    assert result.status is StepStatus.ERROR and "not answered" in result.reason
    assert "stopped-answering" in {item.rule_id for item in result.findings}


@pytest.mark.docker
def test_in_real_containers(make_ctx, fake_llm):
    ctx = prepare(make_ctx, llm=fake_llm({"cases": [proposal(expected_json_keys=["id"])]}))
    sandbox = Sandbox(ctx.gateway, "environment")
    try:
        sandbox.check()
        sandbox.ensure_image(PYTHON_IMAGE)
        sandbox.ensure_network()
        started = sandbox.run("app", PYTHON_IMAGE, ["python", "/src/app.py"], "Start the test application",
                              network="app", alias="app", detach=True, mounts=[(ctx.target, "/src", True)])
        assert started.exit_code == 0
        result = step.run(ctx)
        assert result.status is StepStatus.FAILED, result.reason
        assert {item.rule_id for item in result.findings} == {"server-error", "no-response"}
        assert by_title(result)["Read an item"].status is CaseStatus.PASSED
        assert not any(b"hunter2" in path.read_bytes() for path in (ctx.run_dir / "logs").iterdir())
        names = sandbox.docker(["ps", "--all", "--filter", f"name={ctx.gateway.network}", "--format", "{{.Names}}"],
                               "List containers")
        assert Path(names.stdout_path).read_text().split() == [f"{ctx.gateway.network}-app"], "the test runner is gone"
    finally:
        cleanup(ctx.gateway)


def test_sidecar_reports_partial_and_slow_answers():
    class Odd(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", "100")
            self.end_headers()
            self.wfile.write(b"short")

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Odd)
    threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True).start()
    result = http_cases.send(urlsplit(f"http://127.0.0.1:{server.server_port}"), "GET", "/", {}, None)
    server.shutdown()
    server.server_close()
    assert result["status"] == 200 and result["body"] == "short" and json.dumps(result)
