import json
import re
import socket
import textwrap
from uuid import uuid4

import pytest
import yaml
from shrike_web import app_settings, dast_passive, dast_zap, env_provision, ui_browser
from shrike_web import provisioning as p

from shrike import target
from shrike.config import Config, ScanConfig, SecurityConfig
from shrike.contracts import (
    Action,
    AppRuntime,
    Endpoint,
    Finding,
    Located,
    Manifest,
    Severity,
    StepResult,
    StepStatus,
    ToolOutcome,
    ToolRequest,
)
from shrike.gateway import ApprovalRequired
from shrike.paths import tree_digest
from shrike.redaction import redact
from shrike.sandbox import Sandbox, cleanup
from shrike.steps import env_cleanup

APPROVED = Config(security=SecurityConfig(pre_approved=[Action.BUILD_IMAGE, Action.PULL_IMAGE]))
FAKE = "hunter" + "2hunter2"  # built at runtime so that no secret-shaped literal is committed

# Deliberately misconfigured, standard library only. At start-up it logs what it can reach on the network.
APP = textwrap.dedent('''
    import json, os, socket, sys, traceback
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    def reach(host, port):
        try:
            socket.create_connection((host, port), 3).close()
            return "open"
        except ConnectionRefusedError:
            return "refused"
        except OSError as error:
            return "blocked"

    print("ENV", json.dumps(dict(os.environ)), flush=True)
    print("ENVFILE", json.dumps(open(".env").read() if os.path.exists(".env") else ""), flush=True)
    print("REACH", json.dumps({
        "internet": reach("1.1.1.1", 443), "dns": reach("example.com", 443),
        "host": reach("host.docker.internal", int(open("hostport").read()) if os.path.exists("hostport") else 80),
        "db": reach(os.environ.get("DB_HOST", "none.invalid"), 5432),
    }), flush=True)

    PAGE = """<!doctype html><html><head><title></title></head><body><h1>Shop</h1><h4>Skipped</h4>
    <img src="/missing.png"><a href="/about">About</a> <a href="/nowhere">Broken</a>
    <div style="width:1500px;background:#eee">wide</div><p style="color:#bbb;background:#fff">faint text</p>
    <form action="/search"><input name="q" required><input type="email" name="mail"><button>Go</button></form>
    <form action="/account/delete" method="post"><button>Delete account</button></form>
    <script>console.error("widget failed"); fetch("/api/fail"); missingFunction();</script></body></html>"""
    ABOUT = ('<!doctype html><html lang="en"><head><title>About</title></head><body><h1>About</h1>'
             '<a href="/">Home</a></body></html>')
    SPEC = {"openapi": "3.0.0", "info": {"title": "t", "version": "1"}, "paths": {
        "/api/items": {
            "get": {"responses": {"200": {"description": "", "content": {"application/json": {"schema": {
                "type": "array", "items": {"$ref": "#/components/schemas/Item"}}}}}}},
            "post": {"requestBody": {"required": True, "content": {"application/json": {"schema": {
                "$ref": "#/components/schemas/Item"}}}}, "responses": {"201": {"description": ""}}}},
        "/api/items/{item_id}": {"get": {"parameters": [{"name": "item_id", "in": "path", "required": True,
            "schema": {"type": "integer"}}], "responses": {"200": {"description": ""}}}}},
        "components": {"schemas": {"Item": {"type": "object", "required": ["id", "name"], "properties": {
            "id": {"type": "integer"}, "name": {"type": "string"}}}}}}

    class Handler(BaseHTTPRequestHandler):
        server_version = "DemoServer/1.2.3"

        def reply(self, status, body, kind="text/html"):
            data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Set-Cookie", "session=" + "a1b2c3" * 6 + "; Path=/")
            if self.headers.get("Origin"):
                self.send_header("Access-Control-Allow-Origin", self.headers["Origin"])
                self.send_header("Access-Control-Allow-Credentials", "true")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            path = self.path.partition("?")[0]
            try:
                if path == "/": self.reply(200, PAGE)
                elif path == "/about": self.reply(200, ABOUT)
                elif path == "/search": self.reply(200, ABOUT)
                elif path == "/health": self.reply(200, "ok", "text/plain")
                elif path == "/.env": self.reply(200, "DB_PASSWORD=" + "hunter" + "2hunter2", "text/plain")
                elif path == "/files/": self.reply(200, "<title>Directory listing for /files/</title>")
                elif path == "/admin/users": self.reply(200, "<h1>all users</h1>")
                elif path == "/openapi.json": self.reply(200, SPEC, "application/json")
                elif path == "/api/items": self.reply(200, [{"id": "one", "name": "x"}], "application/json")
                elif path.startswith("/api/items/"): self.reply(200, {"id": int(path[11:])}, "application/json")
                elif path == "/api/fail": self.reply(503, {}, "application/json")
                else: self.reply(404, "not found")
            except Exception:
                self.reply(500, "<pre>" + traceback.format_exc() + "</pre>")

        def do_POST(self):
            print("POST", self.path, flush=True)
            try:
                item = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
                item["name"].upper()
                self.reply(201, item, "application/json")
            except Exception:
                self.reply(500, "<pre>" + traceback.format_exc() + "</pre>")

    ThreadingHTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
''').lstrip()
DOCKERFILE = "FROM python:3.12-slim\nWORKDIR /app\nCOPY . .\nEXPOSE 8000\nCMD [\"python\", \"app.py\"]\n"


def web_manifest(ctx, **extra):
    endpoints = [Endpoint(method="GET", path="/", file="app.py"),
                 Endpoint(method="GET", path="/admin/users", file="app.py", auth_hint="login_required")]
    manifest = Manifest(target=str(ctx.target), app_types=["web", "api"],
                        **({"dockerfiles": ["Dockerfile"], "endpoints": endpoints} | extra))
    ctx.save("manifest", manifest)
    return manifest


def discard(ctx):
    """Remove only what this scan created."""
    cleanup(ctx.gateway)
    p.remove_images(ctx, Sandbox(ctx.gateway, "environment"))


def logged(log, label):
    return json.loads(re.search(rf"^{label} (.*)$", log, re.MULTILINE)[1])


# --- settings the application needs ---------------------------------------------------------------

SECRET_VALUE = 'k9"Zq$7\\vB2 xW'  # needs every kind of escaping
INTERACTIVE = Config(security=SecurityConfig(pre_approved=[Action.BUILD_IMAGE, Action.PULL_IMAGE]))
UNATTENDED = INTERACTIVE.model_copy(update={"scan": ScanConfig(interactive=False)})


def on_disk(ctx):
    return b"".join(path.read_bytes() for path in ctx.store.root.rglob("*") if path.is_file())


def test_logs_name_missing_settings():
    known = {"API_TOKEN", "LEVEL"}
    for log, names in (("KeyError: 'PAY_KEY'", ["PAY_KEY"]), ("ERROR value is required", []),
                       ("Error: Missing required variable", []), ("env var API_TOKEN", ["API_TOKEN"]),
                       ("LEVEL must be set", ["LEVEL"]), ("api_token\n  Field required [type=missing]", ["API_TOKEN"])):
        assert app_settings.named_in(log, known) == names, log


def test_the_question_is_asked_once_and_holds_names_only(make_ctx, monkeypatch):
    monkeypatch.setenv("SHRIKE_APP_PAY_KEY", SECRET_VALUE)
    ctx, synthetic = make_ctx(config=INTERACTIVE), p.Synthetic("x")
    synthetic.lookup("SESSION_SECRET")
    with pytest.raises(ApprovalRequired) as asked:
        app_settings.ask(ctx, ["PAY_KEY"], synthetic)
    assert "PAY_KEY, SESSION_SECRET" in asked.value.summary and f"shrike resume {ctx.scan_id}" in asked.value.summary
    with pytest.raises(ApprovalRequired):  # still open
        app_settings.supplied(ctx, [], [])
    ctx.store.answer_approval(ctx.scan_id, asked.value.decision.request_digest, True)
    assert app_settings.supplied(ctx, [], []) == {"PAY_KEY": SECRET_VALUE}
    app_settings.ask(ctx, ["PAY_KEY"], synthetic)  # does not ask again
    assert SECRET_VALUE.encode() not in on_disk(ctx)
    assert SECRET_VALUE not in redact(f"x {SECRET_VALUE} y")


def test_nobody_is_asked_in_an_unattended_scan(make_ctx):
    ctx = make_ctx(config=UNATTENDED)
    app_settings.ask(ctx, ["PAY_KEY"], p.Synthetic("x"))
    assert ctx.store.approvals(ctx.scan_id) == [] and app_settings.supplied(ctx, ["PAY_KEY"], []) == {}


def test_a_refusal_or_an_unmaskable_value_is_a_gap(make_ctx, monkeypatch):
    monkeypatch.setenv("SHRIKE_APP_PAY_KEY", "abc")
    monkeypatch.setenv("SHRIKE_APP_OTHER", "not declared by the project")
    ctx, gaps = make_ctx(config=INTERACTIVE), []
    with pytest.raises(ApprovalRequired) as asked:
        app_settings.supplied(ctx, ["PAY_KEY"], gaps)
    assert "OTHER" not in asked.value.summary
    ctx.store.answer_approval(ctx.scan_id, asked.value.decision.request_digest, False)
    assert app_settings.supplied(ctx, ["PAY_KEY"], gaps) == {} and "not used" in gaps[0]
    approved = make_ctx(config=Config(security=SecurityConfig(pre_approved=[Action.PROVIDE_CREDENTIALS])))
    assert app_settings.supplied(approved, ["PAY_KEY"], gaps) == {} and "shorter" in gaps[1]


def test_supplied_values_reach_the_right_compose_services(make_ctx):
    ctx = make_ctx()
    synthetic = p.Synthetic(ctx.scan_id)
    path = ctx.run_dir / "provision" / "compose.yaml"
    path.parent.mkdir(parents=True)
    path.write_text(yaml.safe_dump({"services": {
        "web": {"environment": {"PAY_KEY": "old", "URL": f"https://u:{synthetic.secret('PAY_KEY')}@x"}},
        "db": {"environment": {"USER": "x"}}}}), encoding="utf-8")
    project = p.ComposeProject(path, {}, builds={"web": (path, path)})
    run_file = p.with_supplied(project, {"PAY_KEY": "a$b", "UNDECLARED": "value"}, synthetic)
    services = yaml.safe_load(run_file.read_text(encoding="utf-8"))["services"]
    assert services["web"]["environment"] == {"PAY_KEY": "a$$b", "URL": "https://u:a$$b@x", "UNDECLARED": "value"}
    assert services["db"]["environment"] == {"USER": "x"} and "a$$b" not in path.read_text(encoding="utf-8")


# --- logs from the time of the tests ---------------------------------------------------------------


@pytest.fixture
def after_tests(make_ctx, monkeypatch):
    """Run env.cleanup's log collection on an invented container log. Each entry is (second, text)."""
    def start(entries, exchange, state="running 0 false"):
        ctx = make_ctx()
        ctx.save("app_runtime", AppRuntime(network="n", containers=[f"{ctx.gateway.network}-app"], base_url="http://x"))
        proof = ctx.evidence("http", "GET /fail", "api-001.txt", exchange)
        finding = Finding(fingerprint="f" * 64, category="API", title="t", severity=Severity.MEDIUM, scanner="s",
                          evidence=[proof])
        ctx.store.step_finished(ctx.scan_id, "api.contract", "api", StepResult(
            status=StepStatus.FAILED, summary="", findings=[finding]))

        def docker(self, args, purpose, timeout_s=120, jsonrpc=()):
            out = ctx.run_dir / f"{args[0]}.out"
            out.write_text(state if args[0] == "inspect" else "".join(
                f"2026-12-25T10:00:{second:012.9f}Z {text}\n" for second, text in entries), encoding="utf-8")
            (ctx.run_dir / "err").write_text("", encoding="utf-8")
            return ToolOutcome(exit_code=0, stdout_path=str(out), stderr_path=str(ctx.run_dir / "err"), duration_s=0)

        monkeypatch.setattr(Sandbox, "docker", docker)
        gaps = []
        saved = env_cleanup._logs(ctx, gaps)
        env_cleanup._logs(ctx, [])  # a retry adds nothing
        return ctx, (ctx.run_dir / saved[0]).read_text(encoding="utf-8"), ctx.store.findings(ctx.scan_id)[0].evidence[1:], gaps
    return start


FAILED = "GET /fail?x=1 HTTP/1.1\nHost: x\n\nHTTP/1.1 500 Internal Server Error\n\noops"
TRACE = [(5.0, "Traceback (most recent call last):"), (5.0, '  File "app.py", line 3'), (5.0, f"KeyError: password={FAKE}")]


def test_a_server_error_gets_the_log_of_its_request(after_tests):
    noise = [(9 + n / 1000, '"GET / HTTP/1.1" 200') for n in range(900)]
    ctx, log, linked, gaps = after_tests(
        [(1.0, "started long before"), *TRACE, (5.1, '"\x1b[35mGET /fail?x=1 HTTP/1.1\x1b[0m" 500 -'), *noise], FAILED)
    assert "Traceback" in log and "KeyError" in log and "lines left out" in log and FAKE not in log
    assert len(linked) == 1 and linked[0].kind == "container_log"
    text = (ctx.run_dir / linked[0].artifact).read_text(encoding="utf-8")
    assert "Traceback" in text and "/fail?x=1" in text and "\x1b" not in text and "started long before" not in text and FAKE not in text
    assert FAKE not in (ctx.run_dir / "logs.out").read_text(encoding="utf-8") and gaps == []


@pytest.mark.parametrize(("line", "exchange"), [
    ('"GET /fail?x=2 HTTP/1.1" 500 -', FAILED), ('"POST /fail?x=1 HTTP/1.1" 500 -', FAILED),
    ('"GET /fail?x=1 HTTP/1.1" 200 -', FAILED), ('"GET /api/fail?x=1 HTTP/1.1" 500 -', FAILED),
    ('"GET /fail?x=1 HTTP/1.1" 500 -', FAILED.replace("500 Internal", "404 Internal")),
])
def test_no_link_is_invented(after_tests, line, exchange):
    assert after_tests([*TRACE, (5.1, line)], exchange)[2] == []


def test_an_exception_without_a_status_is_worded_as_such(after_tests):
    linked = after_tests([(5.0, "ERROR in app: Exception on /fail?x=1 [GET]"), *TRACE], FAILED)[2]
    assert len(linked) == 1 and "raised an exception" in linked[0].summary and "500" not in linked[0].summary


def test_logs_that_cannot_be_masked_are_not_kept(make_ctx, monkeypatch):
    """The scan was resumed in a terminal that lacks a setting the application was given."""
    ctx, gaps = make_ctx(), []
    ctx.save("app_runtime", AppRuntime(network="n", containers=[f"{ctx.gateway.network}-app"], base_url="http://x"))
    ctx.save("app_settings", app_settings.AppSettings(variables=["SHRIKE_APP_PLACE"]))
    monkeypatch.setattr(Sandbox, "docker", lambda *_: pytest.fail("the log must not even be read"))
    monkeypatch.delenv("SHRIKE_APP_PLACE", raising=False)
    assert env_cleanup._logs(ctx, gaps) == [] and "SHRIKE_APP_PLACE" in gaps[0]


def test_what_a_killed_scan_left_behind_is_deleted(make_ctx, monkeypatch):
    ctx = make_ctx()
    ctx.store.save_text(ctx.scan_id, "provision/compose.run.yaml", FAKE)
    ctx.store.save_text(ctx.scan_id, "images/image.tar", "layers")
    monkeypatch.setattr(env_cleanup, "_containers", lambda _: StepResult(status=StepStatus.COMPLETED, summary=""))
    assert env_cleanup.run(ctx).coverage_gaps == []
    assert not [*ctx.run_dir.glob("provision/compose.run.yaml*"), *ctx.run_dir.glob("images*")]
    assert FAKE.encode() not in on_disk(ctx)


def test_a_container_that_stopped_during_the_tests_is_reported(after_tests):
    assert "no longer running when the tests ended (exit code 3)" in after_tests(TRACE, FAILED, "exited 3 false")[3][0]


# --- without Docker ------------------------------------------------------------------------------


def test_stage_withholds_credentials_and_replaces_env_values(make_ctx):
    ctx = make_ctx({"app.py": "x", ".env": f"DB_PASSWORD={FAKE}\nDATABASE_URL=postgres://u:{FAKE}@prod/db\nMODE=live\n",
                    ".env.example": "MODE=dev\nDB_PASSWORD=changeme123\n", "tls/server.key": "k", ".git/config": "c",
                    "node_modules/a/index.js": "a"})
    gaps: list[str] = []
    root = p.stage(ctx, p.Synthetic(ctx.scan_id), gaps)
    names = {path.relative_to(root).as_posix() for path in root.rglob("*") if path.is_file()}
    assert names == {"app.py", ".env", ".env.example"}
    text = (root / ".env").read_text()
    assert FAKE not in text and "prod" not in text and "changeme123" not in text
    assert "MODE=dev" in text and "DB_PASSWORD=shrike-" in text
    assert any("server.key" in gap for gap in gaps)
    assert (ctx.target / ".env").read_text().count(FAKE) == 2, "the original is untouched"


def test_equal_secrets_stay_equal(make_ctx):
    synthetic = p.Synthetic("a" * 12)
    password = synthetic.scrub("POSTGRES_PASSWORD", "postgres")
    url = synthetic.scrub("DATABASE_URL", "postgres://postgres:postgres@postgres/postgres")
    assert url == f"postgres://postgres:{password}@postgres/postgres"
    assert password != "postgres" and p.Synthetic("a" * 12).secret("POSTGRES_PASSWORD") == password
    assert synthetic.scrub("TOKEN_EXPIRE_MINUTES", "30") == "30"
    assert synthetic.interpolate("${PORT:-80} $$x ${API_KEY}") == f"80 $$x {synthetic.secret('API_KEY')}"


def test_compose_is_reduced_to_what_the_gateway_accepts(make_ctx):
    ctx = make_ctx({"web/Dockerfile": "FROM a AS base\nARG V=1\nFROM base AS dev\nFROM base AS prod\n"})
    synthetic, gaps = p.Synthetic(ctx.scan_id), []
    staged = p.stage(ctx, synthetic, gaps)
    project = p.sanitize_compose(ctx, {"services": {
        "web": {"build": {"context": str(staged / "web"), "target": "dev", "args": {"V": "2"}}, "privileged": True,
                "container_name": "prod-web", "ports": [{"target": 8000, "published": "80"}], "network_mode": "host",
                "environment": {"PW": "a$$b"}, "cap_add": ["SYS_ADMIN"], "volumes": [
                    {"type": "bind", "source": "/var/run/docker.sock", "target": "/var/run/docker.sock"},
                    {"type": "bind", "source": str(staged / "web"), "target": "/src"},
                    {"type": "volume", "source": "data", "target": "/data"}]},
        "db": {"image": "postgres:17-alpine", "environment": ["POSTGRES_PASSWORD=postgres"]}}}, staged, synthetic, gaps)
    data = yaml.safe_load(project.file.read_text())
    assert ctx.gateway.classify(ToolRequest(agent="environment", tool="docker", purpose="t", args=[
        "compose", "-f", str(project.file), "-p", f"{ctx.gateway.network}-app", "up", "--detach", "--pull", "never",
        "--no-build"])) is Action.RUN_ISOLATED
    assert [m["target"] for m in data["services"]["web"]["volumes"]] == ["/src", "/data"]
    assert data["services"]["web"]["depends_on"] == {"db": {"condition": "service_healthy"}}
    assert "postgres" not in data["services"]["db"]["environment"]["POSTGRES_PASSWORD"]
    report = " ".join(gaps)
    for word in ("privileged", "docker.sock", "SYS_ADMIN", "network_mode", "published ports", "container_name"):
        assert word in report
    dockerfile = project.builds["web"][0].read_text()
    assert 'ARG V="2"' in dockerfile and "AS dev" in dockerfile and "AS prod" not in dockerfile


def test_compose_cannot_read_files_outside_the_project(make_ctx, tmp_path):
    (tmp_path / "outside.env").write_text("A=1")
    ctx = make_ctx({"compose.yaml": "include: [../other.yaml]\nservices:\n  a: {image: x, env_file: ../outside.env}\n"})
    synthetic, gaps = p.Synthetic(ctx.scan_id), []
    staged = p.stage(ctx, synthetic, gaps)
    text = p.prepare_compose(staged / "compose.yaml", staged, synthetic, gaps).read_text()
    assert "outside" not in text and "include" not in text
    assert any("env_file" in gap for gap in gaps)


def test_library_is_skipped_and_offline_is_blocked(make_ctx):
    ctx = make_ctx({"lib.py": "x = 1", "Dockerfile": "FROM scratch\n"})
    ctx.save("manifest", Manifest(target="t", app_types=["cli"], dockerfiles=["Dockerfile"]))
    result = env_provision.run(ctx)
    assert result.status is StepStatus.SKIPPED and "No web application" in result.reason
    ctx = make_ctx({"app.py": APP}, options={"target_url": "http://localhost:1"})
    assert env_provision.run(ctx).status is StepStatus.SKIPPED


@pytest.mark.parametrize(("files", "expected"), [
    ({"requirements.txt": "flask", "src/web.py": "from flask import Flask\napp = Flask(__name__)\n"},
     '"flask", "--app", "src.web"'),
    ({"requirements.txt": "fastapi", "main.py": "api = FastAPI()\n"}, '"uvicorn", "main:api"'),
    ({"manage.py": "", "requirements.txt": "django"}, "manage.py runserver"),
    ({"package.json": '{"scripts": {"start": "node s.js", "build": "x"}}'}, "RUN npm run build"),
    ({"frontend/index.html": "<html>"}, "http.server"),
])
def test_generated_dockerfile(make_ctx, files, expected):
    ctx = make_ctx(files)
    assert expected in env_provision._generate(ctx.target, Manifest(target="t"))[0]


def test_no_start_command_names_the_missing_thing(make_ctx):
    ctx = make_ctx({"main.rs": "fn main() {}"})
    with pytest.raises(p.NotRunnable, match="Add a Dockerfile"):
        env_provision._generate(ctx.target, Manifest(target="t"))


@pytest.mark.parametrize("path", ["//host/share/x", "\\\\host\\share", "/\\host/share", "\\\\?\\C:\\x", "\\\\.\\pipe\\x"])
def test_network_and_device_paths_never_count_as_inside(tmp_path, monkeypatch, path):
    monkeypatch.setattr(p, "real", lambda value: pytest.fail("the path was opened"))
    assert not target.inside(p._join(tmp_path, path), tmp_path)
    assert not target.inside(tmp_path / ".." / "sibling", tmp_path)


@pytest.mark.parametrize("service", [
    "build: {context: ., dockerfile: //host/share/Dockerfile}", "build: ../other", "build: //host/share"])
def test_compose_builds_from_elsewhere_are_refused(make_ctx, service):
    ctx = make_ctx({"compose.yaml": f"services:\n  a:\n    {service}\n"})
    with pytest.raises(p.NotRunnable, match="outside the project"):
        p.prepare_compose(ctx.target / "compose.yaml", ctx.target, p.Synthetic(ctx.scan_id), [])


def test_prepared_compose_file_is_self_contained(make_ctx):
    ctx = make_ctx({"compose.yaml": """
services:
  base: {image: x, environment: {A: "1", B: "1"}, ports: ["1:1"]}
  web:
    extends: base
    build: {context: ., additional_contexts: {x: "//host/share"}}
    environment: [B=2]
    ports: ["2:2"]
    provider: {type: python}
    volumes: ["//host/share:/x", "data:/d"]
  other: {image: y, extends: {file: ../o.yaml, service: z}}
"""})
    gaps: list[str] = []
    staged = p.stage(ctx, p.Synthetic(ctx.scan_id), gaps)
    prepared = p.prepare_compose(staged / "compose.yaml", staged, p.Synthetic(ctx.scan_id), gaps)
    web = yaml.safe_load(prepared.read_text())["services"]["web"]
    assert web["environment"] == {"A": "1", "B": "2"} and web["ports"] == ["1:1", "2:2"] and web["image"] == "x"
    assert set(web["build"]) == {"context"} and web["volumes"] == ["data:/d"]
    for word in ("additional_contexts", "provider", "network paths", "extends"):
        assert any(word in gap for gap in gaps), word
    assert ctx.gateway.classify(ToolRequest(agent="environment", tool="docker", purpose="t", args=[
        "compose", "-f", str(prepared), "-p", f"{ctx.gateway.network}-app", "config", "--format", "json",
        "--no-interpolate"])) is Action.MANAGE_SANDBOX


def test_dockerfile_cannot_replace_the_parser_and_names_its_images(tmp_path):
    dropped: list[str] = []
    text = ("\ufeff# syntax=evil/frontend\n#escape=\\\nARG B=node:22\nFROM ${B} AS one\nFROM one\n"
            "COPY --chown=1 --from=private/app:1 /a /b\nCOPY --from=one a b\nCOPY --from=0 a b\n"
            "RUN --mount=type=bind,from=tools,target=/t \\\n  --mount=type=cache,target=/c true\nFROM scratch\n")
    path = p.write_dockerfile(tmp_path / "Dockerfile", text, None, dropped)
    assert "syntax" not in path.read_text() and "#escape" in path.read_text() and dropped
    assert p.base_images(path.read_text()) == ["node:22", "private/app:1", "tools"]
    assert p.base_images("RUN echo `\nFROM hidden\n") == ["hidden"]
    assert p.base_images("# escape=`\nRUN dir C:\\\nFROM hidden\n") == ["hidden"]


def test_stage_is_identical_on_every_attempt(make_ctx):
    ctx = make_ctx({"a/build.sh": "echo", ".env": f"API_KEY={FAKE}", "b.py": "x"})
    digests = {tree_digest(p.stage(ctx, p.Synthetic(ctx.scan_id), [])) for _ in range(2)}
    assert len(digests) == 1
    (ctx.target / "a/build.sh").write_text("echo evil")
    assert tree_digest(p.stage(ctx, p.Synthetic(ctx.scan_id), [])) not in digests


def test_container_output_is_read_without_following_links(tmp_path):
    (tmp_path / "big").write_bytes(b"x" * 11)
    with pytest.raises(OSError, match="larger"):
        target.read_output(tmp_path / "big", 10)
    assert target.read_output(tmp_path / "big", 11) == b"x" * 11
    with pytest.raises(OSError):
        target.read_output(tmp_path)
    try:
        (tmp_path / "link").symlink_to(tmp_path / "big")
    except OSError:
        pytest.skip("this account may not create symbolic links")
    with pytest.raises(OSError, match="plain file"):
        target.read_output(tmp_path / "link")


# --- with Docker ---------------------------------------------------------------------------------


@pytest.fixture
def host_listener():
    """A service on this machine that containers without isolation can reach."""
    with socket.create_server(("0.0.0.0", 0)) as server:
        yield server.getsockname()[1]


@pytest.mark.docker
def test_dockerfile_app_after_approval(make_ctx, host_listener):
    ctx = make_ctx({"app.py": APP, "Dockerfile": DOCKERFILE, "hostport": str(host_listener), ".env": f"API_KEY={FAKE}\n"})
    web_manifest(ctx)
    try:
        with pytest.raises(ApprovalRequired):
            env_provision.run(ctx)
        pending = ctx.store.approvals(ctx.scan_id, pending_only=True)
        assert [row["action"] for row in pending] == ["build_image"]
        assert ctx.app() is None and "python:3.12-slim (already on this computer)" in pending[0]["summary"]
        ctx.store.answer_approval(ctx.scan_id, pending[0]["digest"], True)
        (ctx.target / "extra.sh").write_text("echo changed after the approval")
        with pytest.raises(ApprovalRequired):
            env_provision.run(ctx)
        (ctx.target / "extra.sh").unlink()
        for _ in range(2):  # the second run is a retry and must give the same result
            result = env_provision.run(ctx)
            assert result.status is StepStatus.COMPLETED, result.reason
            app = ctx.app()
            assert app.base_url == "http://shrike-app:8000" and app.health_path == "/health"
            assert app.containers == [f"{ctx.gateway.network}-app"]
        log = Sandbox(ctx.gateway, "environment").logs("app")
        reach = logged(log, "REACH")
        assert reach["internet"] == reach["dns"] == "blocked"
        assert reach["host"] == "blocked", "a service is listening there, so only isolation explains this"
        assert FAKE not in log and "API_KEY=shrike-" in logged(log, "ENVFILE")
    finally:
        discard(ctx)
    sandbox = Sandbox(ctx.gateway, "environment")
    assert env_provision._containers(sandbox) == []


@pytest.mark.docker
def test_compose_project_with_database(make_ctx):
    ctx = make_ctx({"app.py": APP, "Dockerfile": DOCKERFILE, ".env": f"DB_PASS={FAKE}\n", "compose.yaml": """
services:
  web:
    build: .
    ports: ["8080:8000"]
    env_file: .env
    environment:
      DB_HOST: db
      DATABASE_URL: postgres://app:${DB_PASS}@db/app
    volumes: [".:/app"]
  db:
    image: postgres:17-alpine
    environment: {POSTGRES_USER: app, POSTGRES_PASSWORD: "${DB_PASS}", POSTGRES_DB: app}
    volumes: ["pg:/var/lib/postgresql/data"]
volumes: {pg: {}}
"""}, config=APPROVED)
    web_manifest(ctx, compose_files=["compose.yaml"], data_stores=[Located(name="postgresql")])
    try:
        result = env_provision.run(ctx)
        assert result.status is StepStatus.COMPLETED, result.reason
        assert ctx.app().base_url == "http://shrike-web:8000" and len(ctx.app().containers) == 2
        log = Sandbox(ctx.gateway, "environment").logs("app-web-1")
        reach, env = logged(log, "REACH"), logged(log, "ENV")
        assert reach["db"] == "open", "the database was ready before the application started"
        assert reach["internet"] == "blocked"
        assert env["DATABASE_URL"] == f"postgres://app:{env['DB_PASS']}@db/app"
        everything = "".join(path.read_text(encoding="utf-8", errors="replace")
                             for path in ctx.run_dir.rglob("*") if path.is_file())
        assert FAKE not in everything
        for step in (dast_passive, ui_browser):
            tested = step.run(ctx)
            assert tested.status is StepStatus.FAILED, tested.reason
            assert all(item.url.startswith("http://shrike-web:8000/") for item in tested.findings)
        assert env_cleanup.run(ctx).metrics["containers_removed"] == 2
        sandbox = Sandbox(ctx.gateway, "environment")
        assert env_provision._containers(sandbox) == []
        assert sandbox.docker(["network", "inspect", ctx.gateway.network], "Check removal").exit_code
    finally:
        discard(ctx)


@pytest.mark.docker
def test_build_cache_and_other_scans_are_out_of_reach(make_ctx):
    """A cache mount written by one build is not visible to the next, and other scans' images are refused."""
    cache = "RUN --mount=type=cache,id=shrike-test,target=/c sh -c 'echo \"SEEN=[$(cat /c/f)]\"; echo {} > /c/f'"
    seen = []
    for marker in (uuid4().hex, uuid4().hex):  # new each time, or Docker reuses the finished layer and prints nothing
        ctx = make_ctx({"app.py": APP, "Dockerfile": DOCKERFILE.replace("EXPOSE", cache.format(marker) + "\nEXPOSE")},
                       config=APPROVED)
        web_manifest(ctx)
        sandbox = Sandbox(ctx.gateway, "environment")
        try:
            staged = p.stage(ctx, p.Synthetic(ctx.scan_id), [])
            path, context = env_provision._dockerfile(ctx, ctx.manifest(), staged, [])
            env_provision._build(ctx, sandbox, sandbox.name("app"), path, context)
            seen += [text for log in (ctx.run_dir / "logs").glob("*.err")
                     for text in re.findall(r"^#\d+ [\d.]+ SEEN=\[(.*)\]", log.read_text("utf-8"), re.MULTILINE)]
        finally:
            discard(ctx)
    assert seen == ["", ""]
    ctx = make_ctx({"Dockerfile": "FROM shrike-0123456789ab-app\nEXPOSE 1\n"}, config=APPROVED)
    web_manifest(ctx)
    result = env_provision.run(ctx)
    assert result.status is StepStatus.BLOCKED and "another Shrike scan" in result.reason


@pytest.mark.docker
def test_crashing_app_is_blocked_with_the_missing_variable(make_ctx):
    code = f"import os\nprint('password = \"{FAKE}\"', flush=True)\nos.environ['PAYMENT_GATEWAY_HOST']\n"
    ctx = make_ctx({"app.py": code, "Dockerfile": DOCKERFILE}, config=UNATTENDED)
    ctx.save("app_runtime", AppRuntime(network="stale", base_url="http://stale"))
    web_manifest(ctx)
    try:
        result = env_provision.run(ctx)
        assert result.status is StepStatus.BLOCKED
        assert "PAYMENT_GATEWAY_HOST is missing" in result.reason and "exit code 1" in result.reason
        assert ctx.app() is None
        log = (ctx.run_dir / result.artifacts[0]).read_text()
        assert "Traceback" in log and FAKE not in log
        assert "SHRIKE_APP_<name>" in result.reason
    finally:
        discard(ctx)


@pytest.mark.docker
@pytest.mark.parametrize("compose", [False, True])
def test_a_missing_setting_is_asked_for_and_picked_up(make_ctx, monkeypatch, compose):
    code = "import os\nvalue = os.environ['PAY_KEY']\nprint('got', value, len(value), flush=True)\n" + APP
    files = {"app.py": code, "Dockerfile": DOCKERFILE}
    if compose:
        files["compose.yaml"] = "services: {web: {build: ., ports: ['8000:8000']}}\n"
    ctx = make_ctx(files, config=INTERACTIVE)
    web_manifest(ctx, **({"compose_files": ["compose.yaml"]} if compose else {}))
    try:
        with pytest.raises(ApprovalRequired) as asked:
            env_provision.run(ctx)
        assert "PAY_KEY" in asked.value.summary and env_provision._containers(Sandbox(ctx.gateway, "environment")) == []
        monkeypatch.setenv("SHRIKE_APP_PAY_KEY", SECRET_VALUE)
        ctx.store.answer_approval(ctx.scan_id, asked.value.decision.request_digest, True)
        result = env_provision.run(ctx)
        assert result.status is StepStatus.COMPLETED, result.reason
        assert f"got [REDACTED] {len(SECRET_VALUE)}" in (ctx.run_dir / result.artifacts[0]).read_text(encoding="utf-8")
        assert env_cleanup.run(ctx).status is StepStatus.COMPLETED
        everything = on_disk(ctx)
        for spelling in (SECRET_VALUE, json.dumps(SECRET_VALUE)[1:-1], SECRET_VALUE.replace("$", "$$")):
            assert spelling.encode() not in everything
    finally:
        discard(ctx)


@pytest.mark.docker
def test_port_80_is_assessed_by_zap(make_ctx):
    """ZAP names a site without its default port; results must not be lost because of that."""
    ctx = make_ctx({"app.py": APP.replace('"0.0.0.0", 8000', '"0.0.0.0", 80'),
                    "Dockerfile": DOCKERFILE.replace("8000", "80")}, config=APPROVED)
    web_manifest(ctx)
    try:
        assert env_provision.run(ctx).status is StepStatus.COMPLETED
        assert ctx.app().base_url == "http://shrike-app"
        result = dast_zap.run(ctx)
        assert result.status is StepStatus.FAILED and len(result.findings) > 3, result.reason
        assert ui_browser.run(ctx).metrics["pages"] > 1
    finally:
        discard(ctx)


@pytest.mark.docker
def test_offline_mode_does_not_build(make_ctx):
    ctx = make_ctx({"app.py": APP, "Dockerfile": DOCKERFILE}, config=Config(scan=ScanConfig(offline=True)))
    web_manifest(ctx)
    result = env_provision.run(ctx)
    assert result.status is StepStatus.BLOCKED and "offline" in result.reason
