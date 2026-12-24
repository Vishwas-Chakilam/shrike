import base64
import hashlib
import re
import socket
import subprocess
import sys
import textwrap
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from shrike_web import api_contract, dast_passive, dast_zap, env_provision, ui_browser
from shrike_web.sidecar import zap_hook
from test_environment import APP, APPROVED, DOCKERFILE, FAKE, discard, web_manifest

from shrike import target as p
from shrike.config import Config, SecurityConfig
from shrike.config import TestAccount as Account
from shrike.contracts import (
    Action,
    AppRuntime,
    Endpoint,
    Manifest,
    Requirement,
    RequirementSet,
    StepResult,
    StepStatus,
)
from shrike.gateway import ApprovalRequired
from shrike.sandbox import cleanup
from shrike.sidecar import probe

STEPS = [dast_passive, dast_zap, ui_browser, api_contract]
SIGNED_IN = [dast_passive, ui_browser, api_contract]
PASSWORD = "Tr&al " + "pass<9>"  # built at runtime, with characters that HTML, URLs and JSON spell differently
ACCOUNT = Account(username="tester", password="${SHRIKE_TEST_LOGIN}")
APPROVED_ACCOUNT = Config(test_account=ACCOUNT, security=SecurityConfig(pre_approved=[
    Action.BUILD_IMAGE, Action.PULL_IMAGE, Action.PROVIDE_CREDENTIALS]))

# An application with a login. It knows only a hash of the password. The faulty variant keeps the session identifier at
# login, keeps the session alive after a logout, answers an operation without a login, and shows the password.
LOGIN_APP = textwrap.dedent('''
    import hashlib, html, json, os, secrets, sys
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from urllib.parse import parse_qs

    HASH, FAULTY = "@HASH@", @FAULTY@
    SESSIONS = {}

    def page(title, body):
        return (f'<!doctype html><html lang="en"><head><title>{title}</title><link rel="icon" href="data:,"></head>'
                f"<body><h1>{title}</h1>{body}</body></html>")

    class Handler(BaseHTTPRequestHandler):
        def reply(self, status, body, headers=(), kind="text/html"):
            self.send_response(status)
            self.send_header("Content-Type", kind)
            for name, value in headers:
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body.encode())

        def start(self):
            print("SEEN", self.command, self.path, self.headers.get("Host"), flush=True)
            cookies = dict(part.strip().partition("=")[::2] for part in (self.headers.get("Cookie") or "").split(";"))
            self.sid = cookies.get("sid", "")
            self.session = SESSIONS.get(self.sid, {})
            return self.path.partition("?")[0]

        def do_GET(self):
            path, user = self.start(), self.session.get("user")
            if path == "/health":
                self.reply(200, "ok", kind="text/plain")
            elif path == "/login":
                sid, token = self.sid if self.session else secrets.token_hex(16), secrets.token_hex(16)
                SESSIONS[sid] = self.session | {"token": token}
                self.reply(200, page("Sign in", f"""<form method="post"><input type="hidden" name="csrf" value="{token}">
                    <label>Name <input name="username"></label> <label>Password <input type="password" name="password">
                    </label><button>Sign in</button></form>"""), [("Set-Cookie", f"sid={sid}; Path=/; HttpOnly")])
            elif path == "/" and not user:
                self.reply(200, page("Shop", '<a href="/login">Sign in</a>'))
            elif path == "/":
                self.reply(200, page("Shop", """<p>Welcome back</p><a href="/orders">Orders</a> <a href="/logout">Leave</a>
                    <a href="/orders?action=cancel&amp;id=3">Orders 3</a> <a href="/orders/3/delete">Bin</a>
                    <form method="post" action="/profile"><label>Phone <input name="phone"></label>
                    <button>Save</button></form>"""))
            elif path == "/orders" and user:
                extra = f"<p>{html.escape(self.session['password'])}</p>" if FAULTY else ""
                self.reply(200, page("Orders", "<p>Welcome back</p>" + extra))
            elif path == "/api/me":
                self.reply(200 if user or FAULTY else 401, json.dumps({"name": user}), kind="application/json")
            elif path == "/logout":
                if not FAULTY:
                    SESSIONS.pop(self.sid, None)
                self.reply(302, "", [("Location", "/"), ("Set-Cookie", "sid=; Path=/; Max-Age=0")])
            elif path in {"/orders", "/orders/3/delete"}:
                self.reply(200 if user else 302, "changed", [] if user else [("Location", "/login")])
            else:
                self.reply(404, "missing")

        def do_POST(self):
            path = self.start()
            form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode())
            value = lambda name: form.get(name, [""])[0]
            if path != "/login":
                self.reply(404, "missing")
            elif not self.session.get("token") or value("csrf") != self.session["token"]:
                self.reply(403, "refused")
            elif value("username") != "tester" or hashlib.sha256(value("password").encode()).hexdigest() != HASH:
                self.reply(200, page("Sign in", """<p>Wrong</p><form method="post"><input name="username">
                    <input type="password" name="password"></form>"""))
            else:
                sid = self.sid if FAULTY else secrets.token_hex(16)
                SESSIONS[sid] = {"user": "tester", "password": value("password")}
                self.reply(302, "", [("Location", "/"), ("Set-Cookie", f"sid={sid}; Path=/; HttpOnly")])

        def log_message(self, *args):
            pass

    ThreadingHTTPServer((sys.argv[1], int(sys.argv[2])), Handler).serve_forever()
''').lstrip()
LOGIN_DOCKERFILE = DOCKERFILE.replace('"app.py"', '"app.py", "0.0.0.0", "8000"')
LOGIN_ENDPOINTS = [Endpoint(method="GET", path=path, file="app.py", auth_hint=hint) for path, hint in (
    ("/", None), ("/login", None), ("/logout", None), ("/orders", "login_required"), ("/api/me", "login_required"))]


def login_app(faulty=False):
    return LOGIN_APP.replace("@HASH@", hashlib.sha256(PASSWORD.encode()).hexdigest()).replace("@FAULTY@", str(faulty))


@pytest.fixture
def serve():
    """serve({path: (status, headers, body)}) -> probe.Client for a throwaway local server."""
    servers = []

    def factory(routes, fallback=(404, {}, "missing")):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                status, headers, body = routes.get(self.path.partition("?")[0], fallback)
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(body.encode())

            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                self.do_GET()

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return probe.Client(f"http://127.0.0.1:{server.server_port}")

    yield factory
    for server in servers:
        server.shutdown()
        server.server_close()


# --- without Docker ------------------------------------------------------------------------------


@pytest.mark.parametrize("step", STEPS)
def test_skipped_without_an_application(make_ctx, step):
    result = step.run(make_ctx())
    assert result.status is StepStatus.SKIPPED and "env.provision" in result.reason


@pytest.mark.parametrize("url", ["ftp://x/", "http://user:pw@x/", "http://", "http://x:notaport/", "/etc/passwd"])
def test_unusable_target_urls_are_blocked(make_ctx, url):
    assert dast_passive.run(make_ctx(options={"target_url": url})).status is StepStatus.BLOCKED


def test_loopback_is_translated_but_host_header_kept(make_ctx):
    target = p.find_target(make_ctx(options={"target_url": "http://localhost:3000/shop?x=1"}))
    assert target.base_url == "http://host.docker.internal:3000" and target.host_header == "localhost:3000"
    assert target.start_url.endswith(":3000/shop") and target.external


def test_single_page_app_is_not_mistaken_for_exposed_files(serve):
    page = (200, {"Content-Type": "text/html"}, "<html><title>Shop</title>KEY</html>")
    seen = probe.passive(serve({}, fallback=page), {"endpoints": [
        {"method": "GET", "path": "/admin", "auth": True}]})
    assert seen["files"] == seen["debug"] == seen["listings"] == [] and seen["auth"][0]["catch_all"]


def test_probe_never_prints_secret_content(serve):
    client = serve({"/.env": (200, {}, f"DB_PASSWORD={FAKE}"), "/.git/HEAD": (200, {}, "ref: refs/heads/main"),
                    "/": (200, {"Set-Cookie": f"sid={FAKE}; HttpOnly"}, "x")})
    seen = probe.passive(client, {})
    assert {item["path"] for item in seen["files"]} == {"/.env", "/.git/HEAD"}
    assert FAKE not in str(seen) and seen["pages"][0]["cookies"][0]["httponly"]


def test_probe_reports_an_unreachable_host():
    assert probe.passive(probe.Client("http://127.0.0.1:1", timeout=1), {})["reachable"] is False
    with pytest.raises(ValueError):
        probe.Client("http://a").request("GET", "//evil.example/")


def test_zap_is_confined_to_one_origin():
    outside = re.compile(zap_hook.elsewhere("http://shop.example/start"))
    assert not outside.match("http://shop.example/a") and not outside.match("http://shop.example:80/a")
    for url in ("http://shop.example:8080/", "https://shop.example/", "http://shop.example.evil/", "http://shopxexample/"):
        assert outside.match(url), url
    assert re.match(zap_hook.elsewhere("http://a:81/"), "http://a/")


def test_schema_check():
    root = {"components": {"schemas": {"N": {"type": "object", "required": ["id"], "properties": {
        "id": {"type": "integer"}, "next": {"$ref": "#/components/schemas/N"}}}}}}
    schema = {"type": "array", "items": {"$ref": "#/components/schemas/N"}}
    assert probe.mismatch([{"id": 1, "next": {"id": 2}}], schema, root) == ""
    assert probe.mismatch([{"id": 1, "next": {"id": "2"}}], schema, root) == \
        "body[0].next.id should be integer but is str"
    assert "required" in probe.mismatch([{}], schema, root)
    assert probe.mismatch(True, {"type": "integer"}, {}) and not probe.mismatch(None, {"nullable": True}, {})
    assert probe.mismatch({"a": 1}, {"$ref": "http://evil.example/x"}, {}) == ""


def contract_case(title, status, code):
    return {"title": title, "status": status, "code": code}


def test_api_cases_are_linked_only_to_what_they_show(make_ctx):
    texts = ["GET /a answers valid requests", "GET /b/{id} answers valid requests", "GET /c/{id} answers valid requests",
             "GET /d answers valid requests and refuses unauthenticated ones",
             "GET /e answers valid requests and refuses unauthenticated ones", "POST /a answers valid requests"]
    ctx = make_ctx()
    ctx.save("requirements", RequirementSet(requirements=[
        *(Requirement(requirement_id=f"R{n}", text=text, origin="inferred") for n, text in enumerate(texts, 1)),
        Requirement(requirement_id="BR", text="GET /a answers valid requests", origin="supplied")]))
    linked = api_contract._requirements(ctx, [
        contract_case("GET /a", "passed", 200), contract_case("GET /b/{number}", "failed", 500),
        contract_case("GET /c/{id}", "passed", 404), contract_case("GET /d", "passed", 200),
        contract_case("GET /d without credentials", "failed", 200), contract_case("GET /e", "passed", 200),
        contract_case("POST /a with malformed JSON", "passed", 400)])
    assert linked == {1: ["R1"], 2: ["R2"], 4: ["R4"], 5: ["R4"]}


@pytest.mark.parametrize(("html", "types", "skipped"), [
    (False, ["api"], True), (True, ["api"], False), (None, ["api"], False), (False, ["web"], False)])
def test_browser_is_skipped_only_without_pages(make_ctx, monkeypatch, html, types, skipped):
    ctx = make_ctx()
    ctx.save("manifest", Manifest(target=str(ctx.target), app_types=types))
    ctx.save("app_runtime", AppRuntime(network=ctx.gateway.network, base_url="http://app:8000", html=html))
    went_on = StepResult(status=StepStatus.BLOCKED, summary="went on", reason="x")
    monkeypatch.setattr(ui_browser.p, "tool_image", lambda *_: went_on)
    assert (ui_browser.run(ctx).status is StepStatus.SKIPPED) == skipped


def test_contract_distinguishes_rejection_from_crash(serve):
    spec = {"paths": {"/a": {"post": {"requestBody": {"content": {"application/json": {"schema": {
        "type": "object", "required": ["n"], "properties": {"n": {"type": "integer"}}}}}}, "responses": {}}}}}
    for status, expected in ((400, "passed"), (500, "failed"), (201, "failed"), (401, "blocked")):
        client = serve({"/": (200, {}, ""), "/a": (status, {}, "")})
        seen = probe.contract(client, {"openapi": spec, "write": True})
        assert {c["status"] for c in seen["cases"] if c["method"] == "POST"} == {expected}
        assert len([c for c in seen["cases"] if c["method"] == "POST"]) == 3
    seen = probe.contract(client, {"openapi": spec, "write": False})
    assert seen["skipped"] == ["POST /a"]


def test_api_that_refuses_everything_is_not_a_pass(make_ctx, monkeypatch, serve):
    ctx = make_ctx()
    ctx.save("app_runtime", AppRuntime(network="n", base_url="http://shrike-app:8000"))
    client = serve({"/": (200, {}, "")}, fallback=(401, {}, ""))
    spec = {"endpoints": [{"method": "GET", "path": "/api/a"}, {"method": "POST", "path": "/api/b"}], "write": True}
    monkeypatch.setattr(p, "run_probe", lambda *args, **kwargs: probe.contract(client, spec))
    result = api_contract.run(ctx)
    assert result.status is StepStatus.BLOCKED and "401" in result.reason
    assert any("credentials" in gap for gap in result.coverage_gaps)


def test_broken_openapi_file_is_a_gap(make_ctx):
    ctx = make_ctx({"openapi.yaml": "paths: [", "ok.yaml": "paths: {/a: {get: {responses: {200: {}}}}}"})
    gaps: list[str] = []
    spec, name = api_contract._openapi(ctx, ["openapi.yaml", "ok.yaml", "../x.yaml"], gaps)
    assert name == "ok.yaml" and "200" in spec["paths"]["/a"]["get"]["responses"] and len(gaps) == 1


# --- signing in, without Docker ------------------------------------------------------------------


@pytest.fixture
def login_client(tmp_path):
    """login_client(faulty) -> probe.Client for the login application, running as an ordinary process."""
    started = []

    def factory(faulty=False):
        with socket.socket() as probe_socket:
            probe_socket.bind(("127.0.0.1", 0))
            port = probe_socket.getsockname()[1]
        file = tmp_path / "login_app.py"
        file.write_text(login_app(faulty), encoding="utf-8")
        started.append(subprocess.Popen([sys.executable, str(file), "127.0.0.1", str(port)],
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        client = probe.Client(f"http://127.0.0.1:{port}")
        for _ in range(100):
            if client.request("GET", "/health")["status"]:
                return client
            time.sleep(0.1)
        raise AssertionError("the login application did not start")

    yield factory
    for process in started:
        process.kill()
        process.wait()


def credentials(**changes):
    return ACCOUNT.model_dump() | {"password": PASSWORD} | changes


ROUTES = [{"method": e.method, "path": e.path, "auth": bool(e.auth_hint)} for e in LOGIN_ENDPOINTS]


def test_session_checks_on_a_sound_and_a_faulty_login(login_client):
    for faulty, fixation, logout in ((False, "renewed", "ended"), (True, "kept", "still valid")):
        secrets = probe.disguises(PASSWORD)
        seen = probe.mask(probe.passive(login_client(faulty), {"endpoints": ROUTES}, credentials(), secrets), secrets)
        session = seen["session"]
        assert session["ok"] and session["wrong_password"] == "refused", session["detail"]
        assert (session["fixation"], session["logout"]) == (fixation, logout)
        refused = {item["path"]: item["refused"] for item in session["endpoints"]}
        assert refused == {"/orders": True, "/api/me": not faulty}
        assert {item["status"] for item in session["endpoints"]} == {200}
        assert seen["skipped"] == ["/logout"]
        assert not any(spelling in str(seen) for spelling in probe.disguises(PASSWORD))


@pytest.mark.parametrize(("changes", "found", "detail"), [
    ({"password": "wrong"}, True, "did not start a session"),
    ({"success_text": "Never shown"}, True, "success text"),
    ({"username_field": "email"}, False, "no field email"),
    ({"login_path": "/health"}, False, "no HTML login form"),
])
def test_a_login_that_does_not_work_is_never_reported_as_working(login_client, changes, found, detail):
    seen = probe.sign_in(login_client().session(), credentials(**changes))
    assert not seen["ok"] and seen["found"] is found and detail in seen["detail"]


def test_wrong_password_that_looks_right_is_not_trusted(serve):
    """An application that starts a session for anybody proves nothing about the login."""
    form = "<form method=post><input name=username><input type=password name=password></form>"
    client = serve({"/login": (200, {}, form), "/": (200, {"Set-Cookie": "sid=abcdefgh"}, "x")})
    seen = probe.check_session(client, credentials(), [], [])
    assert not seen["ok"]


def test_masking_covers_every_spelling():
    encoded = [PASSWORD, "Tr&amp;al pass&lt;9&gt;", "Tr%26al%20pass%3C9%3E", "Tr%26al+pass%3C9%3E",
               base64.b64encode(PASSWORD.encode()).decode()]
    masked = probe.mask({"a": [f"x{item}y" for item in encoded]}, probe.disguises(PASSWORD))
    assert masked == {"a": ["x[REDACTED]y"] * len(encoded)}


def test_links_that_log_out_or_change_data():
    for path in ("/logout", "/users/log_out", "/auth/signoff", "/orders/3/delete", "/orders?action=remove", "/a?do=cancel",
                 "/list/unsubscribe?u=1", "/account/reset", "/pay", "/cart/checkout", "/deleteUser?id=2"):
        assert probe.UNSAFE.search(path), path
        assert re.match(zap_hook.unsafe(probe.UNSAFE_LINK), f"http://shop.example{path}"), path
    for path in ("/", "/orders", "/payments-overview", "/presets", "/blog/removal-guide", "/clearance"):
        assert not probe.UNSAFE.search(path), path
        assert not re.match(zap_hook.unsafe(probe.UNSAFE_LINK), f"http://pay.example{path}"), path


def account_ctx(make_ctx, monkeypatch, config=APPROVED_ACCOUNT):
    monkeypatch.setenv("SHRIKE_TEST_LOGIN", PASSWORD)
    ctx = make_ctx(config=config)
    ctx.save("app_runtime", AppRuntime(network="n", base_url="http://shrike-app:8000"))
    return ctx, p.find_target(ctx)


def everything(root):
    """All files below `root` as one byte string, except pictures and the application's own source."""
    return b"".join(path.read_bytes() for path in root.rglob("*") if path.is_file() and path.suffix != ".png")


def leaks(root):
    data = everything(root)
    return [spelling for spelling in probe.disguises(PASSWORD) if spelling.encode() in data]


@pytest.mark.parametrize("error", [None, ValueError, KeyboardInterrupt])
def test_password_file_is_gone_however_the_step_ends(make_ctx, monkeypatch, error):
    ctx, target = account_ctx(make_ctx, monkeypatch)
    try:
        with p.account_for(ctx, "security", "x", target) as login:
            assert PASSWORD in (login.folder / "account.json").read_text(encoding="utf-8").replace("\\", "")
            assert PASSWORD not in repr(login)
            if error:
                raise error
    except (ValueError, KeyboardInterrupt):
        pass
    assert not login.folder.exists() and leaks(ctx.store.root) == []


def test_account_needs_approval_that_names_it_but_not_the_password(make_ctx, monkeypatch):
    config = APPROVED_ACCOUNT.model_copy(update={"security": SecurityConfig()})
    ctx, target = account_ctx(make_ctx, monkeypatch, config)
    with pytest.raises(ApprovalRequired) as caught, p.account_for(ctx, "browser", "x", target):
        pass
    assert "'tester'" in caught.value.summary and target.shown_url in caught.value.summary
    assert leaks(ctx.store.root) == []


def test_missing_password_is_a_blocked_case_and_a_gap(make_ctx, monkeypatch):
    ctx, target = account_ctx(make_ctx, monkeypatch)
    monkeypatch.delenv("SHRIKE_TEST_LOGIN")
    with p.account_for(ctx, "api", "x", target) as login:
        case, gap = login.case("A", None)
    assert login.folder is None and case.status == "blocked"
    assert "without signing in" in gap and "${SHRIKE_TEST_LOGIN}" in gap


# --- with Docker ---------------------------------------------------------------------------------


@contextmanager
def provisioned(tmp_path_factory, source, dockerfile, config, **manifest):
    from shrike.context import StepContext
    from shrike.gateway import Gateway
    from shrike.store import Store

    root = tmp_path_factory.mktemp("project dir")
    (root / "app.py").write_text(source, encoding="utf-8")
    (root / "Dockerfile").write_text(dockerfile, encoding="utf-8")
    store = Store(tmp_path_factory.mktemp("home"))
    scan_id = store.create_scan(root, "standard", config.model_dump_json(), {})
    gateway = Gateway(scan_id, root, config, store)
    ctx = StepContext(scan_id=scan_id, target=root.resolve(), config=config, gateway=gateway, store=store, llm=None)
    web_manifest(ctx, **manifest)
    try:
        result = env_provision.run(ctx)
        assert result.status is StepStatus.COMPLETED, result.reason
        yield ctx
    finally:
        discard(ctx)


@pytest.fixture(scope="module")
def running(tmp_path_factory):
    """The deliberately misconfigured application, provisioned once for the tests below."""
    with provisioned(tmp_path_factory, APP, DOCKERFILE, APPROVED) as ctx:
        yield ctx


def rules(result):
    return {finding.rule_id: finding for finding in result.findings}


def stored(ctx):
    return "".join(path.read_text(encoding="utf-8", errors="replace") for folder in ("evidence", "logs")
                   for path in (ctx.run_dir / folder).glob("*") if path.suffix != ".png")


@pytest.mark.docker
def test_passive_checks_find_the_misconfigurations(running):
    result = dast_passive.run(running)
    found = rules(result)
    assert result.status is StepStatus.FAILED, result.reason
    assert {"missing-csp", "clickjacking", "missing-nosniff", "version-banner", "cors-reflected-credentials",
            "cookie-httponly-session", "cookie-secure-session", "exposed-environment-file", "directory-listing",
            "no-auth-admin-users"} <= set(found)
    assert found["exposed-environment-file"].status == "verified"
    assert found["no-auth-admin-users"].status == "unverified"
    assert any("TLS" in gap for gap in result.coverage_gaps)
    assert FAKE not in stored(running)
    assert "session=[REDACTED]" in (running.run_dir / found["cookie-httponly-session"].evidence[0].artifact).read_text()


@pytest.mark.docker
def test_api_contract_against_the_live_description(running):
    result = api_contract.run(running)
    assert result.status is StepStatus.FAILED, result.reason
    assert result.metrics["openapi"] == "/openapi.json"
    failed = {case.title: case.detail for case in result.cases if case.status == "failed"}
    assert "body[0].id should be integer" in failed["GET /api/items"]
    assert "500" in failed["POST /api/items with malformed JSON"]
    assert "500" in failed["GET /api/items/{item_id} with text for numeric item_id"]
    assert {"schema", "server_error"} <= set(rules(result))


@pytest.mark.docker
def test_browser_checks(running):
    result = ui_browser.run(running)
    assert result.status is StepStatus.FAILED, result.reason
    assert {"script-error", "console-error", "failed-request", "broken-image", "broken-link", "overflow",
            "a11y-html-lang", "a11y-document-title", "a11y-image-alt", "a11y-label", "a11y-heading-order",
            "a11y-color-contrast"} <= set(rules(result))
    assert any("/account/delete" in gap for gap in result.coverage_gaps)
    assert "POST /account/delete" not in p.Sandbox(running.gateway, "environment").logs("app")
    assert any(case.title.startswith("Form /search") and case.status == "passed" for case in result.cases)
    for name in result.artifacts:
        assert (running.run_dir / name).read_bytes().startswith(b"\x89PNG")
    assert result.artifacts


@pytest.mark.docker
def test_zap_baseline(running):
    log = p.Sandbox(running.gateway, "environment")
    before = log.logs("app").count("POST /")
    result = dast_zap.run(running)
    assert log.logs("app").count("POST /") == before, "the spider must not submit forms"
    assert result.status is StepStatus.FAILED, result.reason
    assert "10038" in {rule.partition("-")[0] for rule in rules(result)}, "content security policy rule"
    assert all(finding.url.startswith("http://shrike-app:8000") for finding in result.findings)


@pytest.mark.docker
@pytest.mark.parametrize("step", STEPS)
def test_external_target_needs_approval(make_ctx, step):
    ctx = make_ctx(options={"target_url": "http://localhost:9/"})
    with pytest.raises(ApprovalRequired) as caught:
        step.run(ctx)
    assert caught.value.decision.action == "external_target" and "host.docker.internal:9" in caught.value.summary


def listen(answer):
    """A server on this machine standing in for a user's target. Returns it and the (method, path, host) list it saw."""
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append((self.command, self.path, self.headers.get("Host")))
            location = answer(self.path)
            self.send_response(302 if location else 200)
            self.send_header("Content-Type", "text/html")
            if location:
                self.send_header("Location", location)
            self.end_headers()
            self.wfile.write(b"<html lang='en'><title>t</title><h1>x</h1><a href='/away'>away</a>"
                             b"<form method='post' action='/save'><input name='a'><button>Save</button></form>")

        do_POST = do_PUT = do_PATCH = do_DELETE = do_GET

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, seen


@pytest.mark.docker
@pytest.mark.parametrize("redirecting", ["/away", "/"])
def test_approved_external_target_is_only_read(make_ctx, redirecting):
    """No step may change anything on the user's target, or follow it to a server that was not approved."""
    other, strayed = listen(lambda path: None)
    elsewhere = f"http://host.docker.internal:{other.server_port}/landing"
    server, seen = listen(lambda path: elsewhere if path == redirecting else None)
    config = Config(security=SecurityConfig(pre_approved=[Action.EXTERNAL_TARGET]))
    ctx = make_ctx(config=config, options={"target_url": f"http://localhost:{server.server_port}/"})
    ctx.save("manifest", Manifest(target="t", endpoints=[Endpoint(method="POST", path="/save", file="a.py")]))
    try:
        results = {step: step.run(ctx) for step in STEPS}
        if results[dast_passive].status is StepStatus.BLOCKED:
            pytest.skip("host.docker.internal is not available on this Docker engine")
        assert {method for method, _, _ in seen} == {"GET"}
        assert {host for _, _, host in seen} == {f"localhost:{server.server_port}"}, "the application sees its usual name"
        assert strayed == []
        assert any(str(other.server_port) in gap for gap in results[ui_browser].coverage_gaps)
        assert any("POST /save" in gap for gap in results[api_contract].coverage_gaps)
        if redirecting == "/":
            assert results[dast_zap].status is StepStatus.BLOCKED and "redirects to" in results[dast_zap].reason
            assert results[ui_browser].status is StepStatus.SKIPPED
        else:
            assert results[dast_zap].status is StepStatus.FAILED, results[dast_zap].reason
            assert "page-load" not in rules(results[ui_browser])
    finally:
        for item in (server, other):
            item.shutdown()
            item.server_close()
        cleanup(ctx.gateway)


def requests(ctx):
    log = p.Sandbox(ctx.gateway, "environment").logs("app")
    return re.findall(r"^SEEN (\w+) (\S+) (\S+)$", log, re.MULTILINE)


@pytest.mark.docker
@pytest.mark.parametrize("faulty", [False, True])
def test_steps_work_behind_the_login(tmp_path_factory, monkeypatch, faulty):
    monkeypatch.setenv("SHRIKE_TEST_LOGIN", PASSWORD)
    with provisioned(tmp_path_factory, login_app(faulty), LOGIN_DOCKERFILE, APPROVED_ACCOUNT,
                     endpoints=LOGIN_ENDPOINTS) as ctx:
        browser = ui_browser.run(ctx)
        assert browser.cases[0].status == "passed", browser.cases[0].detail
        assert browser.metrics["signed_in"]
        pages = {case.title for case in browser.cases}
        assert any("/orders" in title for title in pages), pages
        gaps = " ".join(browser.coverage_gaps)
        assert "/orders/3/delete" in gaps and "/logout" in gaps and "action=cancel" in gaps and "/profile" in gaps
        assert ("password" in gaps) is faulty, "a page that shows the password is not photographed"
        assert {path for _, path, _ in requests(ctx)} & {"/logout", "/orders/3/delete", "/orders?action=cancel&id=3"} \
            == set()
        assert ("POST", "/profile") not in {item[:2] for item in requests(ctx)}

        zap = dast_zap.run(ctx)
        assert zap.status is StepStatus.FAILED, zap.reason

        passive = dast_passive.run(ctx)
        cases = {case.title: case.status for case in passive.cases}
        assert cases["Sign in with the test account"] == cases["A wrong password is refused"] == "passed"
        assert cases["/orders works for the signed-in user"] == cases["/orders is refused without signing in"] == "passed"
        expected = "failed" if faulty else "passed"
        assert cases["The session identifier changes at login"] == cases["Logging out ends the session"] == expected
        assert cases["/api/me is refused without signing in"] == expected
        assert ({"session-fixation", "session-survives-logout"} <= set(rules(passive))) is faulty

        api = api_contract.run(ctx)
        assert api.cases[0].status == "passed" and api.metrics["signed_in"], api.cases[0].detail
        me = [case for case in api.cases if case.title.startswith("GET /api/me")]
        assert me and me[0].status == "passed", me

        assert leaks(ctx.store.root) == [], "the password is in a file of the scan"
        assert not list(ctx.run_dir.glob("login/*"))


@pytest.mark.docker
def test_failed_login_is_reported_by_every_step(tmp_path_factory, monkeypatch):
    monkeypatch.setenv("SHRIKE_TEST_LOGIN", PASSWORD + "x")
    with provisioned(tmp_path_factory, login_app(), LOGIN_DOCKERFILE, APPROVED_ACCOUNT, endpoints=LOGIN_ENDPOINTS) as ctx:
        for step in SIGNED_IN:
            result = step.run(ctx)
            assert result.cases[0].status == "failed" and result.status is StepStatus.FAILED, (step, result.cases[0])
            assert any("without signing in" in gap for gap in result.coverage_gaps), step
        assert leaks(ctx.store.root) == []

        # Without an account the login page is noticed, and the setting is explained.
        ctx.config = Config(security=APPROVED_ACCOUNT.security)
        for step in SIGNED_IN:
            assert any("test_account" in gap for gap in step.run(ctx).coverage_gaps), step


@pytest.mark.docker
def test_zap_leaves_out_links_that_change_things(tmp_path_factory):
    source = login_app().replace('\'<a href="/login">Sign in</a>\'', '\'<a href="/logout">a</a><a href="/orders/3/delete">b</a>\'')
    assert source != login_app()
    with provisioned(tmp_path_factory, source, LOGIN_DOCKERFILE, APPROVED, endpoints=LOGIN_ENDPOINTS) as ctx:
        result = dast_zap.run(ctx)
        assert result.status is StepStatus.FAILED, result.reason
        gap = next(gap for gap in result.coverage_gaps if "suggests a change" in gap)
        assert "/logout" in gap and "/orders/3/delete" in gap
        assert not {"/logout", "/orders/3/delete"} & {path for _, path, _ in requests(ctx)}


@pytest.mark.docker
def test_dead_application_is_an_error_not_a_pass(running):
    app = running.app()
    running.save("app_runtime", AppRuntime(network=app.network, base_url="http://shrike-app:9"))
    try:
        for step in STEPS:
            assert step.run(running).status is StepStatus.ERROR, step
    finally:
        running.save("app_runtime", app)
