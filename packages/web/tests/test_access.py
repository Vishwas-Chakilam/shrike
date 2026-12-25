import hashlib
import json
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest
import yaml
from shrike_web import access_control, env_provision
from test_environment import discard

from shrike import target as p
from shrike.config import Config, ConfigError, SecurityConfig, load
from shrike.config import TestAccount as Account
from shrike.contracts import Action, AppRuntime, Endpoint, Finding, Manifest, Severity, StepStatus
from shrike.gateway import ApprovalRequired
from shrike.sidecar import probe
from shrike.steps import discover

FIXTURE = Path(__file__).parent / "fixtures" / "shared-notes"
CLEANAPP = Path(__file__).parents[3] / "tests" / "fixtures" / "cleanapp"
PASSWORDS = {"ann": "An&n " + "note<1>", "ben": "Be&n " + "note<2>"}  # built at runtime
ANN, BEN = (Account(username=name, password=f"${{SHRIKE_TEST_{name.upper()}}}", name=name.title()) for name in PASSWORDS)
APPROVED = SecurityConfig(pre_approved=[Action.BUILD_IMAGE, Action.PULL_IMAGE, Action.PROVIDE_CREDENTIALS])
TWO = Config(test_accounts=[ANN, BEN], security=APPROVED)
ROUTES = [Endpoint(method="GET", path=path, file="app.py", auth_hint=hint) for path, hint in (
    ("/", None), ("/api/status", None), ("/api/notes", "token"), ("/logout", None))]
RECORD = "Account B is refused a record of account A at /api/notes/{note_id}"
SECRET = "$2b$12$" + "abcdefghijklmnopqrstuv0123456789"


def copy(folder, sound=False):
    shutil.copytree(FIXTURE, folder, dirs_exist_ok=True)
    source = (folder / "app.py").read_text(encoding="utf-8")
    for mark, name in (("@HASH_A@", "ann"), ("@HASH_B@", "ben")):
        source = source.replace(mark, hashlib.sha256(PASSWORDS[name].encode()).hexdigest())
    (folder / "app.py").write_text(source.replace("CHECK_OWNER = False", f"CHECK_OWNER = {sound}"), encoding="utf-8")
    return folder


@pytest.fixture
def start(tmp_path):
    """start(command, folder) -> probe.Client for a program that serves HTTP on the port it is given."""
    started = []

    def factory(folder, *command):
        with socket.socket() as free:
            free.bind(("127.0.0.1", 0))
            port = free.getsockname()[1]
        started.append(subprocess.Popen([sys.executable, *command, "127.0.0.1", str(port)], cwd=folder,
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        client = probe.Client(f"http://127.0.0.1:{port}")
        for _ in range(100):
            if client.request("GET", "/")["status"]:
                return client
            time.sleep(0.1)
        raise AssertionError("the application did not start")

    yield factory
    for process in started:
        process.kill()
        process.wait()


@pytest.fixture
def step(make_ctx, monkeypatch):
    """Runs the step with the probe as a function call instead of a container."""
    for name, password in PASSWORDS.items():
        monkeypatch.setenv(f"SHRIKE_TEST_{name.upper()}", password)

    def factory(client, config=TWO, spec=None, endpoints=ROUTES, before=(), **manifest):
        ctx = make_ctx({"openapi.json": json.dumps(spec)} if spec else {}, config=config)
        ctx.save("app_runtime", AppRuntime(network="n", base_url=client.base))
        ctx.save("manifest", Manifest(target=str(ctx.target), app_types=["api"], endpoints=list(endpoints),
                                      openapi_files=["openapi.json"] if spec else [], **manifest))
        if before:
            ctx.store.step_finished(ctx.scan_id, "dast.passive", "security", access_control.StepResult(
                status=StepStatus.FAILED, summary="", findings=list(before)))

        def probed(ctx, agent, name, mode, given, purpose, target, timeout_s, login):
            accounts = json.loads((login.folder / "account.json").read_text(encoding="utf-8")) if login and login.folder \
                else None
            secrets = list(login.secrets) if login else []
            return probe.mask(probe.access(client, given, accounts, secrets), sorted(secrets, key=len, reverse=True))

        monkeypatch.setattr(p, "run_probe", probed)
        return ctx, access_control.run(ctx)

    return factory


def statuses(result):
    return {case.title: case.status.value for case in result.cases}


def leaks(ctx):
    data = b"".join(path.read_bytes() for path in ctx.store.root.rglob("*") if path.is_file())
    return [word for password in PASSWORDS.values() for word in probe.disguises(password) if word.encode() in data]


SPEC = yaml.safe_load((FIXTURE / "openapi.yaml").read_text(encoding="utf-8"))


def without(name):
    """The description without one thing, to see what the step does then."""
    spec = json.loads(json.dumps(SPEC))
    if name == "post":
        del spec["paths"]["/api/notes"]["post"]
    if name == "list":
        del spec["paths"]["/api/notes"]["get"]
    return spec


# --- settings ------------------------------------------------------------------------------------


def write(path, **settings):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(settings), encoding="utf-8")


def test_two_accounts_can_be_set_only_by_the_user(tmp_path, monkeypatch):
    monkeypatch.setenv("SHRIKE_HOME", str(tmp_path / "home"))
    ann, ben = ({"username": item.username, "password": item.password} for item in (ANN, BEN))
    write(tmp_path / "project" / "shrike.yaml", test_accounts=[ann, ben], test_account=ann)
    config, warnings = load(tmp_path / "project")
    assert config.accounts == [] and "test_accounts" in warnings[0]

    for settings in ({"test_accounts": [ann, ben]}, {"test_account": ann, "test_accounts": [ben]}):
        write(tmp_path / "home" / "shrike.yaml", **settings)
        config, _ = load(tmp_path / "project")
        assert [item.username for item in config.accounts] == ["ann", "ben"] and config.test_account.username == "ann"
        assert Config.model_validate_json(config.model_dump_json()).accounts == config.accounts

    for wrong, message in (([ann, ben, ann | {"username": "cat"}], "At most two"), ([ann, ann | {"role": "x"}], "different"),
                           ([ann, ben | {"password": "literal"}], "reference")):
        write(tmp_path / "home" / "shrike.yaml", test_accounts=wrong)
        with pytest.raises(ConfigError, match=message):
            load(tmp_path / "project")


def test_one_question_names_both_accounts(make_ctx):
    ctx = make_ctx(config=TWO.model_copy(update={"security": SecurityConfig()}))
    target = p.Target("http://a:1", "http://a:1/", "http://a:1", "a:1", False)
    with pytest.raises(ApprovalRequired) as caught, p.accounts_for(ctx, "api", "x", target):
        pass
    assert "'ann' and 'ben'" in caught.value.summary


# --- comparing accounts --------------------------------------------------------------------------


@pytest.mark.parametrize("sound", [True, False])
def test_only_the_flawed_application_is_reported(tmp_path, start, step, sound):
    ctx, result = step(start(copy(tmp_path / "notes", sound), "app.py"), spec=SPEC)
    seen = statuses(result)
    assert seen[RECORD] == ("passed" if sound else "failed"), result.cases
    assert seen["GET /api/notes is refused without signing in"] == "passed"
    assert seen["GET /api/notes/{note_id} is refused without signing in"] == "passed"
    assert result.status is (StepStatus.PASSED if sound else StepStatus.FAILED)
    assert result.metrics == {"endpoints": 4, "protected": 2, "accounts": 2, "records": 1}
    assert [item.rule_id for item in result.findings] == ([] if sound else ["other-users-record"])
    table = json.loads((ctx.run_dir / result.artifacts[0]).read_text(encoding="utf-8"))
    assert ["GET /api/notes", "OpenAPI description and source code", "refused", "answers", "answers"] in table["rows"]
    if not sound:
        finding, = result.findings
        assert finding.severity is Severity.HIGH and finding.status == "verified" and finding.cwe == ["CWE-639"]
        text = (ctx.run_dir / finding.evidence[0].artifact).read_text(encoding="utf-8")
        assert text.count("HTTP/1.1 200") == 2 and "HTTP/1.1 201" in text and '"owner": "ann"' in text
    assert leaks(ctx) == [] and any("/logout" in gap for gap in result.coverage_gaps)


@pytest.mark.parametrize("reason", ["roles", "no list"])
def test_a_record_that_may_be_shared_is_not_called_verified(tmp_path, start, step, reason):
    config = TWO.model_copy(update={"test_accounts": [ANN, BEN.model_copy(update={"role": "admin"})]}) \
        if reason == "roles" else TWO
    _, result = step(start(copy(tmp_path / "notes"), "app.py"), config=config,
                     spec=SPEC if reason == "roles" else without("list"),
                     endpoints=ROUTES if reason == "roles" else ROUTES[:2])
    finding, = result.findings
    assert finding.status == "unverified" and finding.confidence == "low" and "Confirm" in finding.status_reason
    assert statuses(result)[RECORD] == "partial"


def edited(tmp_path, *changes):
    folder = copy(tmp_path / "notes")
    source = (folder / "app.py").read_text(encoding="utf-8")
    for old, new in (("secrets.token_hex(8)", "len(NOTES) + 1"), ('NOTES.get(path.rpartition("/")[2])',
                     'NOTES.get(int(path.rpartition("/")[2]))'), *changes):
        assert old in source
        source = source.replace(old, new)
    (folder / "app.py").write_text(source, encoding="utf-8")
    return folder


OWN = 'self.reply(200, [note for note in NOTES.values() if note["owner"] == user])'


@pytest.mark.parametrize(("answer", "severity", "status", "words"), [
    # B's page number 1 is not the record with the identifier 1.
    (OWN.replace("200, [", '200, {"page": 1, "items": [').replace("user])", "user]})"), "high", "verified", "Only account A"),
    (f'self.reply(403, {{}}) if user == "ben" else {OWN}', "medium", "unverified", "does not show whether"),
    ("self.reply(200, list(NOTES.values()))", "low", "unverified", "own list shows it too")])
def test_what_the_lists_say_about_a_record_with_a_small_number(tmp_path, start, step, answer, severity, status, words):
    _, result = step(start(edited(tmp_path, (OWN, answer)), "app.py"), spec=SPEC)
    finding, = result.findings
    assert (finding.severity, finding.status) == (severity, status) and words in finding.impact


def test_without_a_way_to_create_a_record_nothing_is_guessed(tmp_path, start, step):
    _, result = step(start(copy(tmp_path / "notes"), "app.py"), spec=without("post"))
    assert statuses(result)["Account B is refused what belongs to account A"] == "blocked" and not result.findings
    assert any("identifier" in gap and "/api/notes/{note_id}" in gap for gap in result.coverage_gaps)


@pytest.mark.parametrize("accounts", [0, 1])
def test_missing_accounts_are_not_tested_and_named(tmp_path, start, step, accounts):
    config = Config(test_accounts=[ANN][:accounts], security=APPROVED)
    _, result = step(start(copy(tmp_path / "notes"), "app.py"), config=config, spec=SPEC)
    case = next(case for case in result.cases if case.title.startswith("Account B is refused"))
    assert case.status == "skipped" and "test_accounts" in case.detail and result.status is StepStatus.PASSED
    assert statuses(result)["GET /api/notes is refused without signing in"] == "passed"


def test_an_account_that_cannot_sign_in_proves_nothing(tmp_path, start, step, monkeypatch):
    monkeypatch.setitem(PASSWORDS, "ben", "another one")
    client = start(copy(tmp_path / "notes", sound=True), "app.py")
    monkeypatch.setitem(PASSWORDS, "ben", "not this")
    monkeypatch.setenv("SHRIKE_TEST_BEN", "not this")
    _, result = step(client, spec=SPEC)
    seen = statuses(result)
    assert seen["Sign in as account B (Ben)"] == "failed" and RECORD not in seen
    assert seen["Account B is refused what belongs to account A"] == "blocked"


def test_a_refusal_counts_only_if_b_has_a_session():
    """Without a page that tells B from a visitor, a 404 for B says nothing."""
    client = probe.Client("http://127.0.0.1:1")
    check = probe.Access(client, [client.session(), client.session()], {})
    replies = {0: (200, '{"id": "r1"}'), 1: (404, "{}"), 2: (404, "{}")}

    def get(asked, path, name):
        status, text = replies[[*check.users, client].index(asked)]
        return {"status": status, "text": text, "headers": {}, "path": path}

    check.get = get
    record = {"item": "/r/{id}", "id": "r1", "list": None, "collection": "/r", "created": ""}
    assert check.compare(record, proven=False)["outcome"] == "untested"
    assert check.compare(record, proven=True)["outcome"] == "refused"
    replies[2] = replies[1] = replies[0]
    assert check.compare(record, proven=True)["outcome"] == "public"


# --- signed out, and what responses contain ------------------------------------------------------


@pytest.fixture
def serve(tmp_path, start):
    """serve({path: (status, headers, body)}) -> client. "*" answers every other path, "POST /x" a POST."""
    server = tmp_path / "server.py"
    server.write_text("""
import json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer
ROUTES = json.load(open("routes.json"))
class Handler(BaseHTTPRequestHandler):
    def answer(self, key):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        status, headers, body = ROUTES.get(key) or ROUTES.get("*") or [404, {}, "missing"]
        self.send_response(status)
        for item in headers.items():
            self.send_header(*item)
        self.end_headers()
        self.wfile.write(body.encode())
    def do_GET(self):
        self.answer(self.path)
    def do_POST(self):
        self.answer("POST " + self.path)
HTTPServer((sys.argv[1], int(sys.argv[2])), Handler).serve_forever()
""", encoding="utf-8")

    def factory(routes):
        (tmp_path / "routes.json").write_text(json.dumps({"/": (200, {}, "home")} | routes), encoding="utf-8")
        return start(tmp_path, "server.py")
    return factory


JSON = {"Content-Type": "application/json"}
NOBODY = Config(security=APPROVED)


def guarded(*paths, hint="login_required"):
    return [Endpoint(method="GET", path=path, file="app.py", auth_hint=hint) for path in paths]


def test_signed_out_access_is_judged_with_care(serve, step):
    client = serve({"/open": (200, JSON, "[1]"), "/shut": (302, {"Location": "/login"}, ""), "/gone": (404, {}, ""),
                    "/slash": (307, {"Location": "/slash/"}, ""), "/slash/": (401, {}, "")})
    _, result = step(client, NOBODY, endpoints=guarded("/open", "/shut", "/gone", "/slash", "/item/<int:id>")
                     + guarded("/news", hint="optional"))
    seen = {title.split()[1]: status for title, status in statuses(result).items() if title.startswith("GET")}
    assert seen == {"/open": "failed", "/shut": "passed", "/gone": "blocked", "/slash": "passed"}
    assert [(item.rule_id, item.url.removeprefix(client.base)) for item in result.findings] == [("signed-out-access", "/open")]


def test_a_defect_that_an_earlier_step_reported_is_not_reported_twice(serve, step):
    client = serve({"/open": (200, JSON, "[1]")})
    before = Finding(fingerprint="f", category="DAST", title="t", severity=Severity.HIGH, scanner="shrike-http",
                     cwe=["CWE-306"], url=f"{client.base}/open")
    _, result = step(client, NOBODY, endpoints=guarded("/open"), before=[before])
    assert result.status is StepStatus.FAILED and not result.findings
    assert any(case.status == "failed" and "Reported as SHRIKE-001" in case.detail for case in result.cases)


def test_single_page_app_and_optional_sign_in_are_not_findings(serve, step):
    client = serve({"/": (200, {}, "<app>"), "*": (200, {}, "<app>"), "/feed": (200, JSON, "[]")})
    spec = {"openapi": "3.0.0", "paths": {"/feed": {"get": {"security": [{}, {"token": []}], "responses": {}}}}}
    _, result = step(client, NOBODY, spec=spec, endpoints=guarded("/dashboard"))
    assert not result.findings and statuses(result)["GET /dashboard is refused without signing in"] == "blocked"


def test_nothing_judged_is_not_a_pass(serve, step):
    _, result = step(serve({}), NOBODY, endpoints=[])
    assert result.status is StepStatus.SKIPPED
    _, result = step(serve({}), NOBODY, endpoints=guarded("/x"))
    assert result.status is StepStatus.BLOCKED and "test_accounts" in result.reason


def test_secret_fields():
    found = probe.secret_fields([{"name": "x", "password_hash": SECRET, "apiKey": "k" * 12 + "42", "password": "a" * 32,
                                  "etag": "d" * 32, "tokenCount": 7, "secret": "******123456", "nested": {"pwd": "abc123"}}])
    assert found == {"[].password_hash": "password hash", "[].apiKey": "secret", "[].password": "password hash",
                     "[].nested.pwd": "password"}
    assert probe.secret_fields({"password": "Your password", "apiKey": "abcdefgh1234", "secret": None,
                                "hasPassword": True, "password_hint": "8 characters"}) == {}


def test_secrets_in_a_list_are_reported_without_their_value(serve, step):
    body = json.dumps([{"name": "x", "password_hash": SECRET}])
    ctx, result = step(serve({"/api/users": (200, JSON, body)}), NOBODY, endpoints=guarded("/api/users", hint=None))
    finding, = result.findings
    assert finding.rule_id == "secret-in-response" and "[].password_hash" in finding.title
    assert not any(SECRET.encode() in path.read_bytes() for path in ctx.store.root.rglob("*") if path.is_file())
    assert any("rate limit" in gap for gap in result.coverage_gaps)
    _, result = step(serve({"/api/users": (200, JSON | {"X-RateLimit-Limit": "9"}, "[]")}), NOBODY,
                     endpoints=guarded("/api/users", hint=None))
    assert not result.findings and not any("rate limit" in gap for gap in result.coverage_gaps)


SCHEMA = {"queryType": {"name": "Query"}, "types": [
    {"name": "Query", "fields": [
        {"name": "book", "args": [{"type": {"kind": "NON_NULL"}, "defaultValue": None}], "type": {"kind": "SCALAR"}},
        {"name": "books", "args": [], "type": {"kind": "LIST", "ofType": {"kind": "OBJECT", "name": "Book"}}},
        {"name": "sendMail", "args": [], "type": {"kind": "SCALAR"}},
        {"name": "node", "args": [], "type": {"kind": "UNION", "name": "Node"}}]},
    {"name": "Book", "fields": [{"name": "title", "args": [], "type": {"kind": "SCALAR"}},
                                {"name": "author", "args": [], "type": {"kind": "OBJECT", "name": "Author"}}]}]}


def test_a_valid_graphql_query_works(tmp_path, start, step):
    assert probe.SCHEMA_QUERY.count("{") == probe.SCHEMA_QUERY.count("}")
    (tmp_path / "graph.py").write_text(f"""
import json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer
SCHEMA = json.loads({json.dumps(SCHEMA)!r})
class Handler(BaseHTTPRequestHandler):
    def reply(self, data):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(data).encode())
    def do_GET(self):
        self.reply({{}})
    def do_POST(self):
        query = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["query"]
        self.reply({{"data": {{"__schema": SCHEMA}}}} if "__schema" in query else
                   {{"data": {{"books": [{{"title": "x"}}]}}}} if query == "{{books{{title}}}}" else {{"errors": [{{"message": "no"}}]}})
HTTPServer((sys.argv[1], int(sys.argv[2])), Handler).serve_forever()
""", encoding="utf-8")
    _, result = step(start(tmp_path, "graph.py"), NOBODY, endpoints=[Endpoint(method="POST", path="/graphql", file="a.js")])
    seen = statuses(result)
    assert seen["GraphQL query {books{title}} works"] == "passed"
    assert seen["GraphQL query {node{__typename}} works"] == "partial" and not result.findings


def test_graphql_queries_come_from_the_schema_and_errors_are_read(serve, step):
    assert probe.graphql_queries(SCHEMA) == ["{books{title}}", "{node{__typename}}"]
    trace = json.dumps({"errors": [{"message": "no", "extensions": {"stacktrace": ["Error: no", "at x"]}}]})
    for body, rules in ((trace, ["graphql-stack-trace"]), ('{"errors": [{"message": "no", "traceId": "a1"}]}', [])):
        _, result = step(serve({"POST /graphql": (400, JSON, body)}), NOBODY,
                           endpoints=[Endpoint(method="POST", path="/graphql", file="a.js")])
        assert [item.rule_id for item in result.findings] == rules
        assert any("does not describe its schema" in gap for gap in result.coverage_gaps)


# --- with Docker ---------------------------------------------------------------------------------


@pytest.mark.docker
@pytest.mark.parametrize("project", ["shared-notes", "cleanapp"])
def test_in_the_sandbox(tmp_path, make_ctx, monkeypatch, project):
    for name, password in PASSWORDS.items():
        monkeypatch.setenv(f"SHRIKE_TEST_{name.upper()}", password)
    clean = project == "cleanapp"
    folder = tmp_path / "project"
    if clean:
        shutil.copytree(CLEANAPP, folder, ignore=shutil.ignore_patterns("__pycache__"))
    else:
        copy(folder)
    ctx = make_ctx(config=NOBODY if clean else TWO, target=folder)
    try:
        assert discover.run(ctx).status is StepStatus.COMPLETED
        assert env_provision.run(ctx).status is StepStatus.COMPLETED
        result = access_control.run(ctx)
        assert [item.rule_id for item in result.findings] == ([] if clean else ["other-users-record"]), result.reason
        assert result.status is (StepStatus.PASSED if clean else StepStatus.FAILED), result.reason
        assert leaks(ctx) == [] and not list(ctx.run_dir.glob("login/*"))
    finally:
        discard(ctx)
