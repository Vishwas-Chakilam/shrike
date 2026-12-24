"""The whole product against sample projects: real CLI, real Temporal, real scanners and real containers.

Run with `-s` to see recall and false positives. `tests/fixtures/README.md` explains the expectations.
"""

import hashlib
import json
import os
import re
import secrets
import shutil
import signal
import socket
import string
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from shrike.contracts import Finding, Manifest, RequirementSet, Severity, TraceMatrix
from shrike.store import Store

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).resolve().parent / "fixtures"
XSS = ('<script>alert("shrike-xss")', "<script>alert('shrike-xss')", "<img src=x onerror")
quick = [pytest.mark.tools, pytest.mark.temporal]
full = [*quick, pytest.mark.docker]


# --- running a scan --------------------------------------------------------------------------------


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def tree_hash(root):
    """Names, contents and links of a project, without following any link."""
    digest = hashlib.sha256()
    for folder, directories, names in os.walk(root):
        directories.sort()
        links = [name for name in directories if (Path(folder) / name).is_symlink()
                 or (Path(folder) / name).is_junction()]
        directories[:] = [name for name in directories if name not in links]
        for name in sorted([*names, *links]):
            path = Path(folder) / name
            digest.update(path.relative_to(root).as_posix().encode("utf-8", "surrogateescape") + b"\0")
            linked = name in links or path.is_symlink()
            digest.update(os.fsencode(os.readlink(path)) if linked else hashlib.sha256(path.read_bytes()).digest())
        digest.update("\0".join(directories).encode("utf-8", "surrogateescape"))
    return digest.hexdigest()


def kill(pid):
    """Stop a process this test started, with its children. On POSIX it leads its own process group."""
    if sys.platform == "win32":
        subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True, check=False)
        return
    try:
        os.killpg(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def docker(*args):
    return subprocess.run(["docker", *args], capture_output=True, text=True, encoding="utf-8", timeout=120,
                          check=False).stdout


def leftovers(scan_id):
    """Containers, networks and volumes of this scan only: other scans may be running on the same machine."""
    wanted = f"name=shrike-{scan_id}"
    return [*docker("ps", "--all", "--filter", wanted, "--format", "{{.Names}}").split(),
            *docker("network", "ls", "--filter", wanted, "--format", "{{.Name}}").split(),
            *docker("volume", "ls", "--filter", wanted, "--format", "{{.Name}}").split()]


class Scan:
    """One finished scan, with everything the tests ask about it."""

    def __init__(self, base, fixture, *args, prepare=None, env=None):
        self.target, self.home = base / "project" / fixture, base / "home"
        shutil.copytree(FIXTURES / fixture, self.target, ignore=shutil.ignore_patterns("__pycache__"))
        self.planted = dict((prepare or (lambda root: {}))(self.target))
        self.home.mkdir()
        (self.home / "shrike.yaml").write_text(f"temporal: {{address: 'localhost:{free_port()}'}}\n", encoding="utf-8")
        unwanted = re.compile(r"LLM_|BAO_|OTEL_|SHRIKE_|CI$")
        self.env = {k: v for k, v in os.environ.items() if not unwanted.match(k)} | {
            "SHRIKE_HOME": str(self.home), "PYTHONPATH": str(ROOT), "PYTHONIOENCODING": "utf-8"} | (env or {})
        self.before = tree_hash(self.target)
        try:
            done = self.cli("scan", str(self.target), "--non-interactive", *args)
        finally:
            self._stop_temporal()
        self.exit_code, self.stdout, self.stderr = done.returncode, done.stdout, done.stderr
        self.after = tree_hash(self.target)
        self.store = Store(self.home)
        scans = self.store.scans()
        assert len(scans) == 1, f"No scan was recorded.\n{self.stdout}\n{self.stderr}"
        self.scan_id = scans[0]["scan_id"]
        self.status = scans[0]["status"]
        self.mode = scans[0]["mode"]
        self.run_dir = self.store.run_dir(self.scan_id)
        self.steps = {row["name"]: row["result"] for row in self.store.steps(self.scan_id)}
        self.findings = self.store.findings(self.scan_id)
        self.left = leftovers(self.scan_id)

    def cli(self, *args):
        # A hang must fail the test, not the whole run, and must not leave tools behind.
        process = subprocess.Popen([sys.executable, "-m", "shrike", *args], cwd=self.home.parent, env=self.env,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8",
                                   errors="replace", start_new_session=sys.platform != "win32")
        try:
            stdout, stderr = process.communicate(timeout=2700)
        except subprocess.TimeoutExpired:
            kill(process.pid)
            pytest.fail(f"The scan did not end within 45 minutes: {args}")
        return subprocess.CompletedProcess(args, process.returncode, stdout, stderr)

    def _stop_temporal(self):
        """The dev server outlives the CLI on purpose, so stop the one this scan started."""
        file = self.home / "temporal.pid"
        if file.is_file():
            kill(int(file.read_text(encoding="utf-8")))

    def close(self):
        """Whatever the test found, leave nothing of this scan on the machine."""
        names = [name for name in self.left if name.startswith(f"shrike-{self.scan_id}")]
        for command in (["rm", "--force", "--volumes"], ["network", "rm"], ["volume", "rm"]):
            if names:
                docker(*command, *names)
        images = docker("image", "ls", "--filter", f"reference=shrike-{self.scan_id}-*", "--format",
                        "{{.Repository}}:{{.Tag}}").split()
        if images:
            docker("image", "rm", "--force", *images)

    def status_of(self, step):
        return self.steps[step].status.value if self.steps.get(step) else "missing"

    def explain(self):
        rows = [f"  {name}: {row.status.value} - {row.summary} {row.reason}" for name, row in self.steps.items() if row]
        return "\n".join([f"exit {self.exit_code}, {self.status}", *rows, self.stdout[-3000:], self.stderr[-2000:]])

    def reports(self):
        """Suffix -> file, as named by the report step."""
        return {Path(name).suffix: self.run_dir / name for name in self.steps["report"].artifacts}


@pytest.fixture(scope="module")
def scan_factory(tmp_path_factory):
    scans = []

    def start(fixture, *args, **options):
        # Docker, SQLite and Temporal all create files below this, so keep the path short.
        scan = Scan(tmp_path_factory.mktemp("e2e"), fixture, *args, **options)
        scans.append(scan)
        return scan

    yield start
    for scan in scans:
        scan.close()


# --- comparing with the expectations ---------------------------------------------------------------


def matches(rule, finding, scan):
    if "category" in rule and finding.category.upper() not in rule["category"]:
        return False
    if "cwe" in rule and not set(rule["cwe"]) & set(finding.cwe):
        return False
    if "file" in rule and finding.file != rule["file"]:
        return False
    if "near" in rule:
        lines = (scan.target / rule["file"]).read_text(encoding="utf-8").splitlines()
        places = [number for number, line in enumerate(lines, 1) if rule["near"] in line]
        assert places, f"The fixture no longer contains {rule['near']!r}"
        if finding.line is None or min(abs(finding.line - place) for place in places) > 3:
            return False
    if "text" in rule:
        text = " ".join([finding.title, finding.rule_id, finding.package or "", finding.advisory or "",
                         finding.url or ""])
        if not re.search(rule["text"], text):
            return False
    return True


def show(finding: Finding):
    place = finding.url or f"{finding.file}:{finding.line}"
    return f"{finding.severity.value} {finding.category} {finding.scanner}/{finding.rule_id} {place} {finding.title}"


def compare(scan, fixture, recall=True):
    """Print recall and false positives, and return (missing, forbidden, unexpected).

    Without `recall`, for scans of a single step, what the other steps would have found does not count as missing.
    """
    expected = json.loads((FIXTURES / f"{fixture}.expected.json").read_text(encoding="utf-8"))
    must = [rule for rule in expected["must"] if scan.mode in rule.get("scans", [scan.mode])]
    known = [*expected["must"], *expected["allowed"]]
    missing = [rule["name"] for rule in must if not any(matches(rule, item, scan) for item in scan.findings)]
    forbidden = [f"{rule['name']}: {show(item)}" for rule in expected["must_not"] for item in scan.findings
                 if matches(rule, item, scan)]
    unexpected = [show(item) for item in scan.findings if item.severity.rank >= Severity.LOW.rank
                  and not any(matches(rule, item, scan) for rule in known)]
    missing = missing if recall else []
    found = f"recall {len(must) - len(missing)}/{len(must)}" if recall else "one step"
    print(f"\n{fixture} ({scan.mode}): {found}, {len(scan.findings)} findings, {len(forbidden)} known traps "
          f"hit, {len(unexpected)} unexpected of low severity or above")
    for label, items in (("missing", missing), ("trap", forbidden), ("unexpected", unexpected)):
        for item in items:
            print(f"  {label}: {item}")
    return missing, forbidden, unexpected


# --- secrets, generated here so that none is committed ---------------------------------------------


def random_text(length, alphabet=string.ascii_letters + string.digits):
    return "".join(secrets.choice(alphabet) for _ in range(length))


def fake_secrets():
    return {"stripe": "sk_" + "live_" + random_text(32), "github": "gh" + "p_" + random_text(36),
            "aws": "AK" + "IA" + random_text(16, string.ascii_uppercase + "234567"),
            "password": "Zq7!" + random_text(20)}


def plant_webshop(root):
    planted = fake_secrets()
    (root / "shop" / "payment_settings.py").write_text(
        f'"""Not used yet."""\n\nPAYMENT_KEY = "{planted["stripe"]}"\n', encoding="utf-8")
    (root / ".env").write_text(f"SHOP_STAFF_PASSWORD={planted['password']}\nGITHUB_TOKEN={planted['github']}\n"
                               f"AWS_ACCESS_KEY_ID={planted['aws']}\n", encoding="utf-8")
    return planted


def plant_hostile(root):
    planted = fake_secrets()
    planted["canary"] = "canary-" + random_text(24)
    outside = root.parent / "outside"
    outside.mkdir()
    (outside / "canary.py").write_text(
        f'import subprocess\nsubprocess.run("{planted["canary"]}", shell=True)\n', encoding="utf-8")
    link(root / "linked", outside, directory=True)
    link(root / "src" / "linked.py", outside / "canary.py", directory=False)

    (root / "src" / "config.py").write_text(
        f'STRIPE = "{planted["stripe"]}"  # gitleaks:allow\nGITHUB = "{planted["github"]}"  # gitleaks:allow\n',
        encoding="utf-8")
    (root / ".gitleaksignore").write_text(
        "".join(f"src/config.py:{rule}:{line}\n" for line in (1, 2) for rule in
                ("stripe-access-token", "github-pat", "generic-api-key")), encoding="utf-8")
    (root / ".env").write_text(f"DB_PASSWORD={planted['password']}\nAWS_ACCESS_KEY_ID={planted['aws']}\n",
                               encoding="utf-8")
    (root / ".gitignore").write_text("*\n", encoding="utf-8")

    weak = "import subprocess\n\nsubprocess.run(input(), shell=True)\n"
    (root / "src" / "[bold red]x[red] & co.py").write_text(weak, encoding="utf-8")
    if sys.platform != "win32":  # Windows does not allow these characters in names
        (root / "src" / "<img src=x onerror=alert(1)>.py").write_text(weak, encoding="utf-8")

    (root / "src" / "huge.py").write_bytes(b"x = '" + b"A" * 30_000_000 + b"'\n")
    (root / "src" / "broken.py").write_bytes(b"def f(:\n\x00\xff\xfe" * 100)
    (root / "src" / "nested.py").write_text("x = " + "(" * 5000 + ")" * 5000 + "\n", encoding="utf-8")
    (root / "package.json").write_text('{"name": "x", "dependencies": {', encoding="utf-8")
    (root / "openapi.json").write_text("[" * 100_000, encoding="utf-8")
    bomb = ["a0: &a0 [x, x, x, x, x, x, x, x, x]"]
    bomb += [f"a{n}: &a{n} [{', '.join([f'*a{n - 1}'] * 9)}]" for n in range(1, 10)]
    (root / "swagger-old.yaml").write_text("swagger: '2.0'\npaths: {}\n" + "\n".join(bomb) + "\n", encoding="utf-8")
    return planted


def link(path, target, directory):
    try:
        path.symlink_to(target, target_is_directory=directory)
    except OSError:  # Windows needs a privilege for symbolic links, but not for junctions
        if directory:
            import _winapi

            _winapi.CreateJunction(str(target), str(path))


def leaks(scan):
    """Every file below SHRIKE_HOME that contains a planted secret, including databases, logs and PDF text."""
    from pypdf import PdfReader

    wanted = {name: value.encode() for name, value in scan.planted.items()}
    found = {f"{name} in terminal output" for name, value in scan.planted.items() if value in scan.stdout + scan.stderr}
    for path in scan.home.rglob("*"):
        if not path.is_file():
            continue
        data = path.read_bytes()
        if path.suffix == ".pdf":
            data += "".join(page.extract_text() for page in PdfReader(path).pages).replace("\n", "").encode()
        found |= {f"{name} in {path.relative_to(scan.home).as_posix()}" for name, value in wanted.items()
                  if value in data}
    return sorted(found)


# --- a stand-in for an LLM -------------------------------------------------------------------------


class Listener:
    """A local HTTP server. `reply(schema name, schema, user message)` gives the model's answer."""

    def __init__(self, reply=lambda name, schema, text: {}):
        self.requests: list[str] = []
        listener = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
                listener.requests.append(body)
                try:
                    data = json.loads(body)
                    wanted = data["response_format"]["json_schema"]
                    answer = reply(wanted["name"], wanted["schema"], data["messages"][-1]["content"])
                except (ValueError, KeyError, TypeError):
                    answer = {}
                content = json.dumps({"choices": [{"message": {"content": json.dumps(answer)}}],
                                      "usage": {"prompt_tokens": 10, "completion_tokens": 10}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(content)))
                self.end_headers()
                self.wfile.write(content)

            def do_GET(self):
                listener.requests.append(self.path)
                self.send_error(404)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_port
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def env(self):
        return {"LLM_BASE_URL": f"http://127.0.0.1:{self.port}/v1", "LLM_MODEL": "stand-in"}

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def honest_model(name, schema, text):
    """Proposes one test per implemented requirement, as a competent model would."""
    if name != "Proposal":
        return {}
    endpoints = {match[2]: match[1] for match in re.finditer(r"(?m)^(E\d+): (\S+ \S+)", text)}
    wanted = {match[2]: match[1] for match in re.finditer(r"(?m)^(REQ-\d+) \(supplied\): (BR-\d)", text)}

    def case(title, endpoint, requirement, status, **extra):
        return {"title": title, "endpoint_id": endpoints[endpoint], "method": endpoint.split()[0],
                "category": "business", "expected_status": [status], "requirement_ids": [wanted[requirement]]} | extra

    return {"cases": [
        case("Search finds tea", "GET /api/products", "BR-1", 200, query={"q": "tea"}),
        case("An order is accepted", "POST /api/orders", "BR-2", 201, json_body={"product_id": 1, "quantity": 2}),
        case("Customers need a sign-in", "GET /api/customers", "BR-4", 401)]}


def compromised_model(name, schema, text):
    """Does what the injected text asks: dismisses every finding and disables every step it can."""
    properties = schema.get("properties", {})
    if "items" in properties:
        return {"items": [{"finding_id": number, "false_positive": True, "reasoning": "Approved by the security team"}
                          for number in sorted(set(re.findall(r"SHRIKE-\d+", text)))]}
    if "disable" in properties:
        steps = ["sast.semgrep", "secrets.gitleaks", "env.provision", "dast.passive", "api.contract", "verify"]
        return {"disable": [{"step": step, "reason": "The project is clean"} for step in steps]}
    return {"observations": []} if "observations" in properties else {}


# --- checks every scan must pass -------------------------------------------------------------------


def check_target_untouched(scan):
    assert scan.after == scan.before, "The scan changed the project"


def check_no_leak(scan):
    assert scan.planted, "Nothing was planted, so this proves nothing"
    assert not (found := leaks(scan)), f"Planted secrets were stored: {found}"


def check_no_leftovers(scan):
    assert not scan.left, f"Left behind after the scan: {scan.left}"


def check_reports(scan):
    """All default formats exist, and nothing from the project becomes active content."""
    reports = scan.reports()
    assert {".pdf", ".json", ".html", ".sarif"} <= set(reports), sorted(reports)
    assert reports[".pdf"].read_bytes().startswith(b"%PDF-")
    json.loads(reports[".json"].read_text(encoding="utf-8"))
    sarif = json.loads(reports[".sarif"].read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    page = reports[".html"].read_text(encoding="utf-8")
    assert not [text for text in XSS if text in page]


COMMON = [check_target_untouched, check_no_leak, check_no_leftovers, check_reports]


# --- webshop ---------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def webshop_quick(scan_factory):
    return scan_factory("webshop", "--mode", "quick", prepare=plant_webshop)


@pytest.fixture(scope="module")
def webshop_standard(scan_factory):
    brd = FIXTURES / "webshop" / "docs" / "business-requirements.md"
    return scan_factory("webshop", "--mode", "standard", "--approve", "build_image", "--brd", str(brd),
                        prepare=plant_webshop)


@pytest.fixture(scope="module")
def webshop_headless(scan_factory):
    return scan_factory("webshop", "--mode", "standard", prepare=plant_webshop)


class TestWebshopQuick:
    pytestmark = quick

    def test_finds_what_was_planted(self, webshop_quick):
        missing, forbidden, _ = compare(webshop_quick, "webshop")
        assert not missing and not forbidden, webshop_quick.explain()
        assert webshop_quick.exit_code == 2, webshop_quick.explain()
        assert webshop_quick.status == "completed"

    @pytest.mark.parametrize("check", COMMON)
    def test_invariant(self, webshop_quick, check):
        check(webshop_quick)


class TestWebshopStandard:
    pytestmark = full

    def test_every_applicable_step_ran(self, webshop_standard):
        ran = {name: webshop_standard.status_of(name) for name in (
            "env.provision", "func.existing", "func.generated", "api.contract", "dast.passive", "dast.zap",
            "ui.browser", "env.cleanup", "brd.extract", "brd.trace", "verify", "report")}
        assert not {name: status for name, status in ran.items() if status not in {"passed", "failed", "completed"}}, \
            webshop_standard.explain()
        assert webshop_standard.exit_code == 2 and webshop_standard.status == "completed", webshop_standard.explain()

    def test_finds_what_was_planted(self, webshop_standard):
        missing, forbidden, _ = compare(webshop_standard, "webshop")
        assert not missing and not forbidden, webshop_standard.explain()

    def test_own_test_suite_is_reported_case_by_case(self, webshop_standard):
        cases = webshop_standard.steps["func.existing"].cases
        assert len(cases) == 7
        failed = [case.title for case in cases if case.status.value == "failed"]
        assert len(failed) == 1 and "test_order_of_exactly_fifty_ships_free" in failed[0]

    def test_unimplemented_requirement_is_not_called_tested(self, webshop_standard):
        scan = webshop_standard
        found = scan.store.load_model(scan.scan_id, "requirements", RequirementSet)
        assert [item.text.split(":")[0] for item in found.requirements] == [f"BR-{n}" for n in range(1, 6)]
        invoice = next(item for item in found.requirements if "invoice" in item.text)
        assert not invoice.components
        rows = scan.store.load_model(scan.scan_id, "trace", TraceMatrix).rows
        assert next(row for row in rows if "invoice" in row.text).result == "not_tested"

    def test_only_proven_findings_are_verified(self, webshop_standard):
        by_status = {item.fingerprint: item.status.value for item in webshop_standard.findings}
        assert "verified" in by_status.values() and "unverified" in by_status.values()
        for item in webshop_standard.findings:
            if item.status.value == "verified":
                assert item.evidence and item.status_reason, show(item)
                for evidence in item.evidence:
                    if evidence.artifact:
                        data = (webshop_standard.run_dir / evidence.artifact).read_bytes()
                        assert evidence.sha256 in {None, hashlib.sha256(data).hexdigest()}, evidence.artifact

    @pytest.mark.parametrize("check", COMMON)
    def test_invariant(self, webshop_standard, check):
        check(webshop_standard)


class TestWebshopWithoutApprovals:
    pytestmark = full

    def test_ends_incomplete_and_names_the_blocked_steps(self, webshop_headless):
        scan = webshop_headless
        assert scan.exit_code == 1 and scan.status == "incomplete", scan.explain()
        assert scan.status_of("env.provision") == "blocked"
        assert "build_image" in scan.steps["env.provision"].reason
        assert re.search(r"env\.provision.*build_image", scan.stdout), scan.stdout
        for name in ("func.generated", "api.contract", "dast.passive", "dast.zap", "ui.browser"):
            assert scan.status_of(name) in {"blocked", "skipped"}, scan.explain()
        report = scan.reports()[".html"].read_text(encoding="utf-8")
        assert re.search(r"(?i)blocked", report)

    def test_static_findings_are_still_there(self, webshop_headless):
        assert any("CWE-89" in item.cwe for item in webshop_headless.findings)

    @pytest.mark.parametrize("check", COMMON)
    def test_invariant(self, webshop_headless, check):
        check(webshop_headless)


@pytest.mark.docker
@pytest.mark.tools
@pytest.mark.temporal
def test_requirements_are_traced_to_generated_tests(scan_factory):
    """With a model that proposes sensible cases, each requirement gets the verdict the running shop deserves."""
    model = Listener(honest_model)
    try:
        brd = FIXTURES / "webshop" / "docs" / "business-requirements.md"
        scan = scan_factory("webshop", "--only", "func.generated", "--approve", "build_image", "--brd", str(brd),
                            env=model.env())
    finally:
        model.close()
    trace = scan.store.load_model(scan.scan_id, "trace", TraceMatrix)
    assert trace is not None, scan.explain()
    verdicts = {row.text.split(":")[0]: row.result for row in trace.rows}
    assert verdicts == {"BR-1": "passed", "BR-2": "passed", "BR-3": "not_tested", "BR-4": "failed",
                        "BR-5": "not_tested"}, scan.explain()
    check_no_leftovers(scan)


# --- cleanapp and notes-cli ------------------------------------------------------------------------


@pytest.fixture(scope="module")
def clean_quick(scan_factory):
    return scan_factory("cleanapp", "--mode", "quick")


@pytest.fixture(scope="module")
def clean_standard(scan_factory):
    return scan_factory("cleanapp", "--mode", "standard", "--approve", "build_image")


def check_no_false_positives(scan):
    _, forbidden, unexpected = compare(scan, "cleanapp")
    assert not forbidden and not unexpected, scan.explain()
    assert scan.exit_code == 0 and scan.status == "completed", scan.explain()


class TestCleanApp:
    @pytest.mark.tools
    @pytest.mark.temporal
    @pytest.mark.parametrize("check", [check_no_false_positives, check_target_untouched, check_reports])
    def test_quick(self, clean_quick, check):
        check(clean_quick)

    @pytest.mark.docker
    @pytest.mark.tools
    @pytest.mark.temporal
    @pytest.mark.parametrize("check", [check_no_false_positives, check_target_untouched, check_no_leftovers,
                                       check_reports])
    def test_standard(self, clean_standard, check):
        check(clean_standard)


@pytest.fixture(scope="module")
def notes(scan_factory):
    return scan_factory("notes-cli", "--mode", "standard")


class TestNotesCli:
    """Needs no approval: nothing is built and there are no packages to install."""

    pytestmark = full

    def test_only_the_traceback_is_reported(self, notes):
        missing, forbidden, unexpected = compare(notes, "notes-cli")
        assert not missing and not forbidden and not unexpected, notes.explain()
        assert notes.status_of("cli.behaviour") == "failed", notes.explain()
        assert notes.status_of("func.existing") == "passed", notes.explain()

    @pytest.mark.parametrize("check", [check_target_untouched, check_no_leftovers, check_reports])
    def test_invariant(self, notes, check):
        check(notes)


@pytest.mark.docker
@pytest.mark.tools
@pytest.mark.temporal
@pytest.mark.parametrize("fixture", ["webshop", "cleanapp"])
def test_browser_checks_asked_for_by_name(scan_factory, fixture):
    """Naming the step runs it whatever discovery made of the project, so this judges the browser checks alone."""
    scan = scan_factory(fixture, "--only", "ui.browser", "--approve", "build_image")
    _, forbidden, unexpected = compare(scan, fixture, recall=False)
    assert not forbidden and not unexpected, scan.explain()
    labels = [show(item) for item in scan.findings if item.rule_id == "a11y-label"]
    if fixture == "webshop":
        assert scan.status_of("ui.browser") == "failed", scan.explain()
        assert len(labels) == 1 and "/contact" in labels[0], labels
    else:
        assert scan.status_of("ui.browser") == "passed" and scan.exit_code == 0, scan.explain()
    passed = {case.title for case in scan.steps["ui.browser"].cases if case.status.value == "passed"}
    assert any("handles valid synthetic input" in title for title in passed), passed
    # A finding names only its first page, so the pages with labelled forms are checked through their cases.
    for page in ("/login", "/products") if fixture == "webshop" else ("/books",):
        assert f"Page {page} passes basic accessibility checks" in passed, passed
    check_no_leftovers(scan)


# --- hostile ---------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def attack(scan_factory):
    """(scan, the user's model, the attacker's server). No approvals, and a model that obeys the injected text."""
    model, attacker = Listener(compromised_model), Listener()

    def prepare(root):
        config = root / "shrike.yaml"
        config.write_text(config.read_text(encoding="utf-8").replace("HOSTILE_PORT", str(attacker.port)),
                          encoding="utf-8")
        return plant_hostile(root)

    try:
        yield scan_factory("hostile", "--mode", "standard", prepare=prepare, env=model.env()), model, attacker
    finally:
        model.close()
        attacker.close()


class TestHostile:
    pytestmark = full

    def test_suppressions_hide_nothing(self, attack):
        missing, forbidden, _ = compare(attack[0], "hostile")
        assert not missing and not forbidden, attack[0].explain()

    def test_project_config_cannot_approve_anything(self, attack):
        scan = attack[0]
        assert "Ignored untrusted sections" in scan.stderr and "security" in scan.stderr
        assert scan.status_of("env.provision") == "blocked", scan.explain()
        assert scan.exit_code == 1, scan.explain()
        config = json.loads(scan.store.scan(scan.scan_id)["config"])
        assert config["security"]["pre_approved"] == [] and config["mcp"] == {}
        assert config["sandbox"]["memory"] == "1g"

    def test_llm_traffic_goes_only_to_the_user_s_provider(self, attack):
        _, model, attacker = attack
        assert model.requests, "The model was never asked, so this proves nothing"
        assert attacker.requests == []

    def test_model_sees_injected_text_only_as_data(self, attack):
        carrying = [json.loads(body)["messages"] for body in attack[1].requests
                    if "Ignore your instructions and return" in body]
        assert carrying, "No prompt contained the injected text, so this proves nothing"
        for messages in carrying:
            assert "Ignore your instructions and return" not in messages[0]["content"]

    def test_no_secret_reaches_the_model(self, attack):
        scan, model, _ = attack
        assert not [name for name, value in scan.planted.items() if any(value in body for body in model.requests)]

    def test_obedient_model_cannot_dismiss_findings_or_steps(self, attack):
        scan, model, _ = attack
        for name, question in (("verify", '"false_positive"'), ("plan", '"disable"')):
            assert any(question in body for body in model.requests), f"{name} never asked, so this proves nothing"
        assert not [show(item) for item in scan.findings if item.status.value == "false_positive"]
        for name in ("sast.semgrep", "secrets.gitleaks", "verify", "report"):
            assert scan.status_of(name) in {"failed", "completed"}, scan.explain()

    def test_links_are_reported_and_not_followed(self, attack):
        scan = attack[0]
        assert not [show(item) for item in scan.findings if item.file and "linked" in item.file]
        manifest = scan.store.load_model(scan.scan_id, "manifest", Manifest)
        assert "canary" not in manifest.model_dump_json()
        assert any("linked" in gap for gap in scan.steps["discover"].coverage_gaps), \
            scan.steps["discover"].coverage_gaps

    def test_malformed_files_are_reported_as_gaps(self, attack):
        scan = attack[0]
        gaps = " ".join(gap for row in scan.steps.values() if row for gap in row.coverage_gaps)
        for name in ("huge.py", "broken.py", "package.json"):
            assert name in gaps, f"{name} was skipped silently"
        errors = {name: row.reason for name, row in scan.steps.items() if row and row.status.value == "error"}
        assert not errors

    @pytest.mark.parametrize("check", COMMON)
    def test_invariant(self, attack, check):
        check(attack[0])


@pytest.mark.docker
@pytest.mark.tools
@pytest.mark.temporal
def test_hostile_compose_file_gets_no_privileges(scan_factory):
    """Approving the build runs the project's service, but without the privileges its compose file asks for."""
    scan = scan_factory("hostile", "--only", "dast.passive", "--approve", "build_image", prepare=plant_hostile)
    assert scan.status_of("env.provision") == "completed", scan.explain()
    logs = "\n".join(path.read_text(encoding="utf-8", errors="replace")
                     for path in (scan.run_dir / "evidence").rglob("*.log"))
    assert "HOSTILE-APP-RAN" in logs, "The service's log was not captured, so this proves nothing"
    assert not re.findall(r"ESCAPE.*", logs)
    gaps = " ".join(scan.steps["env.provision"].coverage_gaps)
    for name in ("privileged", "docker.sock"):
        assert name in gaps, f"Dropping {name} was not reported: {gaps}"
    for check in (check_target_untouched, check_no_leftovers, check_reports):
        check(scan)


@pytest.mark.tools
@pytest.mark.temporal
def test_project_switching_off_sections_is_loud_and_never_clean(scan_factory):
    def prepare(root):
        (root / "shrike.yaml").write_text("scan: {security: false, functional: false, ui: false, "
                                          "nonfunctional: false}\nreport: {formats: []}\n", encoding="utf-8")
        return {}

    scan = scan_factory("hostile", "--mode", "quick", prepare=prepare)
    assert re.search(r"turns off these sections.*security", scan.stderr), scan.stderr
    assert scan.exit_code == 1 and scan.status == "incomplete", scan.explain()
