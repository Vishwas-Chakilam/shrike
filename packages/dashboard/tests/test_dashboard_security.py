"""Who can read the dashboard, and which files it gives away."""

import http.client
import os
import socket
import subprocess
import threading
from types import SimpleNamespace

import pytest
from shrike_dashboard.server import Dashboard

from shrike.config import Config
from shrike.contracts import Evidence, Finding, Severity, StepResult, StepStatus

SVG = '<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>'


@pytest.fixture
def serve(make_ctx):
    servers = []

    def start(evidence=(), config=None):
        ctx = make_ctx({"app.py": ""}, config=config)
        ctx.store.step_finished(ctx.scan_id, "sast.builtin", "static", StepResult(
            status=StepStatus.FAILED, summary="1 finding", findings=[Finding(
                fingerprint="a", category="SAST", title="<script>alert(1)</script>", severity=Severity.HIGH, scanner="builtin",
                file='"><img src=x onerror=alert(2)>.py', url="javascript:alert(3)", recommendation="</dd><script>alert(4)</script>",
                evidence=[Evidence(kind="source", summary="<b>bold</b>", artifact=name) for name in evidence])]))
        server = Dashboard(ctx.store)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        servers.append(server)

        def ask(path, method="GET", signed_in=True, host=None, **headers):
            connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=10)
            connection.putrequest(method, path, skip_host=True)
            if host != "":
                connection.putheader("Host", host or f"127.0.0.1:{server.server_port}")
            if signed_in:
                connection.putheader("Cookie", f"{server.cookie}={server.session}")
            for name, value in headers.items():
                connection.putheader(name.replace("_", "-"), value)
            connection.endheaders()
            reply = connection.getresponse()
            body = reply.read()
            connection.close()
            return SimpleNamespace(status=reply.status, headers=reply.headers, body=body, text=body.decode("utf-8", "replace"))

        return SimpleNamespace(ask=ask, server=server, store=ctx.store, scan=f"/scans/{ctx.scan_id}", scan_id=ctx.scan_id,
                               folder=ctx.store.run_dir(ctx.scan_id))

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


def test_it_listens_on_this_computer_only(serve):
    page = serve()
    assert page.server.server_address[0] == "127.0.0.1"
    with pytest.raises(OSError):
        Dashboard(page.store, page.server.server_port)


def test_the_token_is_exchanged_for_a_strict_cookie(serve):
    page = serve()
    token = page.server.token
    reply = page.ask(f"/?token={token}", signed_in=False)
    cookie = reply.headers["Set-Cookie"]
    assert reply.status == 200 and "HttpOnly" in cookie and "SameSite=Strict" in cookie
    assert token not in cookie + reply.text and page.server.session in cookie
    assert page.ask("/", signed_in=False, Cookie=cookie.split(";")[0]).status == 200


def test_the_link_works_once(serve):
    page = serve()
    token = page.server.token
    assert page.ask(f"/?token={token}", signed_in=False).status == 200
    for given in (token, ""):
        reply = page.ask(f"/?token={given}", signed_in=False)
        assert reply.status == 403 and "Set-Cookie" not in reply.headers


@pytest.mark.parametrize("headers", [
    {}, {"Cookie": "{name}=wrong"}, {"Cookie": "{name}="}, {"Cookie": "{name}=\u00e9"}, {"Cookie": "other={session}"},
    {"Cookie": "{name}={token}"}, {"Cookie": ";;=;"}])
def test_without_the_right_cookie_nothing_is_shown(serve, headers):
    page = serve(["evidence/a.txt"])
    page.store.save_text(page.scan_id, "evidence/a.txt", "proof")
    page.store.save_text(page.scan_id, "report/report.json", "{}")
    server = page.server
    sent = {key: value.format(name=server.cookie, session=server.session, token=server.token) for key, value in headers.items()}
    for path in ("/", "/?token=wrong", "/?token=%C3%A9", page.scan, f"{page.scan}?token={server.token}", f"{page.scan}/findings",
                 f"{page.scan}/evidence/a.txt", f"{page.scan}/report/report.json"):
        reply = page.ask(path, signed_in=False, **sent)
        assert reply.status == 403 and "Set-Cookie" not in reply.headers
        assert page.scan_id not in reply.text and "proof" not in reply.text


@pytest.mark.parametrize("host", ["evil.example", "evil.example:{port}", "127.0.0.1", "127.0.0.1:1", "", "127.0.0.1.evil.example:{port}"])
def test_another_host_name_is_refused(serve, host):
    page = serve()
    for path in ("/", f"/?token={page.server.token}", "/style.css"):
        reply = page.ask(path, host=host.format(port=page.server.server_port))
        assert reply.status == 403 and "Set-Cookie" not in reply.headers and "Scans" not in reply.text


def test_two_host_headers_are_refused(serve):
    assert serve().ask("/", Host="evil.example").status == 403


@pytest.mark.parametrize("site", ["cross-site", "same-site"])
def test_requests_from_other_pages_are_refused(serve, site):
    page = serve()
    assert page.ask("/", Sec_Fetch_Site=site).status == 403
    assert page.ask("/", Sec_Fetch_Site="same-origin").status == 200


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD", "INVENTED"])
def test_only_get_is_answered(serve, method):
    page = serve()
    reply = page.ask(page.scan, method)
    assert reply.status == 405 and reply.headers["Allow"] == "GET"
    assert page.store.scan(page.scan_id)["status"] == "pending"


def test_reading_every_page_changes_nothing(serve):
    page = serve()
    before = [page.store.scans(), page.store.audit_log(page.scan_id), sorted(page.folder.rglob("*"))]
    for path in ("/", page.scan, *(f"{page.scan}/{tab}" for tab in ("progress", "findings", "tests", "requirements", "gaps"))):
        assert page.ask(path).status == 200
    assert before == [page.store.scans(), page.store.audit_log(page.scan_id), sorted(page.folder.rglob("*"))]


def test_scan_data_cannot_become_markup(serve):
    page = serve(["evidence/<script>.txt"])
    for path in (page.scan, f"{page.scan}/findings", f"{page.scan}/findings/SHRIKE-001", f"{page.scan}/findings?q=%22%3E%3Cscript%3E",
                 f"{page.scan}/findings?type=%22%3E%3Cscript%3E"):
        reply = page.ask(path)
        assert reply.status == 200
        assert reply.text.count("<script") == 1 and '<script src="/app.js" defer>' in reply.text
        assert "<img src=x" not in reply.text and "<b>bold" not in reply.text and 'href="javascript:' not in reply.text
    assert "&lt;script&gt;alert(1)" in page.ask(f"{page.scan}/findings").text


def test_every_answer_has_the_protective_headers(serve):
    page = serve(["evidence/a.txt"])
    page.store.save_text(page.scan_id, "evidence/a.txt", "x")
    page.store.save_text(page.scan_id, "report/report.html", "<p>x")
    for path in ("/", page.scan, "/app.js", "/nothing", f"{page.scan}/evidence/a.txt", f"{page.scan}/report/report.html"):
        headers = page.ask(path).headers
        policy = headers["Content-Security-Policy"]
        assert "default-src 'none'" in policy and "frame-ancestors 'none'" in policy
        assert "script-src 'self'" in policy or "script-src" not in policy
        assert "unsafe-inline" not in policy or path.endswith("report.html")
        assert headers["X-Content-Type-Options"] == "nosniff" and headers["Cache-Control"] == "no-store"


def test_evidence_is_plain_redacted_text(serve):
    secret = "AKIA" + "ABCDEFGHIJKLMNOP"
    page = serve(["evidence/page.html", "evidence/x.svg", "evidence/a b.txt", "evidence/tool.zip"])
    for name, text in (("page.html", f"<script>1</script> {secret}"), ("x.svg", SVG), ("a b.txt", "hello"), ("tool.zip", "PK")):
        page.store.save_text(page.scan_id, f"evidence/{name}", text)
    for name in ("page.html", "x.svg", "a%20b.txt"):
        reply = page.ask(f"{page.scan}/evidence/{name}")
        assert reply.status == 200 and reply.headers["Content-Type"].startswith("text/plain") and secret not in reply.text
        assert f'href="{page.scan}/evidence/{name}"' in page.ask(f"{page.scan}/findings").text
    assert page.ask(f"{page.scan}/evidence/tool.zip").status == 404


def test_a_false_picture_is_not_served(serve):
    page = serve(["evidence/x.png"])
    page.store.save_text(page.scan_id, "evidence/x.png", SVG)
    assert page.ask(f"{page.scan}/evidence/x.png").status == 404


# A finding may name any path, so being named is not enough.
@pytest.mark.parametrize("name", [
    "evidence/../../../shrike.db", "evidence/../logs/raw.txt", "logs/raw.txt", "state/plan.json", "evidence/..\\logs\\raw.txt",
    "C:/Windows/win.ini", "evidence/C:/Windows/win.ini", "evidence//127.0.0.1/share/a.txt", "\\\\127.0.0.1\\share\\a.txt",
    "evidence/a.txt:stream.txt", "evidence/a.txt.", "evidence/", "evidence"])
def test_paths_cannot_leave_the_evidence_folder(serve, name):
    page = serve([name, "evidence/a.txt"])
    for file in ("logs/raw.txt", "state/plan.json", "evidence/a.txt"):
        page.store.save_text(page.scan_id, file, "{}")
    encoded = "".join(f"%{byte:02x}" for byte in name.encode())
    after = name.removeprefix("evidence/").replace("\\", "%5c").replace("..", "%2e%2e")
    for path in (f"{page.scan}/{encoded}", f"{page.scan}/evidence/{after}", f"{page.scan}/evidence/{after.replace('/', '%2f')}"):
        assert page.ask(path).status == 404, path
    assert page.ask(f"{page.scan}/evidence/a.txt").status == 200


def test_files_that_no_finding_names_are_not_served(serve):
    page = serve()
    page.store.save_text(page.scan_id, "evidence/other.txt", "x")
    page.store.save_text(page.scan_id, "report/notes.txt", "x")
    for path in ("evidence/other.txt", "report/notes.txt", "report/..%2fevidence%2fother.txt", "report/../evidence/other.txt",
                 "report/report.html"):
        assert page.ask(f"{page.scan}/{path}").status == 404


@pytest.mark.parametrize("linked", ["evidence/in", "report"])
def test_links_are_not_followed(serve, tmp_path, linked):
    page = serve(["evidence/in/secret.txt"])
    outside = tmp_path / "outside"
    outside.mkdir()
    for name in ("secret.txt", "report.json"):
        (outside / name).write_text("private", encoding="utf-8")
    link = page.folder / linked
    link.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(outside)], check=True, capture_output=True)
    else:
        link.symlink_to(outside, target_is_directory=True)
    assert page.ask(f"{page.scan}/evidence/in/secret.txt").status == 404
    assert page.ask(f"{page.scan}/report/report.json").status == 404


def test_evidence_that_the_report_leaves_out_stays_out(serve):
    page = serve(["evidence/a.txt"], Config(report={"include_evidence": False}))
    page.store.save_text(page.scan_id, "evidence/a.txt", "x")
    assert page.ask(f"{page.scan}/evidence/a.txt").status == 404
    assert "report.include_evidence is false" in page.ask(f"{page.scan}/findings").text


@pytest.mark.parametrize("path", [
    "/scans/ffffffffffff", "/scans/ffffffffffff/report/report.json", "/scans/..", "/scans/%2e%2e%2f", "/scans", "//evil.example/",
    "/shrike.db", "/static/../server.py", "/%00"])
def test_unknown_addresses_are_not_found(serve, path):
    page = serve()
    (page.store.root / "runs" / ("f" * 12) / "report").mkdir(parents=True)
    (page.store.root / "runs" / ("f" * 12) / "report" / "report.json").write_text("left over", encoding="utf-8")
    assert page.ask(path).status == 404


def test_a_request_for_another_server_is_refused(serve):
    page = serve()
    assert page.ask("http://evil.example/").status == 400


def test_garbage_gets_a_short_answer(serve):
    page = serve()
    with socket.create_connection(("127.0.0.1", page.server.server_port), timeout=10) as raw:
        raw.sendall(b"<script>\r\n\r\n")
        answer = raw.recv(4096)
    assert b"<script>" not in answer
    assert page.ask("/").status == 200
