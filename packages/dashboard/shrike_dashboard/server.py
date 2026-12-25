"""The web server: who may ask, and which page answers.

It shows findings, so other programs and web pages on this computer must not be able to read it: it listens on 127.0.0.1
only, wants a secret from the link that the command prints, and checks where each request comes from.
"""

from __future__ import annotations

import hmac
import os
import secrets
import socket
import sys
import threading
from email.message import Message
from functools import cached_property
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files as resources
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

from shrike.redaction import redact
from shrike.store import SCAN_ID, Store
from shrike_dashboard.files import Served, evidence, report
from shrike_dashboard.views import BadRequest, NotFound, Pages

HOST = "127.0.0.1"
HTML = "text/html; charset=utf-8"
STATIC = {"/style.css": "text/css; charset=utf-8", "/app.js": "text/javascript; charset=utf-8"}
POLICY = ("default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'self'; "
          "form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
# The saved report carries its own style sheet. Nothing else in it may load or run.
REPORT_POLICY = ("default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'none'; base-uri 'none'; "
                 "frame-ancestors 'none'")
HEADERS = {
    "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer", "Cross-Origin-Resource-Policy": "same-origin",
    "Cross-Origin-Opener-Policy": "same-origin", "Connection": "close",
}
MAX_QUERY = 2000


def _same(given: str, expected: str) -> bool:
    return hmac.compare_digest(given.encode("utf-8", "replace"), expected.encode())


class Dashboard(ThreadingHTTPServer):
    daemon_threads = True
    # On Windows this option would let another program take over the port while we use it.
    allow_reuse_address = os.name != "nt"

    def __init__(self, store: Store, port: int = 0) -> None:
        self.store = store
        self.pages = Pages(store)
        self.token = secrets.token_urlsafe(32)
        self._signing_in = threading.Lock()
        self.session = secrets.token_urlsafe(32)  # not the token, which may stay behind in the browser's history
        super().__init__((HOST, port), Handler)
        # Browsers send cookies to every port of a host, so two dashboards need different names.
        self.cookie = f"shrike_{self.server_port}"

    def redeem(self, given: str) -> bool:
        """The link signs in one browser. It may stay in a history or a screenshot, so it must be worthless afterwards."""
        with self._signing_in:
            valid = bool(self.token) and _same(given, self.token)
            if valid:
                self.token = ""
        return valid

    def server_bind(self) -> None:
        if exclusive := getattr(socket, "SO_EXCLUSIVEADDRUSE", None):
            self.socket.setsockopt(socket.SOL_SOCKET, exclusive, 1)
        super().server_bind()

    @property
    def link(self) -> str:
        return f"http://{HOST}:{self.server_port}/?token={self.token}"

    def handle_error(self, request: Any, client_address: Any) -> None:
        """A browser that closes a connection early is normal, so say nothing."""
        if not isinstance(error := sys.exception(), ConnectionError | TimeoutError):
            print(f"Dashboard error: {type(error).__name__}", file=sys.stderr)


class Handler(BaseHTTPRequestHandler):
    server: Dashboard
    timeout = 15
    headers: Message[str, str]

    def __getattr__(self, name: str) -> Any:
        if name.startswith("do_"):  # every method other than GET
            return self._other_method
        raise AttributeError(name)

    # --- answering ---------------------------------------------------------------------------

    def version_string(self) -> str:
        return "Shrike"

    def log_message(self, format: str, *args: Any) -> None:
        """Nothing: the first request contains the token."""

    def _send(self, status: int, body: bytes | str, content_type: str = HTML, **headers: str) -> None:
        data = body.encode("utf-8", "replace") if isinstance(body, str) else body
        self.send_response(status)
        sent = HEADERS | {"Content-Security-Policy": POLICY, "Content-Type": content_type, "Content-Length": str(len(data))}
        for name, value in (sent | {name.replace("_", "-"): value for name, value in headers.items()}).items():
            self.send_header(name, value)
        self.end_headers()
        self.close_connection = True
        if self.command != "HEAD":
            self.wfile.write(data)

    def _message(self, status: int, title: str, text: str, command: str = "", **headers: str) -> None:
        self._send(status, self._pages.message(title, text, command), **headers)

    def _file(self, served: Served | None, policy: str = POLICY) -> None:
        if served is None:
            raise NotFound("This file does not exist, or the dashboard may not show it.")
        extra = {"Content_Disposition": f'attachment; filename="{served.download}"'} if served.download else {}
        self._send(200, served.body, served.content_type, Content_Security_Policy=policy, **extra)

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        """Requests that the base class could not read."""
        self.command = getattr(self, "command", None) or "GET"
        self._send(code, "The request could not be understood.\n", "text/plain; charset=utf-8")

    @property
    def _pages(self) -> Pages:
        return self.server.pages

    # --- who is asking -----------------------------------------------------------------------

    def _host_is_ours(self) -> bool:
        """A web page can point its own domain at 127.0.0.1 (DNS rebinding). Its requests then carry that name."""
        port = self.server.server_port
        return self.headers.get_all("Host", []) in ([f"{HOST}:{port}"], [f"localhost:{port}"])

    def _signed_in(self) -> bool:
        cookies: SimpleCookie = SimpleCookie()
        try:
            cookies.load(self.headers.get("Cookie", ""))
        except CookieError:
            return False
        saved = cookies.get(self.server.cookie)
        return saved is not None and _same(saved.value, self.server.session)

    def _from_elsewhere(self) -> bool:
        """Browsers treat other ports of this computer as the same site, so SameSite alone would let them ask."""
        return self.headers.get("Sec-Fetch-Site", "none") not in {"same-origin", "none"}

    def _other_method(self) -> None:
        if not self._host_is_ours():
            return self._refuse_host()
        self._message(405, "Only reading is possible", "The dashboard never changes anything, so it accepts only GET requests.",
                      Allow="GET")

    def _refuse_host(self) -> None:
        self._send(403, "This address is not the dashboard's own.\n", "text/plain; charset=utf-8")

    def do_GET(self) -> None:
        if not self._host_is_ours():
            return self._refuse_host()
        try:
            self._answer()
        except NotFound as error:
            self._message(404, "Not found", str(error))
        except BadRequest as error:
            self._message(400, "That did not work", str(error))
        except (ConnectionError, TimeoutError):
            raise  # the browser went away
        except Exception as error:  # noqa: BLE001 - a damaged scan must give a page, not a dead connection
            print(redact(f"Dashboard error: {type(error).__name__}: {error}")[:500], file=sys.stderr)
            self._message(500, "This could not be shown", "The saved data of this scan could not be read. It may be damaged "
                          "or come from another version of Shrike. The terminal may tell you more:", "shrike status")

    def _answer(self) -> None:
        if not self.path.startswith("/") or len(self.path) > MAX_QUERY + 4000:
            raise BadRequest("The address is not valid.")
        address = urlsplit(self.path)
        if address.path in STATIC:
            return self._send(200, self._static[address.path], STATIC[address.path])
        try:
            query = dict(parse_qsl(address.query[:MAX_QUERY], max_num_fields=10))
        except ValueError:
            raise BadRequest("The address is not valid.") from None
        if address.path == "/" and "token" in query and self.server.redeem(query["token"]):
            # A page instead of a redirect: after a link from another site, browsers withhold strict cookies on redirects.
            cookie = f"{self.server.cookie}={self.server.session}; HttpOnly; SameSite=Strict; Path=/"
            return self._send(200, self._pages.templates.get_template("welcome.html.j2").render(), Set_Cookie=cookie)
        if not self._signed_in() or self._from_elsewhere():
            return self._message(403, "This page is private", "Open the link that the command below prints. Each start makes "
                                 "a new link that works once, for one browser.", "shrike dashboard")
        self._route([unquote(part) for part in address.path.split("/")[1:]], query)

    @cached_property
    def _static(self) -> dict[str, bytes]:
        return {name: (resources("shrike_dashboard") / "static" / name[1:]).read_bytes() for name in STATIC}

    def _route(self, parts: list[str], query: dict[str, str]) -> None:
        pages, store = self._pages, self.server.store
        if parts == [""]:
            return self._send(200, pages.scans(query))
        if len(parts) < 2 or parts[0] != "scans" or not SCAN_ID.fullmatch(parts[1]):
            raise NotFound("There is no such page.")
        scan_id, rest = parts[1], parts[2:]
        match rest:
            case [] | ["progress" | "findings" | "tests" | "requirements" | "gaps"]:
                self._send(200, pages.scan(scan_id, rest[0] if rest else "", query))
            case ["findings", finding_id]:
                self._send(200, pages.finding(scan_id, finding_id))
            case ["evidence", *names]:
                if any("/" in name for name in names):
                    raise NotFound("There is no such page.")
                self._file(evidence(store, pages.reader.view(scan_id).data, "/".join(rest)))
            case ["report", name]:
                pages.reader.view(scan_id)  # refuses a scan that is not in the database
                self._file(report(store, scan_id, name), REPORT_POLICY)
            case _:
                raise NotFound("There is no such page.")
