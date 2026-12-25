import hmac
import json
import os
import re
import secrets
import threading
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

MAX_BODY = 64 * 1024
PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Taskboard</title>
<meta name="viewport" content="width=device-width, initial-scale=1"></head><body><main><h1>{title}</h1>{content}</main></body></html>"""
LOGIN = """<form action="/login" method="post"><label for="user">User</label><input id="user" name="user" required>
<label for="password">Password</label><input id="password" name="password" type="password" required>
<button>Sign in</button></form>"""
HOME = '<p>You are signed in.</p><form action="/logout" method="post"><button>Sign out</button></form>'
SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


class Refused(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


class Board:
    def __init__(self):
        self.lock = threading.Lock()
        self.tasks = {}
        self.last = 0

    def add(self, values):
        with self.lock:
            self.last += 1
            self.tasks[self.last] = {"id": self.last, **values}
            return self.tasks[self.last]

    def all(self):
        with self.lock:
            return list(self.tasks.values())

    def get(self, number):
        with self.lock:
            return self.tasks.get(number)

    def change(self, number, values):
        with self.lock:
            if number not in self.tasks:
                return None
            self.tasks[number] = self.tasks[number] | values
            return self.tasks[number]

    def remove(self, number):
        with self.lock:
            return self.tasks.pop(number, None) is not None


class Handler(BaseHTTPRequestHandler):
    board = Board()
    sessions = set()

    def version_string(self):
        return "taskboard"

    def reply(self, status, data=b"", kind="application/json", headers=()):
        body = data if isinstance(data, bytes) else json.dumps(data).encode()
        self.send_response(status)
        for name, value in [*SECURITY_HEADERS.items(), *headers]:
            self.send_header(name, value)
        if status != 204:
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if status != 204:
            self.wfile.write(body)

    def page(self, title, content, status=200):
        self.reply(status, PAGE.format(title=title, content=content).encode(), "text/html; charset=utf-8")

    def session(self):
        cookie = SimpleCookie(self.headers.get("Cookie", "")).get("session")
        return cookie.value if cookie and cookie.value in self.sessions else None

    def body(self):
        length = self.headers.get("Content-Length", "0")
        if not length.isdigit() or int(length) > MAX_BODY:
            raise Refused(400, "a body of at most 64 KiB is required")
        return self.rfile.read(int(length))

    def answer(self):
        try:
            body = self.body()
            self.route(self.command, urlsplit(self.path).path, body)
        except Refused as error:
            self.reply(error.status, {"error": str(error)})

    do_GET = do_POST = do_PATCH = do_DELETE = answer

    def route(self, method, path, body):
        if path == "/health":
            self.reply(200, {"status": "ok"})
        elif path == "/login" and method in {"GET", "POST"}:
            self.login(parse_qs(body.decode("utf-8", "replace"))) if method == "POST" else self.page("Sign in", LOGIN)
        elif path == "/" and method == "GET":
            self.page("Taskboard", HOME if self.session() else '<p><a href="/login">Sign in</a></p>')
        elif path == "/logout" and method == "POST":
            self.logout()
        elif path == "/api/tasks" or path.startswith("/api/tasks/"):
            if not self.session():
                raise Refused(401, "Sign in first")
            self.tasks(method, path.removeprefix("/api/tasks").strip("/"), body)
        else:
            raise Refused(404, "Not found")

    def login(self, form):
        user, word = form.get("user", [""])[0], form.get("password", [""])[0]
        expected = os.environ.get("DEMO_WORD", "")
        if not expected or user != "demo" or not hmac.compare_digest(word.encode(), expected.encode()):
            self.page("Sign in", "<p>Wrong user or password.</p>" + LOGIN, 401)
            return
        token = secrets.token_urlsafe(24)
        self.sessions.add(token)
        self.reply(303, headers=[("Location", "/"), ("Set-Cookie", f"session={token}; Path=/; HttpOnly; SameSite=Strict")])

    def logout(self):
        self.sessions.discard(self.session())
        self.reply(303, headers=[("Location", "/login"), ("Set-Cookie", "session=; Path=/; Max-Age=0")])

    def tasks(self, method, name, body):
        if not name:
            if method == "GET":
                self.reply(200, self.board.all())
            elif method == "POST":
                self.reply(201, self.board.add(self.values(body, {"title", "effort"})))
            else:
                raise Refused(405, "Method not allowed")
            return
        number = int(name) if re.fullmatch(r"[0-9]{1,9}", name) else 0
        if method == "DELETE":
            if not self.board.remove(number):
                raise Refused(404, "No such task")
            self.reply(204)
            return
        if method not in {"GET", "PATCH"}:
            raise Refused(405, "Method not allowed")
        task = self.board.get(number) if method == "GET" else self.board.change(number, self.values(body, set()))
        if not task:
            raise Refused(404, "No such task")
        self.reply(200, task)

    def values(self, body, required):
        try:
            given = json.loads(body)
        except (ValueError, RecursionError):
            raise Refused(400, "the body is not valid JSON") from None
        if not isinstance(given, dict) or required - given.keys():
            raise Refused(400, "title and effort are required")
        title, effort = given.get("title", "x"), given.get("effort", 1)
        if not isinstance(title, str) or not 1 <= len(title) <= 80:
            raise Refused(400, "title must be a text of 1 to 80 characters")
        if type(effort) is not int or not 1 <= effort <= 100:
            raise Refused(400, "effort must be a whole number from 1 to 100")
        return {name: given[name] for name in ("title", "effort") if name in given}


def main():
    server = ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8000"))), Handler)
    print(f"Listening on port {server.server_port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
