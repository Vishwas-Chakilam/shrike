import json
import os
import secrets
import sys
import traceback
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from library import pages, system
from library.books import Books

STYLE = (Path(__file__).resolve().parent.parent / "static" / "style.css").read_bytes()
MAX_BODY = 64 * 1024
SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'self'; img-src 'self' data:; form-action 'self'; "
                               "frame-ancestors 'none'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), geolocation=(), microphone=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cross-Origin-Embedder-Policy": "require-corp",
    "Cache-Control": "no-store",
}


class BadRequest(Exception):
    pass


class Handler(BaseHTTPRequestHandler):
    books = Books()

    def version_string(self):
        return "reading-list"

    def reply(self, status, body, kind, cookie=None, allow=None):
        data = body if isinstance(body, bytes) else body.encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        for name, value in SECURITY_HEADERS.items():
            self.send_header(name, value)
        if cookie:
            self.send_header("Set-Cookie", cookie)
        if allow:
            self.send_header("Allow", allow)
        self.end_headers()
        self.wfile.write(data)

    def html(self, text, status=200, cookie=None):
        self.reply(status, text, "text/html; charset=utf-8", cookie)

    def json(self, data, status=200, allow=None):
        self.reply(status, json.dumps(data), "application/json", allow=allow)

    def guarded(self, answer):
        try:
            answer()
        except BadRequest as error:
            self.json({"error": str(error)}, 400)
        except Exception:
            traceback.print_exc(file=sys.stderr)
            self.json({"error": "Internal error"}, 500)

    def do_GET(self):
        self.guarded(self.get)

    def do_POST(self):
        self.guarded(self.post)

    def get(self):
        parts = urlsplit(self.path)
        text = parse_qs(parts.query).get("q", [""])[0][:100]
        if parts.path == "/":
            self.html(pages.home(), cookie=self.visitor())
        elif parts.path == "/books":
            self.html(pages.books(self.books.search(text), text))
        elif parts.path == "/static/style.css":
            self.reply(200, STYLE, "text/css; charset=utf-8")
        elif parts.path == "/health":
            self.json({"status": "ok"})
        elif parts.path == "/api/books":
            self.json(self.books.search(text))
        elif parts.path == "/api/today":
            self.json({"date": system.today()})
        elif parts.path.startswith("/api/books/"):
            self.one_book(parts.path.removeprefix("/api/books/"))
        else:
            self.html(pages.missing(), 404)

    def visitor(self):
        if "visitor" in SimpleCookie(self.headers.get("Cookie", "")):
            return None
        return f"visitor={secrets.token_urlsafe(16)}; Path=/; Secure; HttpOnly; SameSite=Strict"

    def one_book(self, number):
        # SQLite numbers have 64 bits, so anything longer cannot be an id.
        book = self.books.get(int(number)) if number.isascii() and number.isdigit() and len(number) < 19 else None
        self.json(book or {"error": "No such book"}, 200 if book else 404)

    def post(self):
        if urlsplit(self.path).path != "/api/books":
            self.json({"error": "Method not allowed"}, 405, allow="GET")
            return
        book = self.body()
        title, pages_ = book.get("title"), book.get("pages")
        if not isinstance(title, str) or not 1 <= len(title) <= 200:
            raise BadRequest("title must be a text of 1 to 200 characters")
        if type(pages_) is not int or not 1 <= pages_ <= 10_000:
            raise BadRequest("pages must be a whole number from 1 to 10000")
        self.json(self.books.add(title, pages_), 201)

    def body(self):
        length = self.headers.get("Content-Length", "")
        if not length.isdigit() or int(length) > MAX_BODY:
            raise BadRequest("a body of at most 64 KiB is required")
        try:
            data = json.loads(self.rfile.read(int(length)))
        except (ValueError, RecursionError):
            raise BadRequest("the body is not valid JSON") from None
        if not isinstance(data, dict):
            raise BadRequest("the body must be a JSON object")
        return data


def main():
    server = ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8000"))), Handler)
    print(f"Listening on port {server.server_port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
