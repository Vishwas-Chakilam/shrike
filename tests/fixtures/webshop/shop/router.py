"""A very small web framework on top of http.server, so that the shop needs no packages."""

import json
import re
import sys
import traceback
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlsplit


class Request:
    def __init__(self, method, target, headers, body):
        parts = urlsplit(target)
        self.method = method
        self.path = parts.path
        self.args = {name: values[0] for name, values in parse_qs(parts.query).items()}
        self.cookies = {name: item.value for name, item in SimpleCookie(headers.get("Cookie", "")).items()}
        self.body = body

    @property
    def form(self):
        return {name: values[0] for name, values in parse_qs(self.body.decode("utf-8", "replace")).items()}

    @property
    def json(self):
        return json.loads(self.body)


class Response:
    def __init__(self, body, status=200, content_type="text/html; charset=utf-8"):
        self.status = status
        self.body = body if isinstance(body, bytes) else body.encode()
        self.headers = [("Content-Type", content_type)]

    def set_cookie(self, name, value, **options):
        text = f"{name}={value}; Path=/"
        for option, setting in options.items():
            text += f"; {option}" if setting is True else f"; {option}={setting}"
        self.headers.append(("Set-Cookie", text))


def as_json(data, status=200):
    return Response(json.dumps(data), status, "application/json")


class Router:
    def __init__(self):
        self.routes = []

    def route(self, path, method="GET"):
        pattern = re.compile(re.sub(r"\{(\w+)\}", r"(?P<\1>[^/]+)", path))

        def register(handler):
            self.routes.append((method, pattern, handler))
            return handler

        return register

    def answer(self, request):
        known_path = False
        for method, pattern, handler in self.routes:
            match = pattern.fullmatch(request.path)
            if match and method == request.method:
                return handler(request, **match.groupdict())
            known_path = known_path or bool(match)
        return as_json({"error": "Method not allowed"}, 405) if known_path else Response("<h1>Not found</h1>", 404)


def handler_for(router):
    class Handler(BaseHTTPRequestHandler):
        def respond(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            try:
                response = router.answer(Request(self.command, self.path, self.headers, body))
            except Exception:
                traceback.print_exc(file=sys.stderr)
                response = as_json({"error": "Internal server error"}, 500)
            self.send_response(response.status)
            for name, value in response.headers:
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(response.body)))
            self.end_headers()
            self.wfile.write(response.body)

        do_GET = do_POST = do_PUT = do_DELETE = respond

    return Handler
