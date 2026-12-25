"""HTTP probe that runs inside a container beside the target, using only the standard library.

It sends ordinary, benign requests to one fixed host and prints what it saw as JSON. The step on the host
decides what the observations mean. Sensitive content is reduced to yes/no here and never printed.
"""

from __future__ import annotations

import argparse
import base64
import html
import http.client
import json
import os
import re
import socket
import ssl
import sys
import time
from collections.abc import Callable
from html.parser import HTMLParser
from typing import Any
from urllib.parse import quote, quote_plus, urlencode, urljoin, urlsplit

try:
    from redaction import redact  # type: ignore[import-not-found]  # mounted next to this file
except ImportError:
    from shrike.redaction import redact

MAX_BODY = 256 * 1024
AGENT = "shrike-probe/1"
ORIGIN = "https://shrike-cors-probe.example"
MISSING = "/shrike-probe-missing-page"
HEALTH = ("/health", "/healthz", "/api/health", "/api/healthz", "/ready", "/status", "/ping")
SHOWN_HEADERS = {
    "content-type", "content-length", "server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version",
    "x-generator", "via", "location", "allow", "access-control-allow-origin", "access-control-allow-credentials",
    "access-control-allow-methods", "strict-transport-security", "content-security-policy",
    "content-security-policy-report-only", "x-content-type-options", "x-frame-options", "referrer-policy",
    "permissions-policy", "cache-control", "cross-origin-opener-policy", "cross-origin-resource-policy",
    "www-authenticate"}
TRACES = (
    ("Python traceback", r"Traceback \(most recent call last\)"),
    ("Werkzeug debugger", r"Werkzeug Debugger|__debugger__"),
    ("Django debug page", r"You're seeing this error because you have <code>DEBUG = True</code>|Django Version:"),
    ("Node.js stack trace", r"\bat [\w.<>\[\] ]+ \(?(?:file://)?/[^\s)]+:\d+:\d+\)?"),
    ("Java stack trace", r"(?:Exception|Error)[^\n]*\n\s*at [\w.$]+\([\w.]+:\d+\)|Whitelabel Error Page"),
    ("PHP error", r"<b>(?:Fatal error|Warning|Notice|Parse error)</b>:.* on line <b>\d+</b>"),
    (".NET error page", r"Server Error in '/' Application|Microsoft\.AspNetCore\.[\w.]+Exception"),
    ("Ruby on Rails error page", r"Action Controller: Exception caught|app/controllers/\S+\.rb:\d+"),
    ("Go panic", r"goroutine \d+ \[running\]"),
    ("SQL error", r"(?i)SQLSTATE\[|You have an error in your SQL syntax|ORA-\d{5}|sqlite3\.\w*Error"),
)
FILES = (
    ("/.env", "environment file", r"(?m)^\s*(?:export\s+)?[A-Z][A-Z0-9_]*\s*="),
    ("/.git/HEAD", "Git repository", r"^(?:ref: refs/|[0-9a-f]{40}\s*$)"),
    ("/.git/config", "Git configuration", r"\[core\]"),
    ("/.svn/entries", "Subversion metadata", r"^\d+\s"),
    ("/.htpasswd", "password file", r"(?m)^[^:\s<]+:(?:\$|\{SHA\})"),
    ("/.aws/credentials", "AWS credentials file", r"\[[\w-]+\]\s+aws_access_key_id"),
    ("/docker-compose.yml", "compose file", r"(?m)^services:"),
    ("/Dockerfile", "Dockerfile", r"(?m)^FROM\s+\S+"),
    ("/.DS_Store", "macOS folder index", r"^\x00\x00\x00\x01Bud1"),
)
DEBUG = (
    ("/actuator/env", "Spring Boot environment", r'"propertySources"'),
    ("/actuator", "Spring Boot actuator index", r'"_links"'),
    ("/debug/pprof/", "Go profiler", r"/debug/pprof/|Types of profiles"),
    ("/debug/vars", "Go runtime variables", r'"memstats"'),
    ("/console", "Werkzeug console", r"Werkzeug|Interactive Console"),
    ("/phpinfo.php", "phpinfo()", r"<title>phpinfo\(\)"),
    ("/server-status", "Apache status", r"Apache Server Status"),
    ("/__debug__/", "Django debug toolbar", r"djdt|debug.toolbar"),
    ("/_profiler/", "Symfony profiler", r"Symfony Profiler"),
    ("/metrics", "Prometheus metrics", r"(?m)^# (?:HELP|TYPE) "),
)
LISTING = re.compile(r"<title>\s*(?:Index of|Directory listing for)|<h1>\s*(?:Index of|Directory listing for)",
                     re.IGNORECASE)
# Links that sign out or change data. The browser and ZAP get this pattern too, so it uses only syntax that Python,
# JavaScript and Java share, and is meant to be matched without regard to case against a path with its query.
UNSAFE_LINK = (r"delete|destroy|unsubscribe|deactivate|log-?_?out|log-?_?off|sign-?_?out|sign-?_?off|purge|terminate|revoke"
               r"|(^|[^a-z])(remove|erase|drop|reset|wipe|shutdown|restart|reboot|cancel|pay|purchase|buy|checkout|refund"
               r"|charge|transfer|withdraw|disable|clear|kill|uninstall|rollback)([^a-z]|$)")
UNSAFE = re.compile(UNSAFE_LINK, re.IGNORECASE)
LOGOUT = re.compile(r"(?i)(log|sign)-?_?(out|off)")
RISKY = re.compile(r"(?i)delete|remove|destroy|drop|reset|purge|wipe|shutdown|restart|logout|signout|pay|purchase"
                   r"|checkout|charge|refund|transfer|deploy|send|mail|sms|notify|webhook|import|migrate")


def disguises(secret: str) -> list[str]:
    """The spellings in which an application may send a secret back, longest first."""
    encoded = {secret, quote(secret), quote(secret, safe=""), quote_plus(secret), html.escape(secret),
               html.escape(secret, quote=False), json.dumps(secret)[1:-1], json.dumps(secret, ensure_ascii=False)[1:-1],
               base64.b64encode(secret.encode()).decode()}
    return sorted((item for item in encoded if item), key=len, reverse=True)


def mask(value: Any, secrets: list[str]) -> Any:
    """Replace every spelling of the secrets in all strings of nested data."""
    if isinstance(value, str):
        for secret in secrets:
            value = value.replace(secret, "[REDACTED]")
        return value
    if isinstance(value, list):
        return [mask(item, secrets) for item in value]
    if isinstance(value, dict):
        return {key: mask(item, secrets) for key, item in value.items()}
    return value


class Client:
    """Every request goes to the one host given on the command line; callers supply only a path.

    A client without `keep_cookies` stays anonymous: it never sends back a cookie it was given.
    """

    def __init__(self, base: str, host: str | None = None, timeout: float = 10, keep_cookies: bool = False) -> None:
        parts = urlsplit(base)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            raise ValueError("base must be an http(s) URL")
        self.base, self.scheme, self.hostname = base, parts.scheme, parts.hostname
        self.port = parts.port or (443 if parts.scheme == "https" else 80)
        self.host = host or parts.netloc
        self.timeout = timeout
        self.keep_cookies = keep_cookies
        self.cookies: dict[str, str] = {}
        self.token = ""

    def session(self, cookies: dict[str, str] | None = None, token: str = "") -> Client:
        """Another client for the same host with its own cookies."""
        other = Client(self.base, self.host, self.timeout, keep_cookies=True)
        other.cookies, other.token = dict(cookies or {}), token
        return other

    def local(self, location: str, path: str) -> str | None:
        """The path a redirect or form action leads to, or None if that is another host."""
        target = urlsplit(urljoin(f"{self.scheme}://{self.host}{path}", location))
        own = {self.host.lower(), urlsplit(self.base).netloc.lower()}
        if target.scheme not in {"http", "https"} or target.netloc.lower() not in own:
            return None
        found = (target.path or "/") + (f"?{target.query}" if target.query else "")
        return found if not found.startswith("//") else None

    def follow(self, path: str) -> dict[str, Any]:
        """GET, following redirects on this host only."""
        reply = self.request("GET", path)
        for _ in range(5):
            location = reply["headers"].get("location")
            onward = self.local(location, reply["path"]) if location and 300 <= reply["status"] < 400 else None
            if not onward:
                break
            reply = self.request("GET", onward)
        return reply

    def _remember(self, pairs: list[tuple[str, str]]) -> None:
        for name, value in pairs:
            if name != "set-cookie":
                continue
            first, _, attributes = value.partition(";")
            cookie, _, content = first.partition("=")
            gone = re.search(r"(?i)max-age=(0|-\d+)\b|expires=[^;]*\b19[67]\d\b", attributes)
            if gone or not content.strip(' "'):
                self.cookies.pop(cookie.strip(), None)
            else:
                self.cookies[cookie.strip()] = content.strip()

    def request(self, method: str, path: str, headers: dict[str, str] | None = None,
                body: bytes | None = None) -> dict[str, Any]:
        """One request. It is repeated once if the connection breaks: a server that refuses a request without reading
        its body can close the connection before the answer is read, which must not look like a crash."""
        reply = self._request(method, path, headers, body)
        if reply.get("error", "").startswith(("ConnectionResetError", "ConnectionAbortedError", "BrokenPipeError")):
            reply = self._request(method, path, headers, body)
        return reply

    def _request(self, method: str, path: str, headers: dict[str, str] | None, body: bytes | None) -> dict[str, Any]:
        if not path.startswith("/") or path.startswith("//"):
            raise ValueError("only absolute paths on the target are allowed")
        path = quote(path, safe="/?&=%:@!$'()*+,;~-._[]")
        sent = {"Host": self.host, "User-Agent": AGENT, "Accept": "*/*", "Connection": "close"} | (headers or {})
        if self.cookies:
            sent["Cookie"] = "; ".join(f"{name}={value}" for name, value in self.cookies.items())
        if self.token:
            sent["Authorization"] = f"Bearer {self.token}"
        if body is not None:
            sent["Content-Length"] = str(len(body))
        connection: http.client.HTTPConnection
        if self.scheme == "https":
            # Certificates are judged separately by tls(); a bad one should not hide everything else.
            connection = http.client.HTTPSConnection(self.hostname, self.port, timeout=self.timeout,
                                                     context=ssl._create_unverified_context())
        else:
            connection = http.client.HTTPConnection(self.hostname, self.port, timeout=self.timeout)
        started = time.monotonic()
        try:
            connection.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
            for name, value in sent.items():
                connection.putheader(name, value)
            connection.endheaders(body)
            response = connection.getresponse()
            data = b"" if method == "HEAD" else response.read(MAX_BODY)
            pairs = [(name.lower(), value) for name, value in response.getheaders()]
            if self.keep_cookies:
                self._remember(pairs)
            return {"method": method, "path": path, "status": response.status, "reason": response.reason,
                    "pairs": pairs, "headers": dict(pairs), "text": data.decode("utf-8", "replace"),
                    "ms": round((time.monotonic() - started) * 1000, 1), "sent": sent,
                    "body": (body or b"").decode("utf-8", "replace")}
        except (OSError, http.client.HTTPException, ValueError) as error:
            return {"method": method, "path": path, "status": 0, "reason": "", "pairs": [], "headers": {},
                    "text": "", "ms": 0.0, "sent": sent, "body": "", "error": f"{type(error).__name__}: {error}"}
        finally:
            connection.close()


def exchange(reply: dict[str, Any], excerpt: int = 0) -> str:
    """Request and response as text for evidence. Unlisted headers and cookie values are left out."""
    lines = [f"{reply['method']} {reply['path']} HTTP/1.1"]
    for name, value in reply["sent"].items():
        if name == "Cookie":
            value = "; ".join(f"{part.partition('=')[0]}=[REDACTED]" for part in value.split("; "))
        lines.append(f"{name}: {'Bearer [REDACTED]' if name == 'Authorization' else value}")
    if reply["body"]:
        lines += ["", reply["body"][:500]]
    lines += ["", f"HTTP/1.1 {reply['status']} {reply['reason']}" if reply["status"] else reply.get("error", "")]
    for name, value in reply["pairs"]:
        if name == "set-cookie":
            cookie, _, attributes = value.partition(";")
            lines.append(f"set-cookie: {cookie.partition('=')[0]}=[REDACTED];{attributes}")
        elif name in SHOWN_HEADERS:
            lines.append(f"{name}: {value[:500]}")
    if excerpt and reply["text"]:
        lines += ["", reply["text"][:excerpt]]
    return redact("\n".join(lines))


def cookies(reply: dict[str, Any]) -> list[dict[str, Any]]:
    found = []
    for name, value in reply["pairs"]:
        if name != "set-cookie":
            continue
        first, *rest = value.split(";")
        attributes = {part.partition("=")[0].strip().lower(): part.partition("=")[2].strip() for part in rest}
        cookie, _, content = first.partition("=")
        if content.strip(' "') and attributes.get("max-age") != "0":  # an emptied cookie is being deleted
            found.append({"name": cookie.strip()[:80], "secure": "secure" in attributes,
                          "httponly": "httponly" in attributes, "samesite": attributes.get("samesite", "")})
    return found


def fill(path: str, value: str = "1") -> str:
    """Put a sample value into {id}, <int:id>, :id and [id] path parameters."""
    path = re.sub(r"\{[^{}]*\}|<[^<>]*>|\[[^\[\]/]*\]|\(\?P?<[^)]*\)", value, path)
    return re.sub(r"(?<=/):[A-Za-z_]\w*\??", value, path)


# --- signing in ----------------------------------------------------------------------------------


class Forms(HTMLParser):
    """The forms and links of a page, with the values a browser would send."""

    def __init__(self, text: str) -> None:
        super().__init__()
        self.forms: list[dict[str, Any]] = []
        self.links: list[str] = []
        self._open = False
        self.feed(text)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        given = {name: value or "" for name, value in attrs}
        if tag == "a" and given.get("href"):
            self.links.append(given["href"])
        elif tag == "form":
            self.forms.append({"action": given.get("action", ""), "method": given.get("method", "get").upper(),
                               "fields": []})
            self._open = True
        elif tag in {"input", "button"} and self._open:
            kind = given.get("type", "submit" if tag == "button" else "text").lower()
            if kind not in {"checkbox", "radio"} or "checked" in given:
                self.forms[-1]["fields"].append((given.get("name", ""), kind, given.get("value", "")))

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self._open = False


def asks_password(text: str) -> bool:
    return bool(re.search(r"(?i)<input[^>]+type\s*=\s*['\"]?password", text))


def find_token(text: str) -> str:
    try:
        data = json.loads(text)
    except ValueError:
        return ""
    for part in [data, *(data.values() if isinstance(data, dict) else [])]:
        for name in ("access_token", "accessToken", "token", "jwt", "id_token"):
            if isinstance(part, dict) and isinstance(part.get(name), str):
                return str(part[name])
    return ""


def submit(client: Client, page: dict[str, Any], form: dict[str, Any], values: dict[str, str]) -> dict[str, Any] | None:
    """Send a form the way a browser would. None if it leads to another host."""
    path = client.local(form["action"] or page["path"], page["path"])
    if path is None:
        return None
    fields = {name: value for name, kind, value in form["fields"]
              if name and kind not in {"submit", "button", "reset", "file", "image"}} | values
    # Many frameworks look for the submit button's own name.
    fields |= {name: value for name, kind, value in form["fields"][::-1] if name and kind == "submit"}
    if form["method"] == "POST":
        return client.request("POST", path, {
            "Content-Type": "application/x-www-form-urlencoded", "Origin": f"{client.scheme}://{client.host}",
            "Referer": f"{client.scheme}://{client.host}{page['path']}"}, urlencode(fields).encode())
    return client.request("GET", path.partition("?")[0] + "?" + urlencode(fields))


def _differs(client: Client, path: str) -> bool:
    """Whether a page shows this client something else than an anonymous one. Random values do not count."""
    mine, other = client.follow(path), client.session().follow(path)
    texts = [re.sub(r"[\w+/=-]{16,}", "", reply["text"]) for reply in (mine, other)]
    return mine["status"] != other["status"] or texts[0] != texts[1]


def sign_in(client: Client, account: dict[str, str], password: str | None = None) -> dict[str, Any]:
    """Log `client` in through the application's own form, or with JSON if the login path has no form.

    Returns ok, found (whether there was anything to log in with), a detail, and the page reached.
    """
    values = {account["username_field"]: account["username"],
              account["password_field"]: account["password"] if password is None else password}
    page = client.follow(account["login_path"])
    before = dict(client.cookies)
    parsed = Forms(page["text"])
    form = next((form for form in parsed.forms if any(kind == "password" for _, kind, _ in form["fields"])), None)
    if form:
        names = {name for name, _, _ in form["fields"]}
        if missing := set(values) - names:
            return {"ok": False, "found": False, "detail": f"The login form has no field {', '.join(sorted(missing))}; it has "
                    f"{', '.join(sorted(filter(None, names)))}", "path": page["path"]}
        answer = submit(client, page, form, values)
        if answer is None:
            return {"ok": False, "found": False, "detail": "The login form sends the password to another host",
                    "path": page["path"]}
        reply = answer
    else:
        reply = client.request("POST", account["login_path"], {"Content-Type": "application/json"},
                               json.dumps(values).encode())
        client.token = find_token(reply["text"]) if 200 <= reply["status"] < 300 else ""
        if reply["status"] in {0, 404, 405, 501} or (200 <= reply["status"] < 300 and not client.token
                                                     and client.cookies == before):
            return {"ok": False, "found": False, "detail": f"{account['login_path']} has no HTML login form and does not "
                    "accept a JSON login", "path": page["path"]}
    status, location = reply["status"], reply["headers"].get("location")
    if location and 300 <= status < 400:
        onward = client.local(location, reply["path"])
        reply = client.follow(onward) if onward else reply
    text = account.get("success_text", "")
    if text:
        ok = text in reply["text"] or text in client.follow("/")["text"]
        detail = "" if ok else "The success text did not appear after signing in"
    else:
        # The cookies stay the same in an application that wrongly keeps the session identifier at login.
        ok = 0 < reply["status"] < 400 and not asks_password(reply["text"]) and (
            client.cookies != before or bool(client.token) or _differs(client, reply["path"]))
        detail = "" if ok else f"The application answered {status} and did not start a session"
    return {"ok": ok, "found": True, "detail": detail or f"Signed in; the application answered {status}",
            "path": reply["path"], "text": reply["text"]}


def prove_sign_in(client: Client, account: dict[str, str]) -> dict[str, Any]:
    """Sign in, and check that a wrong password does not lead to the same result."""
    wrong = sign_in(client.session(), account, "shrike-wrong-password")
    login = sign_in(client, account) | {"wrong_password": ""}
    if login["found"]:
        login["wrong_password"] = "accepted" if wrong["ok"] else "refused"
    if login["ok"] and wrong["ok"] and not account.get("success_text"):
        login |= {"ok": False, "detail": "A wrong password gave the same result as the right one, so the login cannot be "
                                         "verified. Set success_text"}
    return login


def find_witness(anonymous: Client, user: Client, paths: list[str], text: str) -> Callable[[Client], bool] | None:
    """A request that tells a signed-in client from an anonymous one, as a function."""
    for path in dict.fromkeys(paths):
        def shows(client: Client, path: str = path) -> bool:
            reply = client.request("GET", path)
            if text and text in reply["text"]:
                return True
            return not text and 200 <= reply["status"] < 300 and not asks_password(reply["text"])
        if shows(user) and not shows(anonymous):
            return shows
    return None


def sign_out(client: Client, pages: list[dict[str, Any]], endpoints: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Use the application's own logout: a form, a link, a known route, or /logout."""
    for page in pages:
        parsed = Forms(page["text"])
        for form in parsed.forms:
            if LOGOUT.search(form["action"]) and (reply := submit(client, page, form, {})):
                return reply
        for link in parsed.links:
            path = client.local(link, page["path"]) if LOGOUT.search(link) else None
            if path:
                return client.request("GET", path)
    known = [(item["method"], item["path"]) for item in endpoints if LOGOUT.search(item["path"])]
    for method, path in [*known, ("POST", "/logout"), ("GET", "/logout")]:
        reply = client.request("POST" if method == "POST" else "GET", path, None, b"" if method == "POST" else None)
        if reply["status"] not in {0, 404, 405}:
            return reply
    return None


def check_session(anonymous: Client, account: dict[str, str], endpoints: list[dict[str, Any]],
                  secrets: list[str]) -> dict[str, Any]:
    """Log in, compare protected pages with and without the session, then check the session's life cycle."""
    result: dict[str, Any] = {"pages": [], "endpoints": [], "wrong_password": "", "fixation": "", "logout": ""}
    user = anonymous.session()
    first = user.follow(account["login_path"])
    planted = dict(user.cookies)  # what an attacker could have given the victim before the login
    login = prove_sign_in(user, account)
    secrets += [form for value in [*planted.values(), *user.cookies.values(), user.token] if len(value) >= 6
                for form in disguises(value)]
    result |= {name: login[name] for name in ("ok", "found", "detail", "wrong_password")}
    if not result["ok"]:
        return result
    home = user.request("GET", "/")
    protected = [item["path"] for item in endpoints if item.get("auth") and item["method"] in {"GET", "ANY", "*"}
                 and not UNSAFE.search(item["path"])][:50]
    for path in protected:
        reply, refused = user.request("GET", fill(path)), anonymous.request("GET", fill(path))
        result["pages"].append(reply)
        result["endpoints"].append({
            "path": path, "status": reply["status"], "asks": asks_password(reply["text"]) or
            300 <= reply["status"] < 400, "anonymous": refused["status"], "exchange": exchange(reply),
            "refused": refused["status"] in {401, 403} or 300 <= refused["status"] < 400
            or asks_password(refused["text"])})
    witness = find_witness(anonymous, user, [*map(fill, protected), login["path"], "/"], account.get("success_text", ""))
    if witness is None:
        return result | {"fixation": "unknown", "logout": "unknown"}
    if not planted:
        result["fixation"] = "none before login"
    else:
        result["fixation"] = "kept" if witness(anonymous.session(planted)) else "renewed"

    # Logging out comes last and on a session of its own: some applications end every session of the account.
    leaving = anonymous.session()
    landed = sign_in(leaving, account)
    kept = anonymous.session(leaving.cookies, leaving.token)
    secrets += [form for value in [*leaving.cookies.values(), leaving.token] if len(value) >= 6
                for form in disguises(value)]
    if not landed["ok"] or not witness(kept):
        return result | {"logout": "unknown"}
    pages = [{"path": landed["path"], "text": landed["text"]}, home, first]
    left = sign_out(leaving, pages, endpoints)
    if left is None:
        result["logout"] = "not found"
    elif left["status"] >= 400 or (not leaving.token and witness(leaving)):
        result["logout"] = "failed"  # refused, for example by CSRF protection that needs a script
    else:
        result["logout"] = "still valid" if witness(kept) else "ended"
        result["logout_path"], result["logout_exchange"] = left["path"], exchange(left)
    return result


# --- readiness -----------------------------------------------------------------------------------


def wait(spec: dict[str, Any]) -> dict[str, Any]:
    """Poll candidate URLs, best first, until one answers. Also waits for plain TCP services."""
    deadline = time.monotonic() + spec["seconds"]
    settle: float | None = None
    best: dict[str, Any] | None = None
    pending = list(spec.get("tcp", []))
    while time.monotonic() < deadline:
        for item in list(pending):
            try:
                socket.create_connection((item[0], item[1]), 2).close()
                pending.remove(item)
            except OSError:
                pass
        answers = []
        for rank, url in enumerate(spec.get("urls", [])):
            if best and rank >= best["rank"]:
                break
            reply = Client(url, timeout=3).request("GET", "/")
            # 502 and 503 usually come from a proxy whose backend is still starting.
            if reply["status"] and reply["status"] not in {502, 503}:
                answers.append({"url": url, "status": reply["status"], "rank": rank})
                break
        if answers:
            best = answers[0]
            settle = settle or time.monotonic() + spec.get("settle", 10)
        if not pending and (not spec.get("urls") or (best and (
                best["rank"] == 0 or time.monotonic() > (settle or 0)))):
            break
        time.sleep(0.5)
    if best:
        client = Client(best["url"], timeout=5)
        for path in [*spec.get("health", []), *HEALTH]:
            reply = client.request("GET", path)
            if reply["status"] == 200 and "<html" not in reply["text"].lower():  # not a single-page app's catch-all
                best["health"] = path
                break
        pages = ["/", *(path for path in spec.get("pages", []) if not UNSAFE.search(path))]
        best["html"] = any("html" in client.follow(path)["headers"].get("content-type", "") for path in pages[:20])
    return {"ready": best, "pending": pending}


# --- security configuration ----------------------------------------------------------------------


def tls(client: Client) -> dict[str, Any] | None:
    if client.scheme != "https":
        return None
    context = ssl.create_default_context()
    name = client.host.rsplit(":", 1)[0].strip("[]")
    try:
        with socket.create_connection((client.hostname, client.port), 10) as raw, \
                context.wrap_socket(raw, server_hostname=name) as secure:
            return {"version": secure.version(), "error": ""}
    except (OSError, ValueError) as error:
        return {"version": None, "error": str(error)[:300]}


def passive(client: Client, spec: dict[str, Any], account: dict[str, str] | None = None,
            secrets: list[str] | None = None) -> dict[str, Any]:
    home = client.request("GET", "/")
    if not home["status"]:
        return {"reachable": False, "error": home.get("error", "")}
    result: dict[str, Any] = {"reachable": True, "pages": [], "errors": [], "listings": [], "files": [],
                              "debug": [], "auth": [], "cors": [], "tls": tls(client)}
    endpoints = spec.get("endpoints", [])
    gets = [item["path"] for item in endpoints if item["method"] in {"GET", "ANY", "*"}
            and not UNSAFE.search(item["path"])]
    replies = [home]
    for path in dict.fromkeys(map(fill, gets)):
        if path != "/" and len(replies) < spec.get("max_pages", 25):
            replies.append(client.request("GET", path))
    result["skipped"] = [item["path"] for item in endpoints if UNSAFE.search(item["path"])]
    missing = client.request("GET", MISSING)
    result["asks_password"] = any(asks_password(reply["text"]) for reply in replies)
    # Last, because it logs out; its pages are judged together with the anonymous ones.
    session = check_session(client, account, endpoints, secrets if secrets is not None else []) if account else None
    signed_in = session.pop("pages") if session else []
    result["session"] = session
    for reply in [*replies, missing, *signed_in]:
        if reply["status"]:
            result["pages"].append({
                "path": reply["path"], "status": reply["status"], "cookies": cookies(reply),
                "html": "text/html" in reply["headers"].get("content-type", ""),
                "headers": {k: v[:2000] for k, v in reply["headers"].items() if k in SHOWN_HEADERS},
                "exchange": exchange(reply)})

    # Error handling: a missing page, a value of the wrong type, and an undecodable query.
    odd = [client.request("GET", "/?shrike=%ff%fe")]
    odd += [client.request("GET", fill(path, "shrike-not-a-number")) for path in gets if fill(path) != path][:10]
    for reply in [*replies, missing, *signed_in, *odd]:
        for name, pattern in TRACES:
            match = re.search(pattern, reply["text"])
            if match:
                start = max(0, match.start() - 200)
                result["errors"].append({
                    "path": reply["path"], "status": reply["status"], "kind": name,
                    "exchange": exchange(reply) + "\n\n" + redact(reply["text"][start:match.end() + 600])})
                break

    # A catch-all route answers 200 to anything, so a match needs content that only the real file has.
    for table, key in ((FILES, "files"), (DEBUG, "debug")):
        for path, name, pattern in table:
            reply = client.request("GET", path)
            if reply["status"] == 200 and reply["text"] != missing["text"] and re.search(pattern, reply["text"]):
                result[key].append({"path": path, "kind": name, "exchange": exchange(reply)})
    folders = {"/static/", "/assets/", "/uploads/", "/files/", "/media/", "/images/", "/backup/"}
    for path in ["/", *sorted(folders)]:
        reply = client.request("GET", path)
        if reply["status"] == 200 and LISTING.search(reply["text"]):
            result["listings"].append({"path": path, "exchange": exchange(reply)})

    for path in list(dict.fromkeys(["/", *[p for p in map(fill, gets) if p.startswith("/api")][:3]])):
        for origin in (ORIGIN, "null"):
            reply = client.request("GET", path, {"Origin": origin})
            allowed = reply["headers"].get("access-control-allow-origin", "")
            if allowed in {origin, "*"}:
                result["cors"].append({
                    "path": path, "origin": origin, "allowed": allowed, "exchange": exchange(reply),
                    "credentials": reply["headers"].get("access-control-allow-credentials", "").lower() == "true"})

    trace = client.request("TRACE", "/", {"X-Shrike-Echo": "shrike-trace-marker"})
    result["trace"] = {"enabled": trace["status"] == 200 and "shrike-trace-marker" in trace["text"],
                       "exchange": exchange(trace)}
    options = client.request("OPTIONS", "/")
    result["allow"] = {"methods": options["headers"].get("allow", ""), "exchange": exchange(options)}

    for item in endpoints:
        if not item.get("auth") or len(result["auth"]) >= 50:
            continue
        if item["method"] not in {"GET", "ANY", "*"} or UNSAFE.search(item["path"]):
            continue
        reply = client.request("GET", fill(item["path"]))
        login = reply["status"] == 200 and asks_password(reply["text"])
        result["auth"].append({"method": "GET", "path": item["path"], "status": reply["status"], "login": login,
                               "catch_all": reply["text"] == home["text"] or reply["text"] == missing["text"],
                               "exchange": exchange(reply)})
    last = client.request("GET", "/")
    result["alive_after"] = bool(last["status"])
    result["last_error"] = last.get("error", "")
    return result


# --- API contract --------------------------------------------------------------------------------


def deref(schema: Any, root: dict[str, Any], depth: int = 0) -> dict[str, Any]:
    """Follow local references only. External ones are treated as "anything"."""
    while isinstance(schema, dict) and "$ref" in schema and depth < 20:
        reference = str(schema["$ref"])
        node: Any = root if reference.startswith("#/") else {}
        for key in reference[2:].split("/") if reference.startswith("#/") else []:
            key = key.replace("~1", "/").replace("~0", "~")
            node = node.get(key, {}) if isinstance(node, dict) else {}
        schema, depth = node, depth + 1
    return schema if isinstance(schema, dict) else {}


KINDS: dict[str, tuple[type, ...]] = {"object": (dict,), "array": (list,), "string": (str,), "boolean": (bool,),
                                      "integer": (int,), "number": (int, float), "null": (type(None),)}


def mismatch(value: Any, schema: Any, root: dict[str, Any], where: str = "body", depth: int = 0) -> str:
    """First difference between a value and its schema, or "". Covers the keywords APIs commonly use."""
    schema = deref(schema, root)
    if not schema or depth > 12:
        return ""
    if value is None and (schema.get("nullable") or schema.get("x-nullable")):
        return ""
    for part in schema.get("allOf") or []:
        if problem := mismatch(value, part, root, where, depth + 1):
            return problem
    for key in ("anyOf", "oneOf"):
        options = schema.get(key) or []
        if options and all(mismatch(value, option, root, where, depth + 1) for option in options):
            return f"{where} matches none of the {key} alternatives"
    kinds = schema.get("type")
    if kinds:
        names = kinds if isinstance(kinds, list) else [kinds]
        fits = any(isinstance(value, KINDS.get(str(name), (object,))) and not (
            isinstance(value, bool) and name in {"integer", "number"}) for name in names)
        if not fits and not (isinstance(value, float) and value.is_integer() and "integer" in names):
            return f"{where} should be {' or '.join(map(str, names))} but is {type(value).__name__}"
    if "enum" in schema and value not in schema["enum"]:
        return f"{where} is not one of the documented values"
    if isinstance(value, dict):
        for name in schema.get("required") or []:
            if name not in value:
                return f"{where}.{name} is required but missing"
        for name, child in (schema.get("properties") or {}).items():
            if name in value and (problem := mismatch(value[name], child, root, f"{where}.{name}", depth + 1)):
                return problem
    if isinstance(value, list) and "items" in schema:
        for index, item in enumerate(value[:20]):
            if problem := mismatch(item, schema["items"], root, f"{where}[{index}]", depth + 1):
                return problem
    return ""


def sample(schema: Any, root: dict[str, Any], depth: int = 0) -> Any:
    """A plausible value for a schema, built from its own examples where it has any."""
    schema = deref(schema, root)
    for key in ("example", "default"):
        if key in schema:
            return schema[key]
    if schema.get("enum"):
        return schema["enum"][0]
    for key in ("allOf", "anyOf", "oneOf"):
        if schema.get(key) and depth < 6:
            parts = [sample(part, root, depth + 1) for part in schema[key]]
            if key == "allOf" and all(isinstance(part, dict) for part in parts):
                return {name: value for part in parts for name, value in part.items()}
            return parts[0]
    kind = schema.get("type")
    kind = next((item for item in kind if item != "null"), None) if isinstance(kind, list) else kind
    if kind == "object" or "properties" in schema:
        wanted = schema.get("required") or []
        return {name: sample(child, root, depth + 1) for name, child in (schema.get("properties") or {}).items()
                if name in wanted and depth < 6}
    if kind == "array":
        return [sample(schema.get("items"), root, depth + 1)] if schema.get("minItems") else []
    if kind in {"integer", "number"}:
        return max(1, schema.get("minimum") or 1)
    if kind == "boolean":
        return True
    formats = {"email": "shrike@example.com", "date": "2024-01-01", "date-time": "2024-01-01T00:00:00Z",
               "uuid": "00000000-0000-4000-8000-000000000001", "uri": "https://example.com/"}
    return formats.get(schema.get("format", ""), "shrike".ljust(schema.get("minLength") or 0, "x"))


def wrong_type(schema: dict[str, Any]) -> Any:
    return "shrike-not-a-number" if schema.get("type") in {"integer", "number", "boolean", "array", "object"} \
        else {"shrike": ["wrong", "type"]}


def find_spec(client: Client) -> tuple[dict[str, Any] | None, str]:
    for path in ("/openapi.json", "/swagger.json", "/v3/api-docs", "/api/openapi.json", "/api-docs"):
        reply = client.request("GET", path)
        if reply["status"] == 200:
            try:
                data = json.loads(reply["text"])
            except ValueError:
                continue
            if isinstance(data, dict) and isinstance(data.get("paths"), dict):
                return data, path
    return None, ""


def _secured(rules: Any) -> bool:
    """An empty rule among the alternatives means that signing in is optional."""
    return isinstance(rules, list) and bool(rules) and {} not in rules


def operations(spec: dict[str, Any]) -> list[dict[str, Any]]:
    """Flatten OpenAPI 2 and 3 into method, path, parameters, JSON body schema and responses."""
    prefix = str(spec.get("basePath") or "")
    servers = spec.get("servers") or []
    if servers and isinstance(servers[0], dict):
        prefix = urlsplit(str(servers[0].get("url", ""))).path  # only the path: the host is never taken from a file
    prefix = "" if "{" in prefix else prefix.rstrip("/")
    found = []
    for path, item in spec["paths"].items():
        item = deref(item, spec)
        for method, operation in item.items():
            if method.lower() not in {"get", "post", "put", "patch", "delete"} or not isinstance(operation, dict):
                continue
            parameters = [deref(p, spec) for p in [*(item.get("parameters") or []),
                                                   *(operation.get("parameters") or [])]]
            body = deref(operation.get("requestBody"), spec)
            schema = next((media.get("schema") for kind, media in (body.get("content") or {}).items()
                           if "json" in kind and isinstance(media, dict)), None)
            schema = schema or next((p.get("schema") for p in parameters if p.get("in") == "body"), None)
            found.append({"method": method.upper(), "path": prefix + str(path), "parameters": parameters,
                          "body": schema, "body_required": bool(body.get("required")) or bool(
                              deref(schema, spec).get("required")),
                          "responses": operation.get("responses") or {},
                          "secured": _secured(operation.get("security", spec.get("security")))})
    return found


def build_url(operation: dict[str, Any], root: dict[str, Any], override: str = "") -> str:
    path, query = operation["path"], {}
    for parameter in operation["parameters"]:
        name, place = str(parameter.get("name", "")), parameter.get("in")
        value = parameter.get("example", sample(parameter.get("schema") or parameter, root))
        if name == override:
            value = "shrike-not-a-number"
        if place == "path":
            path = path.replace(f"{{{name}}}", quote(str(value), safe=""))
        elif place == "query" and (parameter.get("required") or name == override):
            query[name] = value
    return fill(path) + (f"?{urlencode(query)}" if query else "")


def documented(responses: dict[str, Any], status: int) -> dict[str, Any] | None:
    for key in (str(status), f"{status // 100}XX", f"{status // 100}xx", "default"):
        if key in responses:
            return responses[key]
    return None


class Cases:
    def __init__(self) -> None:
        self.items: list[dict[str, Any]] = []

    def add(self, method: str, path: str, title: str, category: str, status: str, detail: str,
            reply: dict[str, Any], problem: str = "") -> None:
        """`problem` names the kind of defect, for failed cases only."""
        self.items.append({"method": method, "path": path, "title": title, "category": category, "status": status,
                           "detail": redact(detail), "problem": problem, "code": reply["status"], "ms": reply["ms"],
                           "exchange": exchange(reply, 600)})

    def rejects(self, method: str, path: str, title: str, category: str, reply: dict[str, Any],
                accepted: str) -> None:
        """Bad input must be refused with a 4xx. `accepted` is the case status when it is accepted instead."""
        code = reply["status"]
        if code >= 500 or not code:
            self.add(method, path, title, category, "failed", f"Server error {code or reply.get('error')}", reply,
                     "server_error")
        elif code in {401, 403}:
            self.add(method, path, title, category, "blocked", f"Answered {code}; credentials are needed", reply)
        elif code >= 400:
            self.add(method, path, title, category, "passed", f"Rejected with {code}", reply)
        else:
            self.add(method, path, title, category, accepted, f"Answered {code} instead of rejecting it", reply,
                     "invalid_accepted" if accepted == "failed" else "")


def contract(client: Client, spec: dict[str, Any], account: dict[str, str] | None = None,
             secrets: list[str] | None = None) -> dict[str, Any]:
    anonymous, first = client, client.request("GET", "/")
    if not first["status"]:
        return {"reachable": False, "error": first.get("error", "")}
    login = None
    if account:
        client = anonymous.session()
        login = prove_sign_in(client, account)
        login.pop("text", None)
        if secrets is not None:
            secrets += [form for value in [*client.cookies.values(), client.token] if len(value) >= 6
                        for form in disguises(value)]
        if not login["ok"]:
            client = anonymous
    cases, limit = Cases(), spec.get("max_operations", 60)
    root, source = spec.get("openapi"), spec.get("openapi_file", "")
    live, live_path = find_spec(client)
    if not root and live:
        root, source = live, live_path
    skipped: list[str] = []
    known: list[dict[str, Any]] = operations(root) if root else [
        {"method": item["method"], "path": item["path"], "parameters": [], "body": None, "body_required": False,
         "responses": {}, "secured": item.get("auth", False)} for item in spec.get("endpoints", [])]
    for operation in known[:limit]:
        method, path = operation["method"], operation["path"]
        if (UNSAFE if method == "GET" else RISKY).search(path) or method == "DELETE":
            skipped.append(f"{method} {path}")
        elif method == "GET":
            _check_get(client, operation, root or {}, cases)
            if root and operation["secured"]:
                _check_refused(anonymous, operation, root, cases)
        elif method in {"POST", "PUT", "PATCH"}:
            if spec.get("write"):
                _check_write(client, operation, root or {}, cases)
            else:
                skipped.append(f"{method} {path}")
    for path in list(dict.fromkeys(op["path"] for op in known[:limit]))[:10]:
        reply = client.request("SHRIKE", fill(path))
        cases.rejects("SHRIKE", path, f"Unknown method on {path}", "negative",
                      reply if reply["status"] != 501 else reply | {"status": 405}, "partial")
    graphql = [path for path in dict.fromkeys([*spec.get("graphql", []), *(["/graphql"] if spec.get("write") else [])]) if path.startswith("/")]
    introspection = None
    for path in graphql[:3]:
        body = json.dumps({"query": "{__schema{queryType{name}}}"}).encode()
        reply = client.request("POST", path, {"Content-Type": "application/json"}, body)
        if reply["status"] == 200 and '"queryType"' in reply["text"]:
            introspection = {"path": path, "exchange": exchange(reply, 300)}
            break
    last = client.request("GET", "/")
    return {"reachable": True, "alive_after": bool(last["status"]), "last_error": last.get("error", ""),
            "source": source, "live_spec": live_path, "operations": len(known), "cases": cases.items,
            "skipped": skipped, "graphql": introspection, "login": login}


def _check_refused(anonymous: Client, operation: dict[str, Any], root: dict[str, Any], cases: Cases) -> None:
    path = operation["path"]
    reply = anonymous.request("GET", build_url(operation, root))
    title, code = f"GET {path} without credentials", reply["status"]
    if 200 <= code < 300 and not asks_password(reply["text"]):
        cases.add("GET", path, title, "negative", "failed", f"Answered {code}, but the description requires credentials",
                  reply, "unprotected")
    elif code in {401, 403} or 300 <= code < 400 or asks_password(reply["text"]):
        cases.add("GET", path, title, "negative", "passed", f"Refused with {code}", reply)


def _check_get(client: Client, operation: dict[str, Any], root: dict[str, Any], cases: Cases) -> None:
    path, responses = operation["path"], operation["responses"]
    reply = client.request("GET", build_url(operation, root), {"Accept": "application/json, */*;q=0.5"})
    code, title = reply["status"], f"GET {path}"
    kind = reply["headers"].get("content-type", "").partition(";")[0].strip().lower()
    described = documented(responses, code) if responses else None
    if code >= 500 or not code:
        cases.add("GET", path, title, "api", "failed", f"Server error {code or reply.get('error')}", reply,
                  "server_error")
    elif code in {401, 403}:
        cases.add("GET", path, title, "api", "blocked", f"Answered {code}; credentials are needed", reply)
    elif responses and described is None and not (code == 404 and "{" in path):
        cases.add("GET", path, title, "api", "failed", f"Status {code} is not documented", reply, "undocumented")
    else:
        problem = ""
        described = deref(described, root)
        content = described.get("content") or {}
        schema = described.get("schema")
        if content:
            media = next((v for k, v in content.items() if k.lower() == kind or k == "*/*"), None)
            if media is None:
                problem = f"Content type {kind or 'missing'} is not documented"
            schema = (media or {}).get("schema")
        if not problem and schema and "json" in (kind or "json"):
            try:
                problem = mismatch(json.loads(reply["text"]), schema, root)
            except ValueError:
                problem = "Response is not valid JSON"
        elif not problem and "json" in kind and reply["text"]:
            try:
                json.loads(reply["text"])
            except ValueError:
                problem = "Response is labelled JSON but does not parse"
        if len(reply["text"]) >= MAX_BODY:
            problem = ""  # cut off by our own limit
        cases.add("GET", path, title, "api", "failed" if problem else "passed", problem or f"Answered {code}", reply,
                  "schema" if problem else "")
    typed = [p for p in operation["parameters"] if p.get("in") in {"path", "query"}
             and deref(p.get("schema") or p, root).get("type") in {"integer", "number"}]
    for parameter in typed[:3]:
        name = str(parameter.get("name"))
        reply = client.request("GET", build_url(operation, root, name))
        cases.rejects("GET", path, f"GET {path} with text for numeric {name}", "negative", reply, "failed")
    if not operation["parameters"] and fill(path) != path:
        reply = client.request("GET", fill(path, "shrike-not-a-number"))
        cases.rejects("GET", path, f"GET {path} with an unusual identifier", "negative", reply, "partial")


def _check_write(client: Client, operation: dict[str, Any], root: dict[str, Any], cases: Cases) -> None:
    """Send only bodies that a correct API must refuse, so nothing should be stored."""
    method, path, schema = operation["method"], operation["path"], operation["body"]
    url, headers = build_url(operation, root), {"Content-Type": "application/json"}
    # Without a documented JSON body the endpoint may legitimately ignore what is sent.
    accepted = "failed" if schema else "partial"
    reply = client.request(method, url, headers, b'{"shrike": ')
    cases.rejects(method, path, f"{method} {path} with malformed JSON", "negative", reply, accepted)
    if not schema:
        return
    resolved = deref(schema, root)
    valid = sample(resolved, root)
    if not isinstance(valid, dict):
        reply = client.request(method, url, headers, json.dumps(wrong_type(resolved)).encode())
        cases.rejects(method, path, f"{method} {path} with a body of the wrong type", "negative", reply, "failed")
        return
    if operation["body_required"] and valid:
        reply = client.request(method, url, headers, b"{}")
        cases.rejects(method, path, f"{method} {path} without required fields", "negative", reply, "failed")
    properties = resolved.get("properties") or {}
    name = next((n for n in valid if deref(properties.get(n), root).get("type")), None)
    if name:
        body = valid | {name: wrong_type(deref(properties[name], root))}
        reply = client.request(method, url, headers, json.dumps(body).encode())
        cases.rejects(method, path, f"{method} {path} with the wrong type for {name}", "negative", reply, "failed")


# --- access rules --------------------------------------------------------------------------------

# Records whose creation would make another login or key are left alone.
ACCOUNTS = re.compile(r"(?i)user|account|member|register|sign-?_?(up|in)|log-?_?in|session|token|auth|password|key")
HASHED = re.compile(r"^(?:\$(?:2[abxy]?|argon2(?:id|i|d)|scrypt|pbkdf2[\w-]{0,20}|[156y])\$|pbkdf2[:_]|scrypt:|argon2|bcrypt)"
                    r"|^\{S?SHA\d{0,3}\}|^[0-9a-fA-F]{32,128}$")
STRONG_HASH = re.compile(r"^(?:\$(?:2[abxy]?|argon2(?:id|i|d)|scrypt|pbkdf2[\w-]{0,20})\$|pbkdf2[:_]|scrypt:).{12}")
PASSWORD_FIELDS = {"password", "passwd", "pwd", "passwordhash", "hashedpassword", "passhash", "pwhash", "passworddigest",
                   "encryptedpassword", "passwordsalt"}
SECRET_FIELDS = {"secret", "clientsecret", "secretkey", "apikey", "apisecret", "privatekey", "accesstoken", "refreshtoken",
                 "resettoken", "sessiontoken", "totpsecret", "otpsecret", "mfasecret", "twofactorsecret"}
RATE_HEADERS = re.compile(r"^(?:x-)?rate-?limit(?:-|$)|^retry-after$")
SCHEMA_QUERY = ("{__schema{queryType{name} types{name kind fields{name args{defaultValue type{kind}} "
                "type{kind name ofType{kind name ofType{kind name ofType{kind name}}}}}}}}")


def template(path: str) -> str:
    """The same for every spelling of a path's parameters."""
    return fill(path.partition("?")[0], "{}").rstrip("/") or "/"


def parse(reply: dict[str, Any]) -> Any:
    try:
        return json.loads(reply["text"])
    except (ValueError, RecursionError):
        return None


def secret_fields(value: Any, where: str = "", listed: bool = False, depth: int = 0) -> dict[str, str]:
    """Paths of fields that hold a password, a hash of one or a key. The values never leave this function."""
    found: dict[str, str] = {}
    if depth > 6:
        return found
    if isinstance(value, list):
        for item in value[:50]:
            found |= secret_fields(item, f"{where}[]", True, depth + 1)
    elif isinstance(value, dict):
        for key, item in list(value.items())[:200]:
            place, name = f"{where}.{str(key)[:60]}".lstrip("."), re.sub(r"[^a-z0-9]", "", str(key).lower())
            if not isinstance(item, str):
                found |= secret_fields(item, place, listed, depth + 1)
            elif STRONG_HASH.search(item) or (name in PASSWORD_FIELDS and HASHED.search(item)):
                found[place] = "password hash"
            # Labels, hints and masked values have spaces, no digit, or nothing but stars.
            elif re.search(r"\s|://|\*{3}|\.{3}|(?i:redacted|masked)", item) or not re.search(r"\d", item):
                continue
            elif name in PASSWORD_FIELDS and len(item) >= 6:
                found[place] = "password"
            elif listed and name in SECRET_FIELDS and len(item) >= 12:  # one's own key, outside a list, can be intended
                found[place] = "secret"
    return found


def _parameter(path: str) -> str:
    return re.sub(r"[{}]|:.*", "", path.rpartition("/")[2])


def find_id(reply: dict[str, Any], parameter: str, collection: str) -> str:
    """The identifier the application gave to a record it has just created."""
    data = parse(reply)
    parts = [data, *(data.values() if isinstance(data, dict) else [])]
    for name in (parameter, "id", "uuid", "_id"):
        for part in parts:
            value = part.get(name) if isinstance(part, dict) else None
            if isinstance(value, (int, str)) and not isinstance(value, bool) and re.fullmatch(r"[\w.-]{1,100}", str(value)):
                return str(value)
    path = urlsplit(reply["headers"].get("location", "")).path.rstrip("/")
    parent, _, last = path.rpartition("/")
    return last if parent.endswith(collection.rstrip("/")) and re.fullmatch(r"[\w.-]{1,100}", last) else ""


def lists_id(value: Any, parameter: str, identifier: str, depth: int = 0) -> bool:
    """Whether a list in a JSON value has an item with this identifier. Page numbers and totals are not identifiers."""
    if depth > 6 or not isinstance(value, (dict, list)):
        return False
    if isinstance(value, list) and any(
            str(item.get(name)) == identifier if isinstance(item, dict) else str(item) == identifier
            for item in value for name in (parameter, "id", "uuid", "_id")):
        return True
    return any(lists_id(item, parameter, identifier, depth + 1)
               for item in (value.values() if isinstance(value, dict) else value))


class Access:
    """Ordinary requests signed out and as each account, compared."""

    def __init__(self, anonymous: Client, users: list[Client], root: dict[str, Any]) -> None:
        self.anonymous, self.users, self.root = anonymous, users, root
        self.home, self.missing = anonymous.request("GET", "/"), anonymous.request("GET", MISSING)
        self.secrets: dict[tuple[str, str], dict[str, Any]] = {}
        self.rates: set[str] = set()
        self.api = 0

    def get(self, client: Client, path: str, name: str) -> dict[str, Any]:
        """`name` is the path as the project writes it, which stays the same from scan to scan."""
        reply = client.request("GET", path, {"Accept": "application/json, */*;q=0.5"})
        onward = client.local(reply["headers"].get("location", ""), path) if 300 <= reply["status"] < 400 else None
        if onward and onward != path and onward.rstrip("/") == path.rstrip("/"):  # only a missing or extra slash
            reply = client.request("GET", onward)
        self.look(client, reply, name)
        return reply

    def look(self, client: Client, reply: dict[str, Any], name: str) -> None:
        self.rates |= {name for name in reply["headers"] if RATE_HEADERS.search(name)}
        if "json" not in reply["headers"].get("content-type", "") or not 200 <= reply["status"] < 300:
            return
        self.api += 1
        data = parse(reply)
        if isinstance(data, dict) and {"openapi", "swagger"} & set(data):  # examples in a description are no leak
            return
        who = "signed out" if client is self.anonymous else f"account {'AB'[self.users.index(client)]}"
        for place, kind in secret_fields(data).items():
            seen = self.secrets.setdefault((name, place), {
                "path": name, "field": place, "kind": kind, "who": [], "exchange": exchange(reply)})
            if who not in seen["who"]:
                seen["who"].append(who)

    def verdict(self, reply: dict[str, Any], path: str) -> str:
        """answers, refused, or why neither can be said."""
        code = reply["status"]
        if code in {401, 403} or (0 < code < 400 and asks_password(reply["text"]) and path != "/"):
            return "refused"
        if 300 <= code < 400:
            return "refused" if re.search(r"(?i)log-?_?in|sign-?_?in|\bo?auth2?\b|\bsso\b", reply["headers"].get("location", "")) \
                else f"redirects ({code})"
        if not 200 <= code < 300:
            return f"unclear ({code or 'no response'})"
        # A single-page application answers every address with the same page.
        shell = path != "/" and "json" not in reply["headers"].get("content-type", "") and (
            reply["text"] in {self.home["text"], self.missing["text"]} - {""})
        return "unclear (same page as elsewhere)" if shell else "answers"

    def row(self, operation: dict[str, Any], url: str) -> dict[str, Any]:
        replies = [self.get(client, url, operation["path"]) for client in [self.anonymous, *self.users]]
        return {"path": operation["path"], "url": url, "needs": operation["needs"], "exchange": exchange(replies[0]),
                "seen": [self.verdict(reply, url) for reply in replies]}

    def create(self, operation: dict[str, Any], item: dict[str, Any]) -> dict[str, Any]:
        """Let account A add one record with the documented fields."""
        client, schema = self.users[0], deref(operation["body"], self.root)
        body = sample(schema, self.root)
        if body == {}:  # nothing is required, so fill in what is described
            body = sample(schema | {"required": list(schema.get("properties") or {})}, self.root)
        origin = f"{client.scheme}://{client.host}"
        reply = client.request("POST", build_url(operation, self.root), {
            "Content-Type": "application/json", "Origin": origin, "Referer": f"{origin}/"}, json.dumps(body).encode())
        found = find_id(reply, _parameter(item["path"]), operation["path"]) if 200 <= reply["status"] < 400 else ""
        problem = "" if found else f"creating a record as account A was answered with {reply['status'] or 'no response'}" + (
            "" if not 200 <= reply["status"] < 400 else " but without an identifier")
        return {"collection": operation["path"], "item": item["path"], "id": found, "problem": problem,
                "created": exchange(reply), "list": None, "needs": item["needs"]}

    def compare(self, record: dict[str, Any], proven: bool) -> dict[str, Any]:
        """Whether B can read the record. `proven`: B demonstrably has a working session."""
        url = record["item"].rpartition("/")[0] + "/" + quote(record["id"], safe="")
        mine, other, outsider = (self.get(client, url, record["item"]) for client in [*self.users, self.anonymous])

        parameter = _parameter(record["item"])

        def shown(reply: dict[str, Any]) -> bool:
            return 200 <= reply["status"] < 300 and find_id(reply, parameter, record["collection"]) == record["id"]

        def listed(client: Client) -> bool | None:
            reply = self.get(client, record["list"], record["collection"]) if record["list"] else {"status": 0}
            data = parse(reply) if 200 <= reply["status"] < 300 else None
            return None if data is None else lists_id(data, parameter, record["id"])  # a refused list says nothing

        lists = [listed(client) for client in self.users]
        result = {"url": url, "in_lists": lists, "outcome": "untested", "detail": ""}
        if not shown(mine):
            result["detail"] = f"account A cannot read its own record back ({mine['status'] or 'no response'})"
        elif shown(outsider):
            result |= {"outcome": "public", "detail": "the record can be read without signing in"}
        elif shown(other):
            size = 0 if any(secret_fields(parse(reply)) for reply in (mine, other)) else 600
            result |= {"outcome": "read", "detail": f"account B was answered with {other['status']} and the record",
                       "exchange": f"Account A creates a record\n\n{record['created']}\n\n----------\n\nAccount A reads it\n\n"
                       f"{exchange(mine, size)}\n\n----------\n\nAccount B reads the same record\n\n{exchange(other, size)}"}
        elif not proven:
            result["detail"] = "no page shows that account B is really signed in"
        elif other["status"] == 404 or self.verdict(other, url) == "refused":
            result |= {"outcome": "refused", "detail": f"account B was answered with {other['status']}"}
        else:
            result["detail"] = f"account B was answered with {other['status'] or 'no response'}, without the record"
        return result


def _reads(root: dict[str, Any] | None, endpoints: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """GET operations with who says that they need a sign-in, and POST operations with a documented body."""
    described = operations(root) if root else []
    reads = {template(item["path"]): item | {"needs": ["OpenAPI description"] if item["secured"] else []}
             for item in described if item["method"] == "GET"}
    for item in endpoints:
        if item["method"] not in {"GET", "ANY", "*"}:
            continue
        known = reads.setdefault(template(item["path"]), {
            "method": "GET", "path": item["path"], "parameters": [], "body": None, "responses": {}, "needs": []})
        if item["auth"] and "source code" not in known["needs"]:
            known["needs"].append("source code")
    return list(reads.values()), [item for item in described if item["method"] == "POST" and item["body"]]


def _address(operation: dict[str, Any], root: dict[str, Any], records: list[dict[str, Any]]) -> str:
    """The address to ask for, or "" when it needs an identifier that nobody gave."""
    path = operation["path"]
    for record in records:
        if record["id"] and (path == record["item"] or path.startswith(record["item"] + "/")):
            path = record["item"].rpartition("/")[0] + "/" + quote(record["id"], safe="") + path[len(record["item"]):]
    for parameter in operation["parameters"]:
        schema = deref(parameter.get("schema"), root)
        if parameter.get("in") == "path" and ("example" in parameter or {"example", "default", "enum"} & set(schema)):
            value = parameter.get("example", sample(schema, root))
            path = path.replace(f"{{{parameter.get('name')}}}", quote(str(value), safe=""))
    return "" if fill(path) != path else build_url(operation | {"path": path}, root)


def access(anonymous: Client, spec: dict[str, Any], accounts: list[dict[str, str]] | None = None,
           secrets: list[str] | None = None) -> dict[str, Any]:
    first = anonymous.request("GET", "/")
    if not first["status"]:
        return {"reachable": False, "error": first.get("error", "")}
    users: list[Client] = []
    logins: list[dict[str, Any]] = []
    for account in accounts or []:
        user = anonymous.session()
        login = sign_in(user, account)
        logins.append({name: login[name] for name in ("ok", "found", "detail")})
        users.append(user)
        if secrets is not None:
            secrets += [form for value in [*user.cookies.values(), user.token] if len(value) >= 6
                        for form in disguises(value)]
    if not all(login["ok"] for login in logins):
        users = []  # a comparison needs both, and one account's columns would be easy to misread
    root = spec.get("openapi") or find_spec(anonymous)[0]
    check = Access(anonymous, users, root or {})
    reads, writes = _reads(root, spec.get("endpoints", []))
    skipped = [item["path"] for item in reads if UNSAFE.search(item["path"])]
    reads = [item for item in reads if not UNSAFE.search(item["path"])]
    result: dict[str, Any] = {"reachable": True, "logins": logins, "skipped": skipped, "total": len(reads),
                              "asks_password": asks_password(first["text"]), "records": [], "left_alone": [], "unread": []}

    records: list[dict[str, Any]] = []
    for operation in writes if len(users) == 2 else []:
        item = next((read for read in reads if template(read["path"]) == template(operation["path"]) + "/{}"
                     and read["path"].endswith("}")), None)
        if item is None or fill(operation["path"]) != operation["path"]:
            result["unread"].append(operation["path"])
            continue
        if RISKY.search(operation["path"]) or ACCOUNTS.search(operation["path"]) or len(records) >= 5:
            result["left_alone"].append(operation["path"])
            continue
        record = check.create(operation, item)
        listing = next((read for read in reads if template(read["path"]) == template(operation["path"])), None)
        record["list"] = build_url(listing, root or {}) if listing else None
        records.append(record)

    chosen = [(item, _address(item, root or {}, records)) for item in reads[:spec.get("max_endpoints", 100)]]
    result["rows"] = [check.row(item, url) for item, url in chosen if url]
    result["no_identifier"] = [{"path": item["path"], "needs": item["needs"]} for item, url in chosen if not url]
    # B is signed in for certain only where it gets an answer that a signed-out visitor does not get.
    proven = len(users) == 2 and any(row["seen"][0] == "refused" and row["seen"][2] == "answers" for row in result["rows"])
    for record in records:
        result["records"].append(record | (check.compare(record, proven) if record["id"] else {
            "url": record["collection"], "outcome": "untested", "detail": record["problem"], "in_lists": []}))
    result["graphql"] = [graphql(check, path) for path in spec.get("graphql", [])[:3]]
    result |= {"secrets": list(check.secrets.values()), "rate_headers": sorted(check.rates), "json_replies": check.api}
    last = anonymous.request("GET", "/")
    return result | {"alive_after": bool(last["status"]), "last_error": last.get("error", "")}


def _core(kind: Any) -> dict[str, Any]:
    """A GraphQL type without its list and non-null wrappers."""
    while isinstance(kind, dict) and kind.get("ofType"):
        kind = kind["ofType"]
    return kind if isinstance(kind, dict) else {}


def _free(field: dict[str, Any]) -> bool:
    """Whether a field can be asked for without arguments."""
    return not any((arg.get("type") or {}).get("kind") == "NON_NULL" and arg.get("defaultValue") is None
                   for arg in field.get("args") or [])


def graphql_queries(schema: dict[str, Any]) -> list[str]:
    """Up to three small valid queries, built from the server's own description."""
    types = {item.get("name"): item for item in schema.get("types") or []}
    name = (schema.get("queryType") or {}).get("name")
    queries = []
    for field in (types.get(name) or {}).get("fields") or []:
        if not re.fullmatch(r"\w{1,100}", field["name"]) or not _free(field) or RISKY.search(field["name"]) or UNSAFE.search(field["name"]):
            continue
        core = _core(field.get("type"))
        inner = ""
        if core.get("kind") not in {"SCALAR", "ENUM"}:
            plain = [item["name"] for item in (types.get(core.get("name")) or {}).get("fields") or []
                     if re.fullmatch(r"\w{1,100}", item["name"]) and _free(item) and _core(item.get("type")).get("kind") in {"SCALAR", "ENUM"}]
            inner = f"{{{' '.join(plain[:5]) if core.get('kind') == 'OBJECT' and plain else '__typename'}}}"
        queries.append(f"{{{field['name']}{inner}}}")
    return queries[:3]


def graphql(check: Access, path: str) -> dict[str, Any]:
    """Valid queries must work, and a faulty one must not show the inside of the server."""
    client = check.users[0] if check.users else check.anonymous

    def ask(query: str) -> dict[str, Any]:
        reply = client.request("POST", path, {"Content-Type": "application/json"}, json.dumps({"query": query}).encode())
        check.look(client, reply, path)
        return reply

    result: dict[str, Any] = {"path": path, "found": True, "described": False, "cut": False, "queries": [],
                              "traces": []}
    described = ask(SCHEMA_QUERY)
    if described["status"] in {0, 404, 405, 501}:
        return result | {"found": False}
    replies = []
    result["cut"] = len(described["text"]) >= MAX_BODY
    try:
        queries = graphql_queries(parse(described)["data"]["__schema"])
        result["described"] = True
    except (AttributeError, KeyError, TypeError):  # introspection is off, or the answer has another shape
        queries = []
    if queries:
        for query in queries:
            reply = ask(query)
            replies.append(reply)
            answer = parse(reply)
            errors = answer.get("errors") if isinstance(answer, dict) else None
            refused = reply["status"] in {401, 403} or (errors and re.search(
                r"(?i)unauth|forbidden|permission|not authori[sz]ed|log ?in|sign ?in", json.dumps(errors)))
            works = reply["status"] == 200 and isinstance(answer, dict) and bool(answer.get("data")) and not errors
            status = "passed" if works else "blocked" if refused else "failed" if reply["status"] >= 500 else "partial"
            result["queries"].append({"query": query, "status": status, "exchange":
                                      exchange(reply, 0 if secret_fields(answer) else 600), "detail":
                                      f"Answered {reply['status']}" + (" with errors" if errors else "")})
    replies += [ask("{shrikeUnknownField}"), ask("{")]
    for reply in replies:
        kind = next((name for name, pattern in TRACES if re.search(pattern, reply["text"])), "")
        if kind or re.search(r'"(?:stacktrace|stackTrace|debugMessage)"\s{0,5}:\s{0,5}[\["]\s{0,20}"?[^\s"\]]', reply["text"]):
            result["traces"].append({"kind": kind or "stack trace field", "exchange": exchange(reply, 1200)})
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["wait", "passive", "contract", "access"])
    parser.add_argument("--input", required=True)
    parser.add_argument("--base")
    parser.add_argument("--host")
    parser.add_argument("--account", help="File with the test account, or a list of them. It is deleted as soon as it has been read")
    options = parser.parse_args()
    with open(options.input, encoding="utf-8") as handle:
        spec = json.load(handle)
    account: Any = None
    secrets: list[str] = []
    if options.account:
        with open(options.account, encoding="utf-8") as handle:
            account = json.load(handle)
        os.unlink(options.account)
        for item in account if isinstance(account, list) else [account]:
            secrets += disguises(item["password"]) + disguises(f"{item['username']}:{item['password']}")
    try:
        if options.mode == "wait":
            result = wait(spec)
        else:
            checks: dict[str, Callable[..., dict[str, Any]]] = {
                "passive": passive, "contract": contract, "access": access}
            result = checks[options.mode](Client(options.base, options.host), spec, account, secrets)
    except Exception as error:  # noqa: BLE001
        # A traceback could quote a value from the application or the account.
        print(mask(redact(f"{type(error).__name__}: {error}"), secrets), file=sys.stderr)
        return 1
    json.dump(mask(result, sorted(set(secrets), key=len, reverse=True)), sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
