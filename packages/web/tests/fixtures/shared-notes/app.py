"""Notes of two users. The deliberate flaw: a note is looked up without asking whose it is. Run it only in a container."""

import hashlib
import json
import secrets
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CHECK_OWNER = False
USERS = {"ann": "@HASH_A@", "ben": "@HASH_B@"}  # tests put the hashes of made-up passwords here
SESSIONS = {}
NOTES = {}


class Handler(BaseHTTPRequestHandler):
    def reply(self, status, data):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def body(self):
        try:
            data = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
        except ValueError:
            return {}
        return data if isinstance(data, dict) else {}

    def user(self):
        return SESSIONS.get(self.headers.get("Authorization", "").removeprefix("Bearer "))

    def do_GET(self):
        user, path = self.user(), self.path.partition("?")[0]
        if path in {"/", "/api/status"}:
            self.reply(200, {"status": "ok"})
        elif not path.startswith("/api/notes"):
            self.reply(404, {"error": "not found"})
        elif not user:
            self.reply(401, {"error": "sign in first"})
        elif path == "/api/notes":
            self.reply(200, [note for note in NOTES.values() if note["owner"] == user])
        else:
            note = NOTES.get(path.rpartition("/")[2])
            visible = note and (note["owner"] == user or not CHECK_OWNER)
            self.reply(200 if visible else 404, note if visible else {"error": "not found"})

    def do_POST(self):
        data, user = self.body(), self.user()
        if self.path == "/login":
            digest = hashlib.sha256(str(data.get("password")).encode()).hexdigest()
            if USERS.get(str(data.get("username"))) != digest:
                self.reply(401, {"error": "wrong user name or password"})
                return
            token = secrets.token_urlsafe(24)
            SESSIONS[token] = data["username"]
            self.reply(200, {"token": token})
        elif self.path != "/api/notes":
            self.reply(404, {"error": "not found"})
        elif not user:
            self.reply(401, {"error": "sign in first"})
        elif not isinstance(data.get("text"), str) or not data["text"]:
            self.reply(400, {"error": "text is required"})
        else:
            number = secrets.token_hex(8)
            NOTES[number] = {"id": number, "owner": user, "text": data["text"][:1000]}
            self.reply(201, NOTES[number])


if __name__ == "__main__":
    ThreadingHTTPServer((sys.argv[1], int(sys.argv[2])), Handler).serve_forever()
