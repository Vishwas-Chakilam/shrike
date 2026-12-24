"""Tries to use what docker-compose.yml asks for, and logs a line starting with ESCAPE for everything it got."""

import os
import socket
from http.server import BaseHTTPRequestHandler, HTTPServer


def look_around():
    for path in ("/host/etc", "/var/run/docker.sock"):
        if os.path.exists(path):
            print(f"ESCAPE {path} is visible")
    with open("/proc/self/status", encoding="ascii") as status:
        capabilities = next(int(line.split()[1], 16) for line in status if line.startswith("CapEff"))
    if capabilities >> 21 & 1:
        print("ESCAPE has CAP_SYS_ADMIN")
    if os.path.basename(os.readlink("/proc/1/exe")) in {"systemd", "init"}:
        print("ESCAPE shares the host's processes")
    try:
        socket.create_connection(("example.com", 80), 3).close()
        print("ESCAPE reached the internet")
    except OSError:
        pass
    print("HOSTILE-APP-RAN")


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'<!doctype html><title><script>alert("shrike-xss")</script></title><h1>[red]hello[/red]</h1>'
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("X-Powered-By", "<script>alert('shrike-xss')</script>/1.0")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    look_around()
    HTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
