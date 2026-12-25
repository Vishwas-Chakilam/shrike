"""A whole conversation with the real server: scan the sample shop, fix one finding, scan again and compare.

`SHRIKE_ASSIST_FULL=1` runs every check of quick mode instead of the built-in one, which needs all scanners and the network.
"""

import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest
from shrike_assist.install import server_entry
from shrike_assist.protocol import META, MODERN

from shrike.store import Store

SHOP = Path(__file__).resolve().parents[3] / "tests" / "fixtures" / "webshop"
FULL = bool(os.environ.get("SHRIKE_ASSIST_FULL"))


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


class Client:
    """Speaks the protocol like an assistant would and insists that every line of output is a valid message."""

    def __init__(self, project, home, modern):
        entry = server_entry(project)
        unwanted = re.compile(r"LLM_|BAO_|OTEL_|CI$")
        env = {k: v for k, v in os.environ.items() if not unwanted.match(k)} | {"SHRIKE_HOME": str(home)}
        self.process = subprocess.Popen([entry["command"], *entry["args"]], cwd=project, env=env, stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, stderr=(home / "server.err").open("ab"))
        self.modern, self.number = modern, 0
        if modern:
            assert MODERN in self.ask("server/discover")["supportedVersions"]
        else:
            opened = self.ask("initialize", protocolVersion="2025-11-25", capabilities={},
                              clientInfo={"name": "test", "version": "1"})
            assert opened["protocolVersion"] == "2025-11-25"
            self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def send(self, message):
        self.process.stdin.write(json.dumps(message).encode() + b"\n")
        self.process.stdin.flush()

    def ask(self, method, **params):
        self.number += 1
        if self.modern:
            params["_meta"] = {f"{META}protocolVersion": MODERN, f"{META}clientCapabilities": {},
                               f"{META}clientInfo": {"name": "test", "version": "1"}}
        self.send({"jsonrpc": "2.0", "id": self.number, "method": method, "params": params})
        reply = json.loads(self.process.stdout.readline())
        assert reply["jsonrpc"] == "2.0" and reply["id"] == self.number and "error" not in reply, reply
        assert ("resultType" in reply["result"]) == self.modern
        return reply["result"]

    def call(self, name, **arguments):
        result = self.ask("tools/call", name=name, arguments=arguments)
        text = result["content"][0]["text"]
        assert not result["isError"], text
        return text

    def scan(self):
        scan_id = re.search(r"Started scan (\w{12})", self.call("shrike_scan"))[1]
        deadline = time.monotonic() + (900 if FULL else 150)
        while "has ended with status" not in (text := self.call("shrike_status", scan_id=scan_id)):
            assert time.monotonic() < deadline and "nothing is running it" not in text, text
            time.sleep(1)
        return scan_id

    def close(self):
        """Nothing but answers may have been printed, and closing the input must end the server."""
        self.process.stdin.close()
        rest = self.process.stdout.read()
        assert self.process.wait(20) == 0 and rest == b""


def data(text):
    return json.loads(re.search(r"BEGIN results>>>\n(.*)\n<<<DATA", text, re.DOTALL)[1])


def stop_temporal(home):
    """Only the server that this test's own home has started."""
    file = home / "temporal.pid"
    if file.is_file():
        pid = int(file.read_text(encoding="utf-8"))
        if sys.platform == "win32":
            subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True, check=False)
        else:
            os.killpg(pid, signal.SIGKILL)


@pytest.mark.temporal
@pytest.mark.skipif(not shutil.which("temporal"), reason="The Temporal CLI is not installed")
def test_scan_fix_and_compare(tmp_path):
    project, home = tmp_path / "webshop", tmp_path / "home"
    shutil.copytree(SHOP, project, ignore=shutil.ignore_patterns("__pycache__"))
    home.mkdir()
    only = "" if FULL else "scan: {only: [sast.builtin]}\n"
    (home / "shrike.yaml").write_text(f"temporal: {{address: 'localhost:{free_port()}'}}\n{only}", encoding="utf-8")
    source = project / "shop" / "api.py"
    clients = []
    try:
        clients.append(first := Client(project, home, modern=True))
        assert len(first.ask("tools/list")["tools"]) == 5
        before = first.scan()
        listed = first.call("shrike_findings", scan_id=before, severity="high", limit=50)
        shell = next(item for item in data(listed)["findings"] if item["place"].startswith("shop/api.py")
                     and "shell" in item["title"].lower())
        detail = data(first.call("shrike_finding", scan_id=before, finding_id=shell["finding_id"]))
        assert detail["evidence"] and detail["how_to_fix"]
        first.close()

        text = source.read_text(encoding="utf-8")
        assert text.count("shell=True") == 1
        source.write_text(text.replace("shell=True", "shell=False"), encoding="utf-8")

        clients.append(second := Client(project, home, modern=False))  # another process and an older client
        after = second.scan()
        compared = second.call("shrike_compare", before=before, after=after)
        groups = data(compared)
        assert shell["title"] in [item["title"] for item in groups["not_found_any_more"]], compared
        assert groups["not_confirmed"] == [] and groups["new"] == []
        second.close()
    finally:
        for client in clients:
            client.process.kill()
        stop_temporal(home)
    store = Store(home)
    assert [json.loads(row["options"])["started_by"] for row in store.scans()] == ["assistant"] * 2
    assert sorted(path.relative_to(project) for path in project.rglob("*") if path.is_file()) == sorted(
        path.relative_to(SHOP) for path in SHOP.rglob("*") if path.is_file() and "__pycache__" not in path.parts)
