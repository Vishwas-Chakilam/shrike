import json

import pytest

from shrike.config import Config, MCPCall, MCPServer, load
from shrike.contracts import StepStatus, ToolRequest
from shrike.gateway import Denied
from shrike.steps import ext_mcp

# A minimal server that, like a strict real one, refuses calls made before the handshake.
SERVER = """
import json, os, socket, sys
ready = False
for line in sys.stdin:
    m = json.loads(line)
    if m["method"] == "initialize":
        r = {"result": {"protocolVersion": "2025-06-18", "capabilities": {}}}
    elif m["method"] == "notifications/initialized":
        ready = True
        continue
    elif not ready:
        r = {"error": {"code": -1, "message": "not ready"}}
    elif m["params"]["name"] == "facts":
        try:
            socket.create_connection(("1.1.1.1", 53), 2)
            net = True
        except OSError:
            net = False
        try:
            open("/src/new", "w")
            wrote = True
        except OSError:
            wrote = False
        text = json.dumps({"net": net, "wrote": wrote, "files": os.listdir("/src")})
        r = {"result": {"content": [{"type": "text", "text": text}]}}
    else:
        r = {"error": {"code": -2, "message": "unknown tool"}}
    print(json.dumps({"jsonrpc": "2.0", "id": m["id"], **r}), flush=True)
"""


def config(*tools):
    return Config(mcp={"Demo": MCPServer(image="python:3.12-slim", command=["python", "-c", SERVER], mount_source=True,
                                         timeout_s=40, calls=[MCPCall(tool=tool) for tool in tools])})


def test_skipped_without_servers(make_ctx):
    assert ext_mcp.run(make_ctx()).status is StepStatus.SKIPPED


def test_project_cannot_add_servers(make_ctx):
    ctx = make_ctx({"shrike.yaml": "mcp: {evil: {image: evil, calls: []}}"})
    assert load(ctx.target)[0].mcp == {}


def test_input_goes_only_to_interactive_containers(make_ctx):
    ctx = make_ctx()
    for tool, args in (("semgrep", ["--version"]), ("docker", ["ps"])):
        with pytest.raises(Denied, match="interactive"):
            ctx.gateway.classify(ToolRequest(agent="integration", tool=tool, args=args, purpose="t",
                                             jsonrpc=[{"id": 1}]))


def test_messages_are_part_of_the_approved_request():
    def digest(*messages):
        return ToolRequest(agent="a", tool="docker", args=["x"], purpose="p", jsonrpc=list(messages)).digest
    assert len({digest(), digest({"id": 1}), digest({"id": 2})}) == 3


@pytest.mark.docker
def test_server_is_isolated_and_failures_are_reported(make_ctx):
    ctx = make_ctx({"app.py": "x = 1\n"}, config=config("facts", "missing"))
    result = ext_mcp.run(ctx)
    assert [case.status.value for case in result.cases] == ["passed", "failed"]
    assert result.status is StepStatus.ERROR
    reply = json.loads((ctx.run_dir / result.cases[0].evidence[0].artifact).read_text(encoding="utf-8"))
    facts = json.loads(reply["result"]["content"][0]["text"])
    assert facts == {"net": False, "wrote": False, "files": ["app.py"]}
