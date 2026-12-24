"""Run the MCP tool calls the user configured. Neither an agent nor a model can choose the server, tool or arguments.

An MCP result is free text from third-party code, so it is stored as evidence and never becomes a finding by itself.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from shrike.config import MCPServer
from shrike.context import StepContext
from shrike.contracts import CaseStatus, StepResult, StepStatus, TestCase
from shrike.redaction import redact
from shrike.sandbox import Sandbox

PROTOCOL = "2025-06-18"


def messages(server: MCPServer) -> list[dict[str, Any]]:
    start = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": PROTOCOL, "capabilities": {}, "clientInfo": {"name": "shrike", "version": "1"}}}
    calls = [{"jsonrpc": "2.0", "id": number, "method": "tools/call",
              "params": {"name": call.tool, "arguments": call.arguments}}
             for number, call in enumerate(server.calls, start=2)]
    return [start, {"jsonrpc": "2.0", "method": "notifications/initialized"}, *calls]


def replies(path: str) -> dict[int, dict[str, Any]]:
    found = {}
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            message = json.loads(line)
        except ValueError:
            continue
        if isinstance(message, dict) and isinstance(message.get("id"), int) and "method" not in message:
            found[message["id"]] = message
    return found


def run(ctx: StepContext) -> StepResult:
    if not ctx.config.mcp:
        return StepResult(status=StepStatus.SKIPPED, summary="No MCP servers", reason="No MCP server is configured")
    sandbox = Sandbox(ctx.gateway, "integration")
    sandbox.check()
    cases = []
    for name, server in sorted(ctx.config.mcp.items()):
        slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "server"
        sandbox.ensure_image(server.image)
        mounts = [(ctx.target, "/src", True)] if server.mount_source else []
        outcome = sandbox.run(f"mcp-{slug}", server.image, server.command, f"Run MCP server {name}", mounts=mounts,
                              timeout_s=server.timeout_s, jsonrpc=messages(server))
        answers = replies(outcome.stdout_path)
        for number, call in enumerate(server.calls, start=2):
            answer = answers.get(number, {})
            result = answer.get("result")
            ok = isinstance(result, dict) and not result.get("isError")
            if ok:
                detail = "The tool answered. Its output is stored as evidence and was not interpreted."
            elif "error" in answer or result:
                detail = "The tool reported an error"
            else:
                detail = "The server timed out" if outcome.timed_out else "The server gave no answer"
            evidence = [ctx.evidence("scanner_output", f"Reply from {name}/{call.tool}", f"mcp/{slug}-{number}.json",
                                     json.dumps(answer, indent=2))] if answer else []
            cases.append(TestCase(case_id=f"MCP-{slug}-{number - 1}", title=redact(f"{name}: {call.tool}"),
                                  category="integration", evidence=evidence, detail=detail,
                                  status=CaseStatus.PASSED if ok else CaseStatus.FAILED))
    broken = sum(case.status is CaseStatus.FAILED for case in cases)
    if broken:
        return StepResult(status=StepStatus.ERROR, summary=f"{broken} of {len(cases)} MCP calls failed", cases=cases,
                          reason="An MCP server failed or did not answer")
    return StepResult(status=StepStatus.COMPLETED, summary=f"{len(cases)} MCP calls answered", cases=cases)
