"""The Model Context Protocol over standard input and output, as far as a server that only has tools needs it.

Two generations are in use. Since 2026-07-28 every request names its protocol version in `_meta`. Before that, a client
opened the connection with `initialize`. The specification calls a server that answers both "dual-era".
https://modelcontextprotocol.io/specification/2026-07-28
"""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import IO, Any

from pydantic import BaseModel, ValidationError

MODERN = "2026-07-28"
LEGACY = ("2025-11-25", "2025-06-18")
VERSIONS = (MODERN, *LEGACY)
META = "io.modelcontextprotocol/"
MAX_LINE = 1024 * 1024
CACHE_MS = 60_000
PARSE_ERROR, INVALID_REQUEST, UNKNOWN_METHOD, INVALID_PARAMS, UNSUPPORTED_VERSION = -32700, -32600, -32601, -32602, -32022

Json = dict[str, Any]


class RpcError(Exception):
    def __init__(self, code: int, message: str, data: object = None) -> None:
        super().__init__(message)
        self.code, self.data = code, data


class ToolProblem(Exception):
    """The tool cannot do this. The text is shown to the assistant, so it must not quote the project outside a fence."""


@dataclass(frozen=True)
class Tool:
    name: str
    title: str
    description: str
    arguments: type[BaseModel]
    run: Callable[[Any], str]
    read_only: bool = True
    schema: Callable[[Json], Json] = field(default=lambda schema: schema)

    def describe(self) -> Json:
        return {"name": self.name, "title": self.title, "description": self.description,
                "inputSchema": self.schema(self.arguments.model_json_schema()),
                "annotations": {"readOnlyHint": self.read_only, "destructiveHint": False,
                                "openWorldHint": not self.read_only}}


class Server:
    def __init__(self, tools: list[Tool], instructions: str, version: str) -> None:
        self.tools = {tool.name: tool for tool in tools}
        self.instructions = instructions
        self.info = {"name": "shrike", "title": "Shrike", "version": version}
        self.opened = False  # a client of the older generation has sent `initialize`

    def answer(self, line: bytes) -> Json | None:
        """The reply to one line of input, or None if it needs none."""
        try:
            message = json.loads(line)
        except (ValueError, RecursionError):
            return _error(None, RpcError(PARSE_ERROR, "This is not valid JSON"))
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            return _error(None, RpcError(INVALID_REQUEST, "Send one JSON-RPC 2.0 message per line, not a batch"))
        identifier, method = message.get("id"), message.get("method")
        if "id" not in message or ("method" not in message and ("result" in message or "error" in message)):
            return None  # notifications and stray replies are never answered
        if isinstance(identifier, bool) or not isinstance(identifier, str | int):
            return _error(None, RpcError(INVALID_REQUEST, "The id must be text or a whole number"))
        try:
            params = message.get("params", {})
            if not isinstance(method, str) or not isinstance(params, dict):
                raise RpcError(INVALID_REQUEST, "The method must be text and params an object")
            return {"jsonrpc": "2.0", "id": identifier, "result": self._result(method, params)}
        except RpcError as error:
            return _error(identifier, error)

    def _result(self, method: str, params: Json) -> Json:
        if method == "initialize":
            return self._initialize(params)
        meta = params.get("_meta")
        version = meta.get(f"{META}protocolVersion") if isinstance(meta, dict) else None
        if version is None and self.opened:
            return {} if method == "ping" else self._call(method, params)
        if not isinstance(version, str) or not isinstance(meta, dict):
            raise RpcError(INVALID_PARAMS, f"params._meta needs {META}protocolVersion, one of {', '.join(VERSIONS)}. "
                                           "Older clients start with initialize")
        if version not in VERSIONS:
            raise RpcError(UNSUPPORTED_VERSION, "Unsupported protocol version",
                           {"supported": list(VERSIONS), "requested": version[:40]})
        if not isinstance(meta.get(f"{META}clientCapabilities"), dict):
            raise RpcError(INVALID_PARAMS, f"params._meta needs {META}clientCapabilities")
        if method == "server/discover":
            result: Json = {"supportedVersions": list(VERSIONS), "capabilities": {"tools": {}},
                            "instructions": self.instructions}
        else:
            result = self._call(method, params)
        if method != "tools/call":
            result |= {"ttlMs": CACHE_MS, "cacheScope": "private"}
        return result | {"resultType": "complete", "_meta": {f"{META}serverInfo": self.info}}

    def _initialize(self, params: Json) -> Json:
        wanted = params.get("protocolVersion")
        if not isinstance(wanted, str):
            raise RpcError(INVALID_PARAMS, "protocolVersion must be text")
        self.opened = True
        return {"protocolVersion": wanted if wanted in LEGACY else LEGACY[0], "capabilities": {"tools": {}},
                "serverInfo": self.info, "instructions": self.instructions}

    def _call(self, method: str, params: Json) -> Json:
        if method == "tools/list":
            return {"tools": [tool.describe() for tool in self.tools.values()]}
        if method != "tools/call":
            raise RpcError(UNKNOWN_METHOD, "Shrike does not offer this method")
        name, arguments = params.get("name"), params.get("arguments", {})
        tool = self.tools.get(name) if isinstance(name, str) else None
        if tool is None or not isinstance(arguments, dict):
            raise RpcError(INVALID_PARAMS, "Unknown tool" if tool is None else "arguments must be an object")
        try:
            text, failed = tool.run(tool.arguments.model_validate(arguments)), False
        except ValidationError as error:
            text, failed = "These arguments are not valid. " + _explain(error, tool.arguments), True
        except ToolProblem as error:
            text, failed = str(error), True
        except Exception as error:  # noqa: BLE001 - one bad request must not end the server
            print(f"shrike: {tool.name} failed: {type(error).__name__}", file=sys.stderr)
            text, failed = f"Shrike could not do this because of an internal error ({type(error).__name__})", True
        return {"content": [{"type": "text", "text": text}], "isError": failed}


def _explain(error: ValidationError, model: type[BaseModel]) -> str:
    """Which argument is wrong and why, without repeating its value or a name we did not choose."""
    parts = []
    for item in error.errors(include_input=False, include_url=False, include_context=False)[:5]:
        place = item["loc"][0] if item["loc"] else ""
        parts.append(f"{place if place in model.model_fields else 'an unknown argument'}: {item['msg']}")
    return "; ".join(parts)


def _error(identifier: str | int | None, error: RpcError) -> Json:
    body: Json = {"code": error.code, "message": str(error)} | ({"data": error.data} if error.data else {})
    return {"jsonrpc": "2.0"} | ({} if identifier is None else {"id": identifier}) | {"error": body}


def serve(server: Server, reader: IO[bytes], writer: IO[bytes]) -> None:
    """Answer until the client closes its end."""
    while line := reader.readline(MAX_LINE + 1):
        if len(line) > MAX_LINE and not line.endswith(b"\n"):
            while (rest := reader.readline(MAX_LINE)) and not rest.endswith(b"\n"):
                pass
            reply: Json | None = _error(None, RpcError(INVALID_REQUEST, "This message is too long"))
        elif line.strip():
            reply = server.answer(line)
        else:
            continue
        if reply is not None:
            try:
                writer.write(json.dumps(reply).encode("ascii") + b"\n")  # ASCII, so no newline can be hidden in it
                writer.flush()
            except OSError:
                return  # the client is gone


def private_channel() -> tuple[IO[bytes], IO[bytes]]:
    """Keep the real input and output for the protocol. Whatever else prints, even native code, goes to stderr."""
    reader, writer = os.fdopen(os.dup(0), "rb"), os.fdopen(os.dup(1), "wb")
    nothing = os.open(os.devnull, os.O_RDONLY)
    os.dup2(nothing, 0)
    os.close(nothing)
    os.dup2(2, 1)
    sys.stdout = sys.stderr
    return reader, writer
