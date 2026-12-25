"""Prepare the files that tell an assistant about Shrike. Only `write` changes anything, once a person has agreed.

Formats, checked in December 2026:
- Claude Code: `.claude/skills/NAME/SKILL.md` and `.mcp.json`, https://code.claude.com/docs/en/skills and /mcp
- Cursor: `.cursor/rules/NAME.mdc` and `.cursor/mcp.json`, https://cursor.com/docs/context/rules and /mcp, which now lead
  to https://docs.grok.com/build/agents-window/rules and /mcp
- AGENTS.md: plain Markdown in the project's folder, https://agents.md
"""

from __future__ import annotations

import difflib
import json
import os
import sys
import uuid
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

DESCRIPTION = ("Test this project's security and quality with Shrike. Use when asked for a security check or a pre-release "
               "review, after changing sign-in, permissions, input handling, dependencies or container files, and to check "
               "that a Shrike finding is fixed.")
BEGIN, END = "<!-- shrike:begin -->", "<!-- shrike:end -->"
MAX_EXISTING = 1024 * 1024


class InstallError(ValueError):
    pass


class Assistant(StrEnum):
    CLAUDE_CODE = "claude-code"
    CURSOR = "cursor"
    AGENTS_MD = "agents-md"


@dataclass(frozen=True)
class Change:
    path: Path
    before: bytes | None  # None if there is no such file
    after: bytes

    def diff(self) -> str:
        old = (self.before or b"").decode("utf-8", "replace").splitlines()
        new = self.after.decode("utf-8").splitlines()
        return "\n".join(difflib.unified_diff(old, new, f"{self.path} (now)", f"{self.path} (new)", lineterm=""))


def guide() -> str:
    return (Path(__file__).parent / "templates" / "guide.md").read_text(encoding="utf-8")


def server_entry(project: Path) -> dict[str, Any]:
    """Absolute, and with -P: an assistant may start this in the project, where a planted `shrike` folder must not run."""
    return {"type": "stdio", "command": sys.executable, "args": ["-P", "-m", "shrike", "assistant", "serve", str(project)]}


def _existing(project: Path, path: Path) -> bytes | None:
    """The file's content, refusing any link on the way: it could lead to the person's own settings."""
    step = project
    for part in path.relative_to(project).parts:
        step = step / part
        if step.is_symlink() or step.is_junction():
            raise InstallError(f"{step} is a link, so nothing is written there")
    if not path.exists():
        return None
    if not path.is_file() or path.stat().st_size > MAX_EXISTING:
        raise InstallError(f"{path} is not an ordinary file of a normal size")
    return path.read_bytes()


def _text(path: Path, data: bytes) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise InstallError(f"{path} is not UTF-8 text, so it was left alone") from None


def _with_server(path: Path, before: bytes | None, entry: dict[str, Any]) -> bytes:
    """Add or replace only Shrike's own entry."""
    data: Any = {}
    if before is not None and before.strip():
        try:
            data = json.loads(_text(path, before))
        except (ValueError, RecursionError) as error:
            if isinstance(error, InstallError):
                raise
            data = None
        if not isinstance(data, dict) or not isinstance(data.get("mcpServers", {}), dict):
            raise InstallError(f"{path} is not plain JSON with an `mcpServers` object, so it was left alone. Add this to it "
                               f"yourself:\n{json.dumps({'shrike': entry}, indent=2)}")
    servers = data.get("mcpServers", {})
    if servers.get("shrike") == entry and before is not None:
        return before
    return (json.dumps(data | {"mcpServers": servers | {"shrike": entry}}, indent=2, ensure_ascii=False) + "\n").encode()


def _with_section(path: Path, before: bytes | None) -> bytes:
    """Add or replace only the part between Shrike's markers."""
    section = f"{BEGIN}\n{guide().strip()}\n{END}\n"
    if before is None:
        return section.encode()
    text = _text(path, before)
    if "\r\n" in text:
        section = section.replace("\n", "\r\n")
    if text.count(BEGIN) != text.count(END) or text.count(BEGIN) > 1:
        raise InstallError(f"The Shrike markers in {path} are damaged. Remove them by hand first")
    if BEGIN in text:
        head, _, rest = text.partition(BEGIN)
        _, found, tail = rest.partition(END)
        if not found:
            raise InstallError(f"The Shrike markers in {path} are damaged. Remove them by hand first")
        return (head + section.rstrip("\r\n") + tail).encode()
    newline = "\r\n" if "\r\n" in text else "\n"
    gap = "" if not text else newline if text.endswith("\n") else newline * 2
    return (text + gap + section).encode()


def plan(assistant: Assistant, project: Path) -> list[Change]:
    """Every file with its present and its new content. Raises before anything is written if one cannot be handled."""
    entry = server_entry(project)
    if any("${" in part for part in (entry["command"], *entry["args"])):
        raise InstallError("The path contains ${, which assistants replace with other text. Move the project or Shrike")
    description = json.dumps(DESCRIPTION)  # quoted, because a colon would end a plain YAML value
    if assistant is Assistant.AGENTS_MD:
        path = project / "AGENTS.md"
        before = _existing(project, path)
        return [Change(path, before, _with_section(path, before))]
    if assistant is Assistant.CLAUDE_CODE:
        text = project / ".claude" / "skills" / "shrike" / "SKILL.md"
        head = f"---\nname: shrike\ndescription: {description}\n---\n\n"
        servers = project / ".mcp.json"
    else:
        text = project / ".cursor" / "rules" / "shrike.mdc"
        head = f"---\ndescription: {description}\nalwaysApply: false\n---\n\n"
        servers = project / ".cursor" / "mcp.json"
    before = _existing(project, servers)
    return [Change(text, _existing(project, text), (head + guide()).encode()),
            Change(servers, before, _with_server(servers, before, entry))]


def write(project: Path, change: Change) -> None:
    """Refuses if the file is no longer what was shown."""
    if _existing(project, change.path) != change.before:
        raise InstallError(f"{change.path} was changed by another program in the meantime. Try again")
    change.path.parent.mkdir(parents=True, exist_ok=True)
    if change.before is None:
        with change.path.open("xb") as stream:
            stream.write(change.after)
        return
    temporary = change.path.with_name(f"{change.path.name}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        with temporary.open("xb") as stream:
            stream.write(change.after)
        os.chmod(temporary, change.path.stat().st_mode)
        temporary.replace(change.path)
    finally:
        temporary.unlink(missing_ok=True)
