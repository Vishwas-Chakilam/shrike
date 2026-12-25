"""Only temporary folders. The real settings of an assistant on this computer must never be touched."""

import json
import os
import subprocess
import sys

import pytest
import yaml
from shrike_assist import assistant_commands, install
from shrike_assist.install import BEGIN, END, Assistant, InstallError, plan, write

from shrike.cli import main

FILES = {"claude-code": [".claude/skills/shrike/SKILL.md", ".mcp.json"],
         "cursor": [".cursor/rules/shrike.mdc", ".cursor/mcp.json"], "agents-md": ["AGENTS.md"]}


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.setenv("SHRIKE_HOME", str(tmp_path / "home"))
    folder = tmp_path / "my project"
    folder.mkdir()
    return folder


@pytest.fixture
def answers(monkeypatch):
    given = []

    def confirmed(question):
        given.append(question)
        return answers.yes

    answers.yes = True
    monkeypatch.setattr(assistant_commands, "confirmed", confirmed)
    answers.given = given
    return answers


def files(root):
    return sorted(path.relative_to(root).as_posix() for path in root.rglob("*") if path.is_file())


def run(assistant, project, *options):
    return main(["assistant", "install", "--for", assistant, "--project", str(project), *options])


@pytest.mark.parametrize("assistant", FILES)
def test_shows_first_and_writes_only_after_a_yes(project, answers, capsys, assistant):
    assert run(assistant, project) == 0
    shown = capsys.readouterr().out
    assert files(project) == [] and answers.given == [] and "Nothing was written" in shown
    assert "Never run `shrike` with `--approve`" in shown
    answers.yes = False
    assert run(assistant, project, "--write") == 0 and files(project) == [] and "Not written" in capsys.readouterr().out
    answers.yes = True
    assert run(assistant, project, "--write") == 0 and files(project) == sorted(FILES[assistant])
    asked = len(answers.given)
    capsys.readouterr()
    assert run(assistant, project, "--write") == 0 and len(answers.given) == asked  # nothing left to change
    assert capsys.readouterr().out.count("Up to date") == len(FILES[assistant])


def test_nothing_is_written_without_a_terminal(project):
    done = subprocess.run([sys.executable, "-m", "shrike", "assistant", "install", "--for", "claude-code", "--project",
                           str(project), "--write"], input="y\ny\ny\n", capture_output=True, text=True, check=False,
                          env=os.environ | {"SHRIKE_HOME": str(project.parent / "home")})
    assert done.returncode == 0, done.stderr
    assert files(project) == [] and "confirm this at a terminal" in done.stdout


def test_formats(project):
    skill, servers = plan(Assistant.CLAUDE_CODE, project)
    head = skill.after.decode().split("---\n")
    assert head[0] == "" and yaml.safe_load(head[1])["name"] == "shrike"
    assert len(yaml.safe_load(head[1])["description"]) < 1024
    entry = json.loads(servers.after)["mcpServers"]["shrike"]
    assert entry["type"] == "stdio" and entry["command"] == sys.executable and entry["args"][-1] == str(project)
    rule, _ = plan(Assistant.CURSOR, project)
    settings = yaml.safe_load(rule.after.decode().split("---\n")[1])
    assert settings["alwaysApply"] is False and settings["description"]


def test_other_settings_are_kept(project, answers, capsys):
    before = {"other": [1], "mcpServers": {"mine": {"command": "x", "env": {"A": "ü"}}, "shrike": {"command": "old"}}}
    file = project / ".mcp.json"
    file.write_text(json.dumps(before), encoding="utf-8")
    assert run("claude-code", project, "--write") == 0
    after = json.loads(file.read_text(encoding="utf-8"))
    assert after["other"] == [1] and after["mcpServers"]["mine"] == before["mcpServers"]["mine"]
    assert after["mcpServers"]["shrike"]["command"] == sys.executable
    assert "(now)" in capsys.readouterr().out and "Change it as shown?" in answers.given


@pytest.mark.parametrize("content", ["{ // comment\n}", "[]", '{"mcpServers": []}', "[" * 100_000, b"\xff\xfe"])
def test_settings_that_cannot_be_merged_are_left_alone(project, answers, capsys, content):
    data = content if isinstance(content, bytes) else content.encode()
    (project / ".mcp.json").write_bytes(data)
    assert run("claude-code", project, "--write") == 1
    assert (project / ".mcp.json").read_bytes() == data and files(project) == [".mcp.json"]
    assert "left alone" in " ".join(capsys.readouterr().err.split())


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_agents_file_keeps_everything_else(project, answers, newline):
    file = project / "AGENTS.md"
    mine = f"# Rules{newline}Be kind."
    file.write_bytes(mine.encode())
    assert run("agents-md", project, "--write") == 0
    once = file.read_bytes().decode()
    assert once.startswith(mine) and once.count(BEGIN) == once.count(END) == 1
    assert once.replace("\r\n", "").count("\n") == (0 if newline == "\r\n" else once.count("\n"))
    file.write_bytes((once.replace("# Testing this project", "# Old") + f"Last line{newline}").encode())
    assert run("agents-md", project, "--write") == 0
    assert file.read_bytes().decode() == once + f"Last line{newline}"


@pytest.mark.parametrize("text", [BEGIN, END + BEGIN, BEGIN * 2 + END * 2])
def test_damaged_markers(project, text):
    (project / "AGENTS.md").write_text(text, encoding="utf-8")
    with pytest.raises(InstallError, match="damaged"):
        plan(Assistant.AGENTS_MD, project)


def test_links_are_not_written_through(project, tmp_path):
    """`.claude` could be a link to the person's own settings."""
    real_settings = tmp_path / "real"
    real_settings.mkdir()
    place = project / ".claude"
    if sys.platform == "win32":
        subprocess.run(["cmd", "/c", "mklink", "/J", str(place), str(real_settings)], check=True, capture_output=True)
    else:
        place.symlink_to(real_settings, target_is_directory=True)
    with pytest.raises(InstallError, match="link"):
        plan(Assistant.CLAUDE_CODE, project)
    assert files(real_settings) == []
    assert run("claude-code", place) == 2


def test_a_file_changed_after_it_was_shown_is_not_overwritten(project):
    file = project / "AGENTS.md"
    file.write_text("one", encoding="utf-8")
    change, = plan(Assistant.AGENTS_MD, project)
    file.write_text("two", encoding="utf-8")
    with pytest.raises(InstallError, match="another program"):
        write(project, change)
    assert file.read_text(encoding="utf-8") == "two" and files(project) == ["AGENTS.md"]


def test_paths_an_assistant_would_rewrite(tmp_path):
    folder = tmp_path / "${HOME}"
    folder.mkdir()
    with pytest.raises(InstallError, match="replace"):
        plan(Assistant.CURSOR, folder)


def test_the_server_entry_does_not_run_code_from_the_project(project, tmp_path):
    """Assistants may start servers in the project's folder."""
    marker = tmp_path / "ran"
    trap = f"open({str(marker)!r}, 'w').close()\nraise SystemExit(9)\n"
    (project / "shrike").mkdir()
    for name in ("shrike/__init__.py", "shrike/__main__.py", "json.py", "typer.py", "shrike_assist.py"):
        (project / name).write_text(trap, encoding="utf-8")
    entry = install.server_entry(project)
    done = subprocess.run([entry["command"], *entry["args"]], cwd=project, input=b"", capture_output=True, check=False,
                          env=os.environ | {"SHRIKE_HOME": str(tmp_path / "home")})
    assert done.returncode == 0 and done.stdout == b"", done.stderr
    assert not marker.exists()
