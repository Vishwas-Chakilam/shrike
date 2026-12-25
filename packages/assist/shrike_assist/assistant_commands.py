"""`shrike assistant`: let an AI coding assistant use Shrike, within limits that a person sets."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Annotated

import typer

from shrike.config import home
from shrike.orchestration.display import markup, safe, say
from shrike.paths import is_remote, real
from shrike_assist import install as files
from shrike_assist.skill_commands import confirmed

app = typer.Typer(help="Let an AI coding assistant such as Claude Code or Cursor use Shrike.", no_args_is_help=True,
                  rich_markup_mode=None)


@app.command()
def serve(
    folders: Annotated[list[str], typer.Argument(help="The only folders the assistant may scan")],
    max_cost: Annotated[float | None, typer.Option(min=0, help="LLM budget of each scan in US dollars. Can only lower "
                                                               "the one in your configuration")] = None,
) -> None:
    """Answer an assistant over standard input and output (Model Context Protocol). Assistants start this themselves."""
    from shrike.store import Store
    from shrike_assist.protocol import private_channel
    from shrike_assist.protocol import serve as run
    from shrike_assist.scans import Scans, allowed_folder
    from shrike_assist.tools import build

    try:
        allowed = [allowed_folder(item) for item in folders]
    except ValueError as error:
        raise typer.BadParameter(str(error), param_hint="FOLDERS") from None
    os.environ["SHRIKE_HOME"] = str(home())  # before leaving the current folder, which a relative path depends on
    store = Store()
    os.chdir(store.root)  # an assistant may start this in the project, where Windows would also look for programs
    reader, writer = private_channel()
    scans = Scans(store, list(dict.fromkeys(allowed)), max_cost)
    try:
        run(build(scans), reader, writer)
    finally:
        scans.close()


@app.command()
def install(
    assistant: Annotated[files.Assistant, typer.Option("--for", help="Which assistant")],
    project: Annotated[Path, typer.Option(help="The project it will work on")] = Path("."),
    write: Annotated[bool, typer.Option("--write", help="After showing the files, ask whether to write each one")] = False,
) -> None:
    """Show, or write, the files that tell an assistant when and how to use Shrike."""
    if is_remote(str(project)) or not project.is_dir() or project.is_symlink() or project.is_junction():
        raise typer.BadParameter("must be a local directory, not a link or share", param_hint="--project")
    root = real(project)
    try:
        changes = files.plan(assistant, root)
        for change in changes:
            _apply(root, change, write)
    except files.InstallError as error:
        say(f"[red]Error:[/red] {markup(error)}", error=True)
        raise typer.Exit(1) from None
    if assistant is files.Assistant.AGENTS_MD:
        say("AGENTS.md has no place for a tool server. If your assistant supports the Model Context Protocol, give it this:")
        entry = files.server_entry(root)
        say(markup(" ".join(f'"{item}"' if " " in item else item for item in (entry["command"], *entry["args"]))))
    else:
        say("The server entry holds paths of this computer, so do not share that file. Assistants usually ask before they use "
            "a new server for the first time.")
    if not write:
        say("Nothing was written. Add --write to do that.")


def _apply(root: Path, change: files.Change, write: bool) -> None:
    if change.before == change.after:
        say(f"Up to date: {markup(change.path)}")
        return
    new = change.before is None
    say(f"{'New file' if new else 'This file exists and would change'}: {markup(change.path)}")
    _print(change.after.decode("utf-8") if new else change.diff())
    if not write:
        return
    if confirmed("Create it?" if new else "Change it as shown?"):
        files.write(root, change)
        say(f"{'Created' if new else 'Changed'}: {markup(change.path)}")
    else:
        say(f"[yellow]Not written:[/yellow] {markup(change.path)}. A person has to confirm this at a terminal")


def _print(text: str) -> None:
    for line in text.splitlines():
        print(f"  {safe(line)}")
