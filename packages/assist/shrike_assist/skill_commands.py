"""`shrike skills`: look at, add and remove skills. The rules for a skill are in `shrike/skills.py`."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Annotated

import typer

from shrike import skills
from shrike.orchestration.display import markup, safe, say, show_table

app = typer.Typer(help="Notes that Shrike's agents take into account when they use a language model.",
                  no_args_is_help=True, rich_markup_mode=None)

Name = Annotated[str, typer.Argument(help="Name of the skill")]
Yes = Annotated[bool, typer.Option("--yes", help="Do not ask")]


def _fail(message: str) -> typer.Exit:
    say(f"[red]Error:[/red] {markup(message)}", error=True)
    return typer.Exit(1)


def confirmed(question: str) -> bool:
    """Only a person at a terminal can say yes. Input from a pipe or a program does not count."""
    return sys.stdin.isatty() and typer.confirm(question, default=False)


def _own_file(name: str) -> Path:
    if not skills.NAME.fullmatch(name):
        raise typer.BadParameter("must be lower-case words joined by hyphens", param_hint="NAME")
    return skills.user_folder() / f"{name}.md"


def _when(header: skills.Header) -> str:
    parts = [", ".join(items) for items in (header.frameworks, header.languages, header.app_types) if items]
    return " and ".join(parts) or "always"


@app.command("list")
def list_() -> None:
    """Show every skill, whom it is for and when it applies."""
    library = skills.load()
    show_table(["name", "source", "agents", "applies to", "description"], [
        [item.name, item.source, ", ".join(item.header.agents), _when(item.header), item.header.description]
        for item in library.skills])
    for path, reason in library.refused.items():
        say(f"[yellow]Not used:[/yellow] {markup(path)}. {markup(reason)}", error=True)


@app.command()
def show(name: Name) -> None:
    """Print one skill."""
    skill = next((item for item in skills.load().skills if item.name == name), None)
    if skill is None:
        raise _fail(f"No usable skill is called {name}. See: shrike skills list")
    say(f"{skill.source}, {markup(skill.path)}\nsha256 {skill.sha256}\n")
    _print(skill.path.read_text(encoding="utf-8"))


def _print(text: str) -> None:
    for line in text.splitlines():
        print(safe(line))


@app.command()
def add(file: Annotated[Path, typer.Argument(help="A local Markdown file")], yes: Yes = False) -> None:
    """Check a skill, show it, and copy it into Shrike's home. Only add text that you have read and trust."""
    try:
        data = skills.read(file)  # read once, so what is checked, shown and stored is the same
        skill = skills.parse(data, file)
    except skills.SkillError as error:
        raise _fail(f"{file} was not added. {error}") from None
    if any(item.name == skill.name and item.source == "built-in" for item in skills.load().skills):
        raise _fail(f"Shrike already has a built-in skill called {skill.name}. Choose another name")
    folder, target = skills.user_folder(), _own_file(skill.name)
    if folder.is_symlink() or folder.is_junction():
        raise _fail(f"{folder} is a link, so nothing was added")
    if target.exists() or target.is_symlink():
        raise _fail(f"You already have {skill.name}. Remove it first: shrike skills remove {skill.name}")
    _print(data.decode("utf-8"))
    say("\nThis text becomes part of the instructions of these agents: " + markup(", ".join(skill.header.agents)))
    for item in skill.unknown_conditions():
        say(f"[yellow]Warning:[/yellow] Shrike never reports {markup(repr(item))}, so check its spelling", error=True)
    if not yes and not confirmed("Add it?"):
        raise _fail("Nothing was added. Confirm at a terminal, or use --yes")
    folder.mkdir(parents=True, exist_ok=True)
    with target.open("xb") as stream:
        stream.write(data)
    say(f"Added {markup(target)}")


@app.command()
def remove(name: Name, yes: Yes = False) -> None:
    """Delete one of your own skills. Built-in skills stay."""
    path = _own_file(name)
    if not path.is_symlink() and not path.is_file():
        built_in = any(item.name == name for item in skills.load().skills)
        raise _fail(f"{name} is built in and cannot be removed" if built_in else f"You have no skill called {name}")
    if not yes and not confirmed(f"Delete {safe(path)}?"):
        raise _fail("Nothing was removed. Confirm at a terminal, or use --yes")
    path.unlink()
    say(f"Removed {markup(path)}")
