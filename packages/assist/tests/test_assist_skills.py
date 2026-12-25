import json
import sys
from pathlib import Path

import pytest
import shrike_assist
from shrike_assist import skill_commands

from shrike import skills
from shrike.cli import main
from shrike.contracts import Located, Manifest

FOLDER = Path(shrike_assist.__file__).parent / "skills"
FRAMEWORKS = {"Django", "Flask", "FastAPI", "Express", "Next.js", "Spring Boot", "Ruby on Rails", "Laravel", "ASP.NET Core"}
GOOD = "---\nname: my-notes\ndescription: Mine\nagents: [verification]\n---\nLook [bold]twice[/bold].\n"


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("SHRIKE_HOME", str(tmp_path / "home"))
    return tmp_path / "home"


@pytest.fixture
def notes(tmp_path):
    file = tmp_path / "my-notes.md"
    file.write_text(GOOD, encoding="utf-8")
    return file


def answer(monkeypatch, yes):
    monkeypatch.setattr(skill_commands, "confirmed", lambda question: yes)


# --- the starter set -----------------------------------------------------------------------------


def test_every_built_in_skill_is_usable(home):
    library = skills.load()
    mine = [item for item in library.skills if item.path.parent == FOLDER]
    assert library.refused == {} and len(mine) == len(list(FOLDER.iterdir())) >= 18
    assert [(item.name, item.unknown_conditions()) for item in mine if item.unknown_conditions()] == []
    assert {name for item in mine for name in item.header.frameworks} >= FRAMEWORKS
    assert all(len(item.text) < 1500 for item in mine)


@pytest.mark.parametrize("framework", sorted(FRAMEWORKS))
def test_the_starter_set_fits_the_budget(home, framework):
    """Otherwise a skill would be packaged but never reach a model."""
    manifest = Manifest(target="x", frameworks=[Located(name=framework)], app_types=["web", "api", "ai_agent"])
    built_in = skills.load().skills
    for agent in skills.AGENTS:
        record = skills.choose(built_in, agent, manifest, skills.MAX_PER_CALL).record
        assert not record or record["left_out"] == [], agent
    first = skills.choose(built_in, "verification", manifest, skills.MAX_PER_CALL).record["used"][0]["name"]
    assert framework in next(item for item in built_in if item.name == first).header.frameworks


# --- commands ------------------------------------------------------------------------------------


def test_add_shows_the_text_and_needs_a_yes(home, notes, monkeypatch, capsys):
    answer(monkeypatch, False)
    assert main(["skills", "add", str(notes)]) == 1
    assert "Look [bold]twice[/bold]." in capsys.readouterr().out and not (home / "skills").exists()
    answer(monkeypatch, True)
    assert main(["skills", "add", str(notes)]) == 0
    assert (home / "skills" / "my-notes.md").read_text(encoding="utf-8") == GOOD
    assert main(["skills", "list"]) == 0 and "my-notes  user" in capsys.readouterr().out
    assert main(["skills", "show", "my-notes"]) == 0 and "Look [bold]twice[/bold]." in capsys.readouterr().out
    assert main(["skills", "add", str(notes)]) == 1 and "Remove it first" in capsys.readouterr().err


def test_a_program_cannot_say_yes(monkeypatch):
    """An assistant could pipe `y` into the command."""
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    monkeypatch.setattr("typer.confirm", lambda *_, **__: True)
    assert not skill_commands.confirmed("Add it?")


@pytest.mark.parametrize(("name", "text", "why"), [
    ("my-notes", "x", "front matter"), ("my-notes", GOOD.replace("verification", "root"), "agent"),
    ("my-notes", GOOD.replace("twice", "tw\u202eice"), "invisible"),
    ("flask-review", GOOD.replace("my-notes", "flask-review"), "built-in")])
def test_add_refuses_bad_files(home, tmp_path, capsys, name, text, why):
    file = tmp_path / f"{name}.md"
    file.write_text(text, encoding="utf-8")
    assert main(["skills", "add", str(file), "--yes"]) == 1
    assert why in " ".join(capsys.readouterr().err.split()) and not (home / "skills").exists()


def test_remove_only_deletes_own_skills(home, notes, monkeypatch, capsys):
    assert main(["skills", "add", str(notes), "--yes"]) == 0
    outside = home / "secret.md"
    outside.write_text("keep", encoding="utf-8")
    for name in ("../secret", "..\\secret", str(outside), "secret.md"):
        assert main(["skills", "remove", name, "--yes"]) == 2
    assert outside.exists()
    assert main(["skills", "remove", "flask-review", "--yes"]) == 1 and "built in" in capsys.readouterr().err
    assert (FOLDER / "flask-review.md").exists()
    answer(monkeypatch, False)
    assert main(["skills", "remove", "my-notes"]) == 1 and (home / "skills" / "my-notes.md").exists()
    assert main(["skills", "remove", "my-notes", "--yes"]) == 0 and not (home / "skills" / "my-notes.md").exists()


def test_list_names_files_that_are_not_used(home, capsys):
    (home / "skills").mkdir(parents=True)
    (home / "skills" / "bad.md").write_text(json.dumps("x"), encoding="utf-8")
    assert main(["skills", "list"]) == 0
    assert "bad.md" in capsys.readouterr().err
