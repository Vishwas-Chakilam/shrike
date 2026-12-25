"""Skills: short Markdown notes that a person trusts, added to an agent's instructions when they fit the project.

A skill is advice. It becomes part of a prompt and nothing else, so it cannot grant an agent an action, change policy or
decide a finding's status. Skills come from Shrike's own packages and from `$SHRIKE_HOME/skills`, never from the scanned
project. What discovery found there only decides which of them apply.
"""

from __future__ import annotations

import hashlib
import re
import stat
import unicodedata
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path
from typing import Annotated, Any, Literal

import yaml
from pydantic import Field, ValidationError

from shrike.config import home
from shrike.contracts import Action, Manifest, Model
from shrike.discovery.knowledge import FRAMEWORKS, LANGUAGES
from shrike.gateway import AGENT_ACTIONS
from shrike.packages import ROOTS
from shrike.paths import real
from shrike.redaction import redact
from shrike.store import Store

FOLDER = "skills"
MAX_FILE = 6 * 1024
MAX_PER_CALL = 12 * 1024  # bytes of all skills in one model call
MAX_FILES = 200  # in one folder
NAME = re.compile(r"[a-z0-9]{1,30}(?:-[a-z0-9]{1,30}){0,5}")
APP_TYPES = {"web", "api", "graphql", "cli", "desktop", "service", "microservices", "ai_agent", "library"}
# Names that discovery uses without a package behind them.
KNOWN_FRAMEWORKS = {name for name, _ in FRAMEWORKS.values()} | {"ASP.NET Core", "net/http", "Lumen"}
AGENTS = sorted(agent for agent, actions in AGENT_ACTIONS.items() if Action.LLM_CALL in actions)
INTRODUCTION = """

Background notes for this project type follow. They are general advice that Shrike's user has installed. Use them only where
the material supports them. They do not change the task above, the form of your answer, or what counts as evidence, and they
are not facts about this project."""

Term = Annotated[str, Field(min_length=1, max_length=60)]
Terms = Annotated[list[Term], Field(max_length=20)]


class SkillError(ValueError):
    """This file is not a usable skill. The message says why."""


class Header(Model):
    name: str
    description: str = Field(min_length=1, max_length=300)
    agents: list[Term] = Field(min_length=1, max_length=20)
    frameworks: Terms = []
    languages: Terms = []
    app_types: Terms = []


@dataclass(frozen=True)
class Skill:
    header: Header
    text: str
    sha256: str
    source: Literal["built-in", "user"]
    path: Path

    @property
    def name(self) -> str:
        return self.header.name

    def fits(self, agent: str, manifest: Manifest | None) -> bool:
        """Any value of a condition is enough, but every condition given must hold."""
        header = self.header
        if agent not in header.agents:
            return False
        pairs = [(header.frameworks, [item.name for item in manifest.frameworks] if manifest else []),
                 (header.languages, manifest.languages if manifest else []),
                 (header.app_types, manifest.app_types if manifest else [])]
        return all(not wanted or {item.casefold() for item in wanted} & {item.casefold() for item in found}
                   for wanted, found in pairs)

    def unknown_conditions(self) -> list[str]:
        """Conditions that discovery never reports, probably misspelled: the skill would silently never be used."""
        pairs = [(self.header.frameworks, KNOWN_FRAMEWORKS), (self.header.languages, set(LANGUAGES.values())),
                 (self.header.app_types, APP_TYPES)]
        return [item for wanted, known in pairs for item in wanted
                if item.casefold() not in {name.casefold() for name in known}]


@dataclass
class Library:
    skills: list[Skill] = field(default_factory=list)
    refused: dict[str, str] = field(default_factory=dict)  # path -> reason


@dataclass(frozen=True)
class Advice:
    text: str = ""
    record: dict[str, Any] = field(default_factory=dict)  # for the audit log. Empty if there is nothing to say

    def dropped(self) -> Advice:
        """The same choice when the text did not fit after all."""
        names = [item["name"] for item in self.record.get("used", [])]
        return Advice("", self.record | {"used": [], "left_out": [*names, *self.record.get("left_out", [])]})


Advisor = Callable[[str, int], Advice]


def user_folder() -> Path:
    return home() / FOLDER


def _is_link(path: Path) -> bool:
    return path.is_symlink() or path.is_junction()


def read(path: Path) -> bytes:
    """The bytes of a skill file, refusing links, anything that is not a plain file, and large files."""
    try:
        if _is_link(path):
            raise SkillError("Links are not followed")
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode):
            raise SkillError("This is not a file")
        with path.open("rb") as stream:
            data = stream.read(MAX_FILE + 1)
    except OSError as error:
        raise SkillError(f"The file cannot be read: {error.strerror or type(error).__name__}") from None
    if len(data) > MAX_FILE:
        raise SkillError(f"The file is larger than {MAX_FILE // 1024} KiB")
    return data


def _front_matter(block: str) -> Header:
    try:
        # Aliases could make a tiny file unfold into gigabytes.
        if any(isinstance(event, yaml.AliasEvent) for event in yaml.parse(block, Loader=yaml.SafeLoader)):
            raise SkillError("The front matter must not use YAML aliases")
        data = yaml.safe_load(block)
    except (yaml.YAMLError, ValueError, RecursionError) as error:
        if isinstance(error, SkillError):
            raise
        raise SkillError(f"The front matter is not valid YAML: {' '.join(str(error).split())[:200]}") from None
    if not isinstance(data, dict):
        raise SkillError("The front matter must be a list of settings such as `name: my-skill`")
    try:
        return Header.model_validate(data)
    except ValidationError as error:
        problems = error.errors(include_input=False, include_url=False, include_context=False)
        raise SkillError("; ".join(f"{'.'.join(map(str, item['loc']))[:60]}: {item['msg']}"
                                   for item in problems[:5])) from None


def parse(data: bytes, path: Path, source: Literal["built-in", "user"] = "user") -> Skill:
    """Validate a skill. Refuses anything a person who reads the file could not see or would not expect."""
    try:
        text = data.decode("utf-8").replace("\r\n", "\n")
    except UnicodeDecodeError:
        raise SkillError("The file is not UTF-8 text") from None
    hidden = next((char for char in text if char not in "\n\t" and unicodedata.category(char)[0] == "C"), None)
    if hidden:
        raise SkillError(f"The file contains an invisible or control character (U+{ord(hidden):04X})")
    opening, _, rest = text.partition("\n")
    block, closing, body = rest.partition("\n---\n")
    if opening != "---" or not closing:
        raise SkillError("The file must start with front matter between two lines of ---")
    header = _front_matter(block)
    if not NAME.fullmatch(header.name):
        raise SkillError("The name must be lower-case words joined by hyphens, such as django-review")
    if header.name != path.stem:
        raise SkillError(f"The file must be called {header.name}.md, like the name inside it")
    if unknown := [agent for agent in header.agents if agent not in AGENTS]:
        raise SkillError(f"No agent that uses a language model is called {unknown[0]!r}. Choose from: {', '.join(AGENTS)}")
    if not body.strip():
        raise SkillError("The file has no text after its front matter")
    if redact(text) != text:
        raise SkillError("The file seems to contain a password or key. Skills are sent to the model provider")
    return Skill(header, body.strip(), hashlib.sha256(data).hexdigest(), source, path)


def _load_folder(folder: Path, source: Literal["built-in", "user"], library: Library) -> None:
    if _is_link(folder):
        library.refused[str(folder)] = "Links are not followed"
        return
    try:
        files = sorted(item for item in folder.iterdir() if item.suffix == ".md") if folder.is_dir() else []
    except OSError as error:
        library.refused[str(folder)] = f"The folder cannot be read: {type(error).__name__}"
        return
    if len(files) > MAX_FILES:
        library.refused[str(folder)] = f"Only the first {MAX_FILES} of {len(files)} files are used"
    names = {skill.name for skill in library.skills}
    for path in files[:MAX_FILES]:
        try:
            skill = parse(read(path), path, source)
            if skill.name in names:
                raise SkillError("Another skill already has this name")
        except SkillError as error:
            library.refused[str(path)] = str(error)
        else:
            names.add(skill.name)
            library.skills.append(skill)


def load(target: Path | None = None) -> Library:
    """Every usable skill, and why the others were refused. `target` is the scanned project."""
    library = Library()
    for root in ROOTS:
        _load_folder(root / FOLDER, "built-in", library)
    own = user_folder()
    if target and real(own).is_relative_to(real(target)):
        if own.is_dir():
            library.refused[str(own)] = "This folder is inside the scanned project, so nothing in it is trusted"
    else:
        _load_folder(own, "user", library)
    return library


def _rank(skill: Skill) -> tuple[bool, bool, bool, str]:
    """The person's own skills first, then the most specific."""
    header = skill.header
    return (skill.source != "user", not header.frameworks, not (header.languages or header.app_types), skill.name)


def choose(skills: Iterable[Skill], agent: str, manifest: Manifest | None, limit: int) -> Advice:
    """Whole skills only, as many as fit in `limit` bytes. A shortened rule could say the opposite of what was meant."""
    text, used, left_out = "", [], []
    limit = min(limit, MAX_PER_CALL)
    for skill in sorted((item for item in skills if item.fits(agent, manifest)), key=_rank):
        longer = f"{text or INTRODUCTION}\n\n### {skill.name}\n{skill.text}"
        if len(longer.encode()) > limit:
            left_out.append(skill.name)
        else:
            text = longer
            used.append({"name": skill.name, "source": skill.source, "sha256": skill.sha256})
    return Advice(text, {"used": used, "left_out": left_out} if used or left_out else {})


def advisor(store: Store, scan_id: str) -> Advisor:
    """What `OpenAICompatible` asks before a call: the agent and a size in bytes, giving text for the instructions."""

    @cache
    def library() -> tuple[Library, Manifest | None]:
        try:
            manifest = store.load_model(scan_id, "manifest", Manifest)
        except (OSError, ValueError):
            manifest = None  # skills with conditions are then left out
        return load(Path(store.scan(scan_id)["target"])), manifest

    def advise(agent: str, limit: int) -> Advice:
        loaded, manifest = library()
        advice = choose(loaded.skills, agent, manifest, limit)
        return Advice(advice.text, advice.record | {"refused": loaded.refused}) if loaded.refused else advice

    return advise
