"""Lockfiles: every resolved package, so that transitive dependencies appear in the manifest.

A `Dependency` whose `manifest` is a lockfile is transitive; one that cites any other file is direct. Use
`is_transitive` to tell them apart.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

from shrike.contracts import Dependency
from shrike.discovery.structured import Malformed, items, load_json, mapping

# file name -> (package manager, ecosystem)
LOCKFILES = {
    "uv.lock": ("uv", "PyPI"), "poetry.lock": ("poetry", "PyPI"), "pdm.lock": ("pdm", "PyPI"),
    "pylock.toml": ("pip", "PyPI"), "Pipfile.lock": ("pipenv", "PyPI"),
    "package-lock.json": ("npm", "npm"), "npm-shrinkwrap.json": ("npm", "npm"), "yarn.lock": ("yarn", "npm"),
    "pnpm-lock.yaml": ("pnpm", "npm"), "bun.lock": ("bun", "npm"),
    "Cargo.lock": ("cargo", "crates.io"), "Gemfile.lock": ("bundler", "RubyGems"),
    "composer.lock": ("composer", "Packagist"), "packages.lock.json": ("nuget", "NuGet"),
    "gradle.lockfile": ("gradle", "Maven"), "go.sum": ("go", "Go"),
}
FIELD = re.compile(r'^(name|version) = "([^"\n]{1,200})"', re.MULTILINE)
# The project itself and other local packages are listed too, but they are not dependencies.
LOCAL_SOURCE = re.compile(r'^source = \{ ?(?:editable|virtual|directory|path)\b|^type = "directory"', re.MULTILINE)
YARN_BLOCK = re.compile(r'^"?(@?[^@\s"]{1,200})@([^\n]{0,2000}):\r?\n[ \t]{1,8}version:?[ \t]{1,8}"?([^"\s]{1,200})',
                        re.MULTILINE)
PNPM_PACKAGE = re.compile(r"^  '?/?(@?[^@\s'(/]{1,200}(?:/[^@\s'(/]{1,200})?)[@/](\d[^('\":\s]{0,200})", re.MULTILINE)
BUN_PACKAGE = re.compile(r'^[ \t]{1,8}"[^"\n]{1,300}": \["(@?[^@"\n]{1,200})@(\d[^"\n]{0,200})"', re.MULTILINE)
GEM = re.compile(r"^    ([\w.-]{1,200}) \(([^)\s]{1,100})\)\s?$")
GRADLE = re.compile(r"^([\w.-]{1,200}:[\w.-]{1,200}):([^=\s]{1,100})=(\S{0,2000})", re.MULTILINE)


def is_transitive(dependency: Dependency) -> bool:
    return dependency.manifest.rpartition("/")[2] in LOCKFILES


def package_key(name: str, ecosystem: str) -> str:
    """The form in which two spellings of a name are equal. PyPI treats -, _ and . alike."""
    return re.sub(r"[-_.]+", "-", name.lower()) if ecosystem == "PyPI" else name.lower()


@dataclass(frozen=True)
class Locked:
    name: str
    version: str
    dev: bool = False
    top: bool = False  # npm: installed where the project itself resolves it


@dataclass
class Lock:
    rel: str
    ecosystem: str
    packages: list[Locked]
    direct: set[str] = field(default_factory=set)
    only_tests: bool = True

    def __post_init__(self) -> None:
        versions: dict[str, set[str]] = {}
        top: dict[str, str] = {}
        for item in self.packages:
            key = package_key(item.name, self.ecosystem)
            versions.setdefault(key, set()).add(item.version)
            if item.top:
                top[key] = item.version
        # Without that hint, several versions leave it unclear which one is the direct dependency.
        self.resolved = {key: next(iter(found)) for key, found in versions.items() if len(found) == 1} | top

    def transitive(self) -> Iterator[Locked]:
        for item in self.packages:
            key = package_key(item.name, self.ecosystem)
            # When several versions are locked and it is unclear which is the direct one, all of them are listed.
            if key not in self.direct or self.resolved.get(key) != item.version:
                yield item


def parse_lock(rel: str, text: str) -> Lock:
    """Raises Malformed."""
    name = rel.rpartition("/")[2]
    parser = {"Pipfile.lock": _pipfile, "package-lock.json": _npm, "npm-shrinkwrap.json": _npm, "yarn.lock": _yarn,
              "pnpm-lock.yaml": _pnpm, "bun.lock": _bun, "Gemfile.lock": _gems, "composer.lock": _composer,
              "packages.lock.json": _nuget, "gradle.lockfile": _gradle, "Cargo.lock": _cargo}.get(name, _toml)
    return Lock(rel, LOCKFILES[name][1], [item for item in dict.fromkeys(parser(text)) if item.name and item.version])


def _blocks(text: str) -> Iterator[tuple[str, dict[str, str]]]:
    # Lockfiles are machine-written and can be huge, so this avoids a full TOML parse.
    for block in re.split(r"^\[\[packages?\]\]", text, flags=re.MULTILINE)[1:]:
        yield block, {key: value for key, value in reversed(FIELD.findall(block))}


def _toml(text: str) -> Iterator[Locked]:
    for block, fields in _blocks(text):
        if not LOCAL_SOURCE.search(block):
            yield Locked(fields.get("name", ""), fields.get("version", ""))


def _cargo(text: str) -> Iterator[Locked]:
    for block, fields in _blocks(text):
        if "\nsource = " in block:  # workspace members have none
            yield Locked(fields.get("name", ""), fields.get("version", ""))


def _pipfile(text: str) -> Iterator[Locked]:
    data = mapping(load_json(text))
    for section in ("default", "develop"):
        for name, value in mapping(data.get(section)).items():
            yield Locked(name, _string(mapping(value).get("version")).lstrip("="), section == "develop")


def _npm(text: str) -> Iterator[Locked]:
    data = load_json(text)
    if not isinstance(data, dict):
        raise Malformed("not a lockfile")
    packages = mapping(data.get("packages"))
    for key, raw in packages.items():
        value = mapping(raw)
        if "node_modules/" in key and not value.get("link"):
            name = _string(value.get("name")) or key.rpartition("node_modules/")[2]
            top = key.startswith("node_modules/") and key.count("node_modules/") == 1
            yield Locked(name, _string(value.get("version")), value.get("dev") is True, top)
    if not packages:  # lockfileVersion 1 nests packages
        pending = [(mapping(data.get("dependencies")), True)]
        while pending:
            level, top = pending.pop()
            for name, raw in level.items():
                value = mapping(raw)
                yield Locked(name, _string(value.get("version")), value.get("dev") is True, top)
                pending.append((mapping(value.get("dependencies")), False))


def _yarn(text: str) -> Iterator[Locked]:
    for name, selector, version in YARN_BLOCK.findall(text):
        if not selector.startswith("workspace:"):
            yield Locked(name, version)


def _pnpm(text: str) -> Iterator[Locked]:
    start = text.find("\npackages:")
    for name, version in PNPM_PACKAGE.findall(text, max(start, 0)) if start >= 0 else []:
        yield Locked(name, version)


def _bun(text: str) -> Iterator[Locked]:
    for name, version in BUN_PACKAGE.findall(text):
        yield Locked(name, version)


def _gems(text: str) -> Iterator[Locked]:
    section = ""
    for line in text.splitlines():
        if line and not line[0].isspace():
            section = line.strip()
        elif section != "PATH" and (found := GEM.match(line[:400])):
            yield Locked(found.group(1), found.group(2))


def _composer(text: str) -> Iterator[Locked]:
    data = mapping(load_json(text))
    for section in ("packages", "packages-dev"):
        for raw in items(data.get(section)):
            entry = mapping(raw)
            yield Locked(_string(entry.get("name")), _string(entry.get("version")), section == "packages-dev")


def _nuget(text: str) -> Iterator[Locked]:
    for framework in mapping(mapping(load_json(text)).get("dependencies")).values():
        for name, raw in mapping(framework).items():
            if mapping(raw).get("type") != "Project":
                yield Locked(name, _string(mapping(raw).get("resolved")))


def _gradle(text: str) -> Iterator[Locked]:
    for name, version, configurations in GRADLE.findall(text):
        yield Locked(name, version, all(item.startswith("test") for item in configurations.split(",")))


def _string(value: Any) -> str:
    return value if isinstance(value, str) else ""
