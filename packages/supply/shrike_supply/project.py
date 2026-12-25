"""The dependency files of a project: which there are, and what cannot be learned from them."""

from __future__ import annotations

import os
import posixpath
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from shrike.discovery.files import clean, decode, is_link, read_regular

INSTALLED = ("node_modules", "site-packages")  # where package managers put other people's code
MAX_TEXT = 2 * 1024 * 1024
MAX_LISTED = 20

READABLE = {
    "package-lock.json": "npm", "npm-shrinkwrap.json": "npm", "yarn.lock": "Yarn", "pnpm-lock.yaml": "pnpm",
    "bun.lock": "Bun", "poetry.lock": "Python", "Pipfile.lock": "Python", "uv.lock": "Python", "pdm.lock": "Python",
    "pylock.toml": "Python", "go.mod": "Go", "Cargo.lock": "Rust", "composer.lock": "PHP", "Gemfile.lock": "Ruby",
    "pom.xml": "Maven", "gradle.lockfile": "Gradle", "packages.lock.json": ".NET", "packages.config": ".NET",
    "pubspec.lock": "Dart", "mix.lock": "Elixir", "conan.lock": "C/C++", "Package.resolved": "Swift",
    "Podfile.lock": "CocoaPods",
}
OTHER = {  # Shrike does not expect Trivy to read these
    "bun.lockb": "Bun", "deno.lock": "Deno", "rebar.lock": "Erlang", "stack.yaml.lock": "Haskell",
    "cabal.project.freeze": "Haskell", "renv.lock": "R", "cpanfile.snapshot": "Perl", "flake.lock": "Nix",
    "Manifest.toml": "Julia", ".terraform.lock.hcl": "Terraform",
}
LOCKFILES = READABLE | OTHER
REQUIREMENTS = re.compile(r"requirements[^/]{0,100}\.txt$", re.IGNORECASE)
NPM_LOCKS = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"}
# Files that only name version ranges, and the files that would pin them.
UNLOCKED = {
    "package.json": NPM_LOCKS, "Pipfile": {"Pipfile.lock"}, "Cargo.toml": {"Cargo.lock"}, "Gemfile": {"Gemfile.lock"},
    "pyproject.toml": {"poetry.lock", "uv.lock", "pdm.lock", "pylock.toml", "requirements.txt"},
    "composer.json": {"composer.lock"}, "build.gradle": {"gradle.lockfile"}, "build.gradle.kts": {"gradle.lockfile"},
    "conanfile.txt": {"conan.lock"}, "conanfile.py": {"conan.lock"}, "Podfile": {"Podfile.lock"},
    "pubspec.yaml": {"pubspec.lock"}, "mix.exs": {"mix.lock"}, "vcpkg.json": set(), "environment.yml": set(),
}
DOTNET = {".csproj", ".fsproj", ".vbproj"}
CONTAINER = re.compile(r"(?:^|/)(?:Dockerfile|Containerfile)(?:\.[^/]{1,60})?$|\.dockerfile$", re.IGNORECASE)


@dataclass
class Project:
    root: Path
    files: list[str] = field(default_factory=list)
    installed: list[str] = field(default_factory=list)
    links: list[str] = field(default_factory=list)
    unreadable: list[str] = field(default_factory=list)

    def text(self, relative: str) -> str | None:
        try:
            return decode(read_regular(self.root / relative, MAX_TEXT))
        except (OSError, ValueError):
            return None

    @property
    def locks(self) -> list[str]:
        return [name for name in self.files if PurePosixPath(name).name in LOCKFILES or REQUIREMENTS.search(name)]

    @property
    def readable(self) -> list[str]:
        """The lockfiles whose failure means that something went wrong."""
        return [name for name in self.locks if PurePosixPath(name).name not in OTHER]

    @property
    def unlocked(self) -> list[str]:
        """Files that declare dependencies, with no lockfile beside them or in a parent directory."""
        present, found = set(self.files), []
        for name in self.files:
            path = PurePosixPath(name)
            wanted = {"packages.lock.json", "packages.config"} if path.suffix in DOTNET else UNLOCKED.get(path.name)
            if wanted is None or any((folder / lock).as_posix() in present for folder in path.parents for lock in wanted):
                continue
            marker = {".json": "ependencies", ".toml": "ependencies"}.get(path.suffix) \
                or ("PackageReference" if path.suffix in DOTNET else "")
            text = self.text(name) if marker else None
            if text is None or marker in text:  # a file that cannot be read may well declare some
                found.append(name)
        return found


def walk(root: Path) -> Project:
    project = Project(root)

    def failed(error: OSError) -> None:
        project.unreadable.append(Path(error.filename or root).name)

    for directory, folders, names in os.walk(root, onerror=failed):
        base = Path(directory)
        keep = []
        for name in sorted(folders):
            relative = (base / name).relative_to(root).as_posix()
            if is_link(base / name):
                project.links.append(relative)
            elif name in INSTALLED:
                project.installed.append(relative)
            elif name != ".git":
                keep.append(name)
        folders[:] = keep
        for name in sorted(names):
            relative = (base / name).relative_to(root).as_posix()
            (project.links if is_link(base / name) else project.files).append(relative)
    return project


def listed(label: str, items: Iterable[str]) -> list[str]:
    """One coverage-gap line, or none."""
    unique = sorted(set(items))
    if not unique:
        return []
    more = f" and {len(unique) - MAX_LISTED} more" if len(unique) > MAX_LISTED else ""
    return [f"{label} ({len(unique)}): {', '.join(clean(item, 160) for item in unique[:MAX_LISTED])}{more}"]


def _unpinned(project: Project, read: set[str]) -> list[str]:
    """Lines that Trivy leaves out without a word, because they do not name one exact version."""
    found = []
    for name in sorted(read):
        if not REQUIREMENTS.search(name):
            continue
        text = project.text(name)
        if text is None:
            found.append(f"unknown lines in {name}, which is too large to check")
        for line in (text or "").splitlines():
            line = line.partition("#")[0].strip()
            pin = line.partition(";")[0]  # a condition such as python_version == "3.11" pins nothing
            option, _, value = line.partition(" ")
            if option in {"-r", "--requirement"} and posixpath.normpath(f"{posixpath.dirname(name)}/{value}".lstrip("/")) in read:
                continue
            if option.startswith("-") and option.partition("=")[0] not in {"-r", "--requirement", "-e", "--editable"}:
                continue  # an option for pip, not a package
            if option and ("==" not in pin or "*" in pin or option.startswith("-")):
                found.append(f"{clean(line, 60)} in {name}")
    return found


def gaps(project: Project, read: set[str]) -> list[str]:
    """What a list made from the dependency files in `read` cannot contain."""
    unread = [f"{name} ({LOCKFILES.get(PurePosixPath(name).name, 'Python')})" for name in project.locks if name not in read]
    return [
        *listed("Dependency files Trivy found no packages in (unsupported, empty, unpinned or malformed)", unread),
        *listed("Dependencies are declared without a lockfile, so exact versions are unknown", project.unlocked),
        *listed("Requirements that name no exact version are missing", _unpinned(project, read)),
        *listed("Only the packages these files name are included, not what those packages need in turn",
                [name for name in read if REQUIREMENTS.search(name) or name.endswith("pom.xml")]),
        *listed("Software inside container images is not included",
                [name for name in project.files if CONTAINER.search(name)]),
        *listed("Links are not followed", project.links),
        *listed("Directories could not be read", project.unreadable)]
