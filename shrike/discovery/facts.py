"""Collects what the analyzers find. The one place where repository text is cleaned before it is stored."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from itertools import islice

from shrike.contracts import Dependency, Endpoint, Located, Manifest
from shrike.discovery import knowledge
from shrike.discovery.files import SourceFile, Tree, clean

MAX_ITEMS = 5000
MAX_DEPENDENCIES = 20_000
PLACEHOLDERS = (
    (re.compile(r"\(\?P<(\w{1,60})>[^()]{0,200}\)"), r"{\1}"),      # Django re_path
    (re.compile(r"<(?:[^<>:]{1,60}:)?(\w{1,60})>"), r"{\1}"),       # Flask, Django path
    (re.compile(r"\{(\w{1,60}):[^{}]{0,200}\}"), r"{\1}"),          # FastAPI converters, Spring and gorilla regexes
    (re.compile(r"\{(\w{1,60})\?\}"), r"{\1}"),                     # Laravel optional parameters
    (re.compile(r"(?<=[/.-])[:*](\w{1,60})(?:\([^()]{0,200}\))?\??"), r"{\1}"),  # Express, Gin, Nest
)
ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,120}$")


def normalize_path(path: str) -> str:
    """One style for every framework: /users/{id}."""
    path = path[:500]
    for pattern, replacement in PLACEHOLDERS:
        path = pattern.sub(replacement, path)
    path = re.sub(r"/{2,}", "/", "/" + path.lstrip("^").removesuffix("$"))
    return path or "/"


def command_summary(command: str) -> str:
    """A command line without the arguments that could hold a secret."""
    words, hide = [], False
    for word in command[:1000].split():
        if hide or "=" in word or "://" in word:
            hide = False
            continue
        hide = word.startswith("-") and bool(re.search(r"pass|token|secret|key|auth|user", word, re.IGNORECASE))
        words.append(word)
    return " ".join(words)


def join_path(*parts: str) -> str:
    joined = ""
    for part in parts:
        part = part.strip().lstrip("^").removesuffix("$")
        if part:
            joined = f"{joined.rstrip('/')}/{part.lstrip('/')}" if joined else part
    return normalize_path(joined)


@dataclass
class Facts:
    tree: Tree
    manifest: Manifest
    app_types: set[str] = field(default_factory=set)
    required_env: dict[str, str] = field(default_factory=dict)  # name -> file that needs it
    documented_env: set[str] = field(default_factory=set)
    runtime_paths: set[str] = field(default_factory=set)  # files whose route prefix is computed at run time
    unlisted: dict[str, list[str]] = field(default_factory=dict)  # what was recognized but not extracted -> files
    malformed: list[str] = field(default_factory=list)
    possible_cli: bool = False  # uses a CLI library but declares no command
    uses_pytest: bool = False
    checkpoint: Callable[[], None] = lambda: None  # raises to cancel

    def __post_init__(self) -> None:
        self._seen: set[tuple[str, ...]] = set()
        self._clean: dict[str, str] = {}
        self._full: set[str] = set()
        self.test_files: set[str] | None = None  # filled when first needed

    def clean(self, text: object) -> str:
        key = str(text)[:2000]
        if key not in self._clean:
            self._clean[key] = clean(key)
        return self._clean[key]

    def _new(self, kind: str, target: list, *key: str) -> bool:
        if (kind, *key) in self._seen:
            return False
        limit = MAX_DEPENDENCIES if kind == "dependencies" else MAX_ITEMS
        if len(target) >= limit:
            if kind not in self._full:
                self._full.add(kind)
                self.tree.gaps.append(f"Only the first {limit} {kind} are listed")
            return False
        self._seen.add((kind, *key))
        return True

    def _add(self, kind: str, target: list[Located], name: str, file: str | None, line: int | None, detail: str,
             per_file: bool) -> None:
        name = self.clean(name)
        file = self.clean(file) if file else None
        if name and self._new(kind, target, name.lower(), (file or "") if per_file else ""):
            target.append(Located(name=name, file=file, line=line, detail=self.clean(detail)))

    def framework(self, name: str, file: str, line: int | None = None, detail: str = "") -> None:
        self._add("frameworks", self.manifest.frameworks, name, file, line, detail, False)

    def entry_point(self, name: str, file: str, line: int | None = None, detail: str = "") -> None:
        if self.test_files is None:
            self.test_files = {item.rel for item in self.tree.files if item.is_test}
        if file in self.test_files:  # a fixture is not how the application starts
            return
        self._add("entry points", self.manifest.entry_points, name, file, line, detail, True)

    def auth(self, name: str, file: str, line: int | None = None, detail: str = "") -> None:
        self._add("authentication mechanisms", self.manifest.auth, name, file, line, detail, False)

    def data_store(self, name: str, file: str, line: int | None = None, detail: str = "") -> None:
        self._add("data stores", self.manifest.data_stores, name, file, line, detail, False)

    def integration(self, name: str, file: str, line: int | None = None, detail: str = "") -> None:
        self._add("integrations", self.manifest.integrations, name, file, line, detail, False)

    def test_suite(self, name: str, file: str, detail: str = "") -> None:
        self._add("test suites", self.manifest.test_suites, name, file, None, detail, True)

    def sensitive(self, name: str, file: str, line: int | None, detail: str) -> None:
        category = knowledge.sensitive(name)
        if category:
            self._add("sensitive fields", self.manifest.sensitive_data, knowledge.snake(name), file, line,
                      f"{category}; {detail}", True)

    def env(self, name: str, file: str, line: int | None = None, required: bool = False, origin: str = "code") -> None:
        """Names only. A value must never reach this method."""
        if not ENV_NAME.match(name):
            return
        self._add("environment variables", self.manifest.env_vars, name, file, line,
                  f"{'required' if required else 'optional'}; {origin}", True)
        if required:
            self.required_env.setdefault(name, file)

    def endpoint(self, method: str, path: str, file: str, line: int | None, framework: str,
                 auth_hint: str | None = None) -> None:
        method, path = self.clean(method).upper(), self.clean(normalize_path(path))
        if self._new("endpoints", self.manifest.endpoints, method, path, file):
            self.manifest.endpoints.append(Endpoint(method=method, path=path, file=self.clean(file), line=line,
                                                    framework=framework,
                                                    auth_hint=self.clean(auth_hint) if auth_hint else None))

    def dependency(self, name: str, version: str | None, ecosystem: str, file: str, dev: bool = False,
                   every_version: bool = False) -> None:
        name = self.clean(name)
        if version is not None and ("://" in version or "@" in version):
            version = None  # URLs may carry credentials
        if name and self._new("dependencies", self.manifest.dependencies, name.lower(), file,
                              (version or "") if every_version else ""):
            self.manifest.dependencies.append(Dependency(
                name=name, version=self.clean(version) if version else None, ecosystem=ecosystem,
                manifest=self.clean(file), dev=dev))

    def package_manager(self, name: str) -> None:
        if name not in self.manifest.package_managers:
            self.manifest.package_managers.append(name)

    def blocker(self, text: str) -> None:
        text = self.clean(text)
        if text not in self.manifest.blockers and len(self.manifest.blockers) < 100:
            self.manifest.blockers.append(text)

    def recognize(self, package: str, file: str, line: int | None, how: str) -> None:
        """Apply everything Shrike knows about a package seen as a dependency or an import."""
        key = package.lower()
        if known := knowledge.FRAMEWORKS.get(key):
            self.framework(known[0], file, line, how)
            # Web projects often import click for a helper, so a CLI library alone is only a hint.
            self.app_types.update(set(known[1]) - {"cli"})
            self.possible_cli |= "cli" in known[1]
        if store := knowledge.DATA_STORES.get(key):
            self.data_store(store, file, line, how)
        if service := knowledge.INTEGRATIONS.get(key):
            self.integration(service, file, line, how)
        if mechanism := knowledge.AUTH.get(key):
            self.auth(mechanism, file, line, how)

    def partial(self, what: str, file: str) -> None:
        """Note routes that exist but cannot be listed, so that their absence is never silent."""
        files = self.unlisted.setdefault(self.clean(what), [])
        if file not in files[-1:]:
            files.append(file)

    def capped(self, matches: Iterator[re.Match[str]], limit: int, file: str) -> Iterator[re.Match[str]]:
        """The first matches, with a coverage gap if there are more."""
        yield from islice(matches, limit)
        if next(matches, None) is not None:
            self.partial(f"declarations after the first {limit} in one file", file)

    def broken(self, file: SourceFile, reason: str) -> None:
        self.malformed.append(file.rel)
        self.tree.skip(f"could not be parsed ({reason})", file.rel)


@dataclass
class Mount:
    parent: tuple[str, str]
    prefix: str
    auth: str | None = None


@dataclass
class Router:
    """A Flask/FastAPI/Express application or router object, identified by (file, variable)."""

    framework: str
    prefix: str = ""
    auth: str | None = None
    mounts: list[Mount] = field(default_factory=list)
    replace_prefix: bool = False  # Flask: register_blueprint(url_prefix=...) overrides the blueprint's own


@dataclass
class Route:
    owner: tuple[str, str]
    method: str
    path: str
    line: int
    auth: str | None = None


def _guard(*names: str | None) -> str | None:
    """The first guard, unless one of them is "": explicitly open to everyone, which wins in ASP.NET Core."""
    return "" if "" in names else next((name for name in names if name), None)


def resolve_routes(facts: Facts, routers: dict[tuple[str, str], Router], routes: Iterable[Route]) -> None:
    """Combine each route with every prefix its router is mounted under, across files."""
    limit = 20  # hostile input could mount routers in exponentially many ways

    def prefixes(key: tuple[str, str], seen: frozenset[tuple[str, str]]) -> list[tuple[str, str | None]]:
        router = routers.get(key)
        if router is None or key in seen or len(seen) > 10:
            return [("", None)]
        found: list[tuple[str, str | None]] = []
        for mount in router.mounts[:limit]:
            own = "" if router.replace_prefix and mount.prefix else router.prefix
            for prefix, auth in prefixes(mount.parent, seen | {key}):
                found.append((join_path(prefix, mount.prefix, own), _guard(auth, mount.auth, router.auth)))
                if len(found) >= limit:
                    return found
        return found or [(router.prefix, router.auth)]

    cache: dict[tuple[str, str], list[tuple[str, str | None]]] = {}
    for route in routes:
        if route.owner not in cache:
            cache[route.owner] = prefixes(route.owner, frozenset())
        router = routers.get(route.owner)
        for prefix, auth in cache[route.owner]:
            facts.endpoint(route.method, join_path(prefix, route.path) if route.path else prefix or "/",
                           route.owner[0], route.line, router.framework if router else "", _guard(route.auth, auth) or None)
