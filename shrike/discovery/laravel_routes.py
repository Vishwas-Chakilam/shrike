"""Laravel (and Lumen) routes from routes/*.php. Call chains are read as text; no PHP is run."""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, replace

from shrike.discovery import knowledge
from shrike.discovery.facts import Facts, join_path
from shrike.discovery.files import SourceFile
from shrike.discovery.other_code import line_of
from shrike.discovery.rails_routes import singular
from shrike.discovery.syntax import Call, chain, closing, first_string, quoted, split_arguments

FRAMEWORK = "Laravel"
MAX_CHAINS = 20_000
MAX_DEPTH = 15
ROUTES_FILE = re.compile(r"(?:^|/)routes/[\w./-]{1,200}\.php$")
START = re.compile(r"\bRoute(?=::\w)|\$(?:router|app|api)(?=->(?:get|post|put|patch|delete|options|group|addRoute)\b)|"
                   r"\b(?:Auth|Volt|Folio|Fortify)::(?:routes|route|path)\b|"
                   r"\b(?:require|include)(?:_once)?\b[^;\n\"']{0,200}[\"']/?([\w./-]{1,200}\.php)[\"']")
VERBS = {"get": "GET", "post": "POST", "put": "PUT", "patch": "PATCH", "delete": "DELETE", "options": "OPTIONS",
         "any": "ANY", "view": "GET", "inertia": "GET", "redirect": "ANY", "permanentRedirect": "ANY"}
SETTINGS = {"prefix", "middleware", "withoutMiddleware", "group", "only", "except", "name", "as", "controller", "domain",
            "namespace", "where", "whereNumber", "whereUuid", "whereAlpha", "whereAlphaNumeric", "whereIn", "whereUlid",
            "scopeBindings", "withoutScopedBindings", "names", "can", "missing", "withTrashed", "defaults", "block",
            "caseSensitive", "metadata", "uses", "action", "middlewareFor", "withoutMiddlewareFor", "creatable",
            "destroyable"}
NOT_ROUTES = {"has", "is", "current", "currentRouteName", "currentRouteAction", "model", "bind", "pattern", "patterns",
              "getRoutes", "input", "macro", "aliasMiddleware", "middlewareGroup", "pushMiddlewareToGroup", "getCurrentRoute"}
ACTIONS = (("index", "GET", "", False), ("create", "GET", "create", False), ("store", "POST", "", False),
           ("show", "GET", "", True), ("edit", "GET", "edit", True), ("update", "PUT", "", True),
           ("update", "PATCH", "", True), ("destroy", "DELETE", "", True))
FILE_REFERENCE = re.compile(r"[\"']/?([\w./-]{1,200}\.php)[\"']")
CLOSURE = re.compile(r"\bfunction\b[^{]{0,1000}\{|\bfn\s{0,5}\([^()]{0,300}\)\s{0,5}=>")
OPTION = re.compile(r"[\"'](\w{1,60})[\"']\s{0,10}=>\s{0,10}")


@dataclass(frozen=True)
class Scope:
    prefix: str = ""
    guard: str | None = None
    depth: int = 0


class LaravelRoutes:
    def __init__(self, facts: Facts) -> None:
        self.facts = facts
        self.files: dict[str, str] = {}
        self.loaders: dict[str, str] = {}  # service providers and bootstrap/app.php
        self.loaded: set[str] = set()
        self.budget = MAX_CHAINS

    def add(self, file: SourceFile, text: str) -> None:
        if file.is_test:
            return
        text = re.sub(r"^[ \t]{0,100}#(?!\[)[^\n]*", "", text, flags=re.MULTILINE)
        if ROUTES_FILE.search(file.rel):
            self.files[file.rel] = text
        elif "Route::" in text or "withRouting" in text:
            self.loaders[file.rel] = text

    def analyze(self) -> None:
        if not self.files and not any(item.name in {"Laravel", "Lumen"} for item in self.facts.manifest.frameworks):
            return
        for rel, text in self.loaders.items():
            self._scan(rel, text, 0, Scope(), frozenset())
        # A file that another routes file requires gets that file's scope, so it must not be listed on its own.
        required = {target for rel, text in self.files.items() for match in START.finditer(text) if match.group(1)
                    if (target := self._find(rel, match.group(1)))}
        for rel in [*(item for item in self.files if item not in required), *self.files]:
            if rel in self.loaded or rel.endswith(("/console.php", "/channels.php")):
                continue
            prefix = self._api_prefix(rel) if rel.endswith("routes/api.php") else ""
            self._load(rel, Scope(prefix), frozenset())
        if self.budget <= 0:
            self._gap("more statements than are evaluated", next(iter(self.files), "routes"))

    def _gap(self, what: str, rel: str) -> None:
        self.facts.partial(f"Laravel routes: {what}", rel)

    def _api_prefix(self, rel: str) -> str:
        """Laravel serves routes/api.php below /api unless told otherwise; Lumen does not."""
        root = rel.removesuffix("routes/api.php")
        for name in ("bootstrap/app.php", "app/Providers/RouteServiceProvider.php"):
            if found := re.search(r"\bapiPrefix:\s{0,20}[\"']([^\"'\n]{0,200})[\"']", self.loaders.get(root + name, "")):
                return found.group(1)
        return "" if any("lumen" in item.name.lower() for item in self.facts.manifest.dependencies) else "api"

    def _find(self, rel: str, name: str) -> str | None:
        """A referenced routes file: relative to the including file, or to the project."""
        folder = rel.rpartition("/")[0]
        root = re.split(r"(?:^|/)(?:routes|bootstrap|app)/", rel)[0]
        for base in (folder, root):
            candidate = posixpath.normpath(posixpath.join(base, name))
            if candidate in self.files:
                return candidate
        return None

    def _load(self, rel: str, scope: Scope, seen: frozenset[str]) -> None:
        self.loaded.add(rel)
        if rel in seen or scope.depth > MAX_DEPTH:
            return
        self._scan(rel, self.files[rel], 0, scope, seen | {rel})

    def _scan(self, rel: str, text: str, base: int, scope: Scope, seen: frozenset[str]) -> None:
        """Evaluate every chain in `text`, which starts at offset `base` of the file."""
        position = 0
        while found := START.search(text, position):
            position = found.end()
            self.budget -= 1
            if self.budget <= 0:
                return
            if self.budget % 200 == 0:
                self.facts.checkpoint()
            if found.group(1):
                if target := self._find(rel, found.group(1)):
                    self._load(target, replace(scope, depth=scope.depth + 1), seen)
                elif rel in self.files:
                    self._gap("included files that were not found", rel)
                continue
            if found.group() != "Route" and not found.group().startswith("$"):
                self._gap(f"{found.group()}(), which adds routes of its own", rel)
                continue
            calls = list(chain(text, found.end()))
            if calls:
                position = max(position, calls[-1].offset + len(calls[-1].args) + 1)
                self._chain(rel, calls, base, self._line(rel, base + found.start()), scope, seen)

    def _line(self, rel: str, offset: int) -> int:
        return line_of(self.files.get(rel) or self.loaders[rel], offset)

    def _chain(self, rel: str, calls: list[Call], base: int, line: int, scope: Scope, seen: frozenset[str]) -> None:
        prefix, guard = scope.prefix, scope.guard
        by_name = {call.name: call.args for call in calls}
        if calls[0].name in NOT_ROUTES:
            return
        for call in calls:  # settings apply to the whole chain, wherever they stand
            if call.name == "prefix":
                prefix = join_path(prefix, self._literal(call.args, rel) or "")
            elif call.name == "can":
                guard = "can"
            elif call.name == "middleware":
                guard = self._guard(call.args) or guard
            elif call.name == "withoutMiddleware" and self._guard(call.args):
                guard = None
        for call in calls:
            name = call.name
            if name == "group":
                self._group(rel, call, base, Scope(prefix, guard, scope.depth + 1), seen)
            elif name in VERBS or name in {"match", "addRoute"}:
                parts = split_arguments(call.args)
                several = name in {"match", "addRoute"}
                path = self._literal(parts[1] if several and len(parts) > 1 else call.args, rel)
                methods = [item.upper() for item in quoted(parts[0])] or ["ANY"] if several else [VERBS[name]]
                inline = self._guard(parts[1]) if len(parts) > 2 and "middleware" in parts[1] else None  # Lumen
                for method in methods if path is not None else []:
                    self.facts.endpoint(method, join_path(prefix, path or "/"), rel, line, FRAMEWORK, guard or inline)
            elif name in {"resource", "apiResource", "resources", "apiResources", "singleton", "apiSingleton"}:
                self._resource(name, call.args, by_name, rel, line, prefix, guard)
            elif name == "fallback":
                self._gap("a fallback route", rel)
            elif name == "shallow" or name == "parameters":
                self._gap(f"resources changed by {name}()", rel)
            elif name not in SETTINGS:
                self._gap(f"statements that were not understood ({name})", rel)

    def _literal(self, args: str, rel: str) -> str | None:
        found = first_string(args)
        if found is None:
            self.facts.runtime_paths.add(rel)
        return found

    @staticmethod
    def _guard(args: str) -> str | None:
        names = re.findall(r"[A-Za-z_][\w:.\\-]{1,100}", args)
        return next((name for name in names if knowledge.AUTH_NAME.search(name) or name.startswith("can:")), None)

    def _group(self, rel: str, call: Call, base: int, scope: Scope, seen: frozenset[str]) -> None:
        body = CLOSURE.search(call.args)
        head = call.args[:body.start()] if body else call.args
        for option in OPTION.finditer(head):  # Route::group(['prefix' => 'admin', 'middleware' => 'auth'], ...)
            value = split_arguments(head[option.end():option.end() + 2000])[0].rstrip("] \n\t")
            if option.group(1) == "prefix":
                scope = replace(scope, prefix=join_path(scope.prefix, self._literal(value, rel) or ""))
            elif option.group(1) == "middleware":
                scope = replace(scope, guard=self._guard(value) or scope.guard)
        if scope.depth > MAX_DEPTH:
            self._gap("nesting that is too deep", rel)
        elif body:
            end = closing(call.args, body.end(), "{}") if body.group().endswith("{") else len(call.args)
            self._scan(rel, call.args[body.end():end], base + call.offset + body.end(), scope, seen)
        elif found := FILE_REFERENCE.search(call.args):
            if target := self._find(rel, found.group(1)):
                self._load(target, scope, seen)
            else:
                self._gap("included files that were not found", rel)
        else:
            self._gap("groups defined elsewhere", rel)

    def _resource(self, name: str, args: str, chained: dict[str, str], rel: str, line: int, prefix: str,
                  guard: str | None) -> None:
        single = "ingleton" in name
        limits: dict[str, set[str] | None] = {"only": None, "except": None}
        for option in OPTION.finditer(args):
            if option.group(1) in limits:
                limits[option.group(1)] = set(quoted(split_arguments(args[option.end():option.end() + 2000])[0]))
        for key in ("only", "except"):
            if key in chained:
                limits[key] = set(quoted(chained[key])) or None
                if limits[key] is None:
                    self._gap("action lists computed at run time", rel)
        if name.endswith("s"):
            names: list[str | None] = [*re.findall(r"[\"']([\w./-]{1,200})[\"']\s{0,10}=>", args)]
        else:
            names = [self._literal(args, rel)]
        only, excluded = limits["only"], limits["except"] or set()
        for resource in names:
            if not resource:
                continue
            *parents, last = resource.strip("/").split(".")
            path = prefix
            for parent in parents:
                path = join_path(path, parent, f"{{{self._parameter(parent)}}}")
            collection = join_path(path, last)
            member = collection if single else f"{collection}/{{{self._parameter(last)}}}"
            for action, method, suffix, on_member in ACTIONS:
                if (only is not None and action not in only) or action in excluded \
                        or (name.startswith("api") and action in {"create", "edit"}) \
                        or (single and action in {"index", "create", "store", "destroy"}):
                    continue
                self.facts.endpoint(method, join_path(member if on_member else collection, suffix), rel, line, FRAMEWORK,
                                    guard)

    @staticmethod
    def _parameter(name: str) -> str:
        return singular(name.rpartition("/")[2]).replace("-", "_")
