"""Ruby on Rails routes from config/routes.rb. The DSL is read as a tree of statements; no Ruby is run."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field, replace

from shrike.discovery import knowledge
from shrike.discovery.facts import Facts, join_path
from shrike.discovery.files import SourceFile
from shrike.discovery.syntax import quoted, split_arguments

FRAMEWORK = "Ruby on Rails"
MAX_STATEMENTS = 20_000  # evaluated in total: concerns can include each other many times over
MAX_DEPTH = 25
ROUTES_FILE = re.compile(r"(?:^|/)config/routes(?:\.rb|/.{1,200}\.rb)$")
VERBS = {"get", "post", "put", "patch", "delete", "options"}
OPENS = re.compile(r"(?:\bdo|\{)\s{0,20}(?:\|[^|]{0,200}\|)?$")
INLINE = re.compile(r"^(.{0,500}?[\w)\"'])\s{0,20}(?:\{|\bdo\b)\s{0,5}((?:resources?|get|post|put|patch|delete|match|root|"
                    r"namespace|scope|member|collection)\b.{0,1500}?)\s{0,20}(?:\}|\bend)$")
WORD = re.compile(r"^(?:[\w:]{1,100}\.)?(\w{1,60})[?!]?")
HASH_KEY = re.compile(r"^(?::?[\"']?(\w{1,60})[\"']?\s{0,5}=>|(\w{1,60}):(?!:))\s{0,20}(.*)$", re.DOTALL)
SYMBOLS = re.compile(r":(\w{1,100})|[\"']([\w/-]{1,100})[\"']")
LITERAL_LIST = re.compile(r"^(?::\w+|[\"'][^\"']*[\"']|%[iIwW][\[({][\w\s-]*[\])}]|\[[\w\s:,\"'-]*\])$")
ACTIONS = (("index", "GET", "", False), ("create", "POST", "", False), ("new", "GET", "new", False),
           ("show", "GET", "", True), ("edit", "GET", "edit", True), ("update", "PATCH", "", True),
           ("update", "PUT", "", True), ("destroy", "DELETE", "", True))
TRANSPARENT = {"constraints", "defaults", "with_options", "if", "unless", "else", "elsif", "controller", "draw", "begin",
               "routes", "application", "direct", "resolve"}
NEUTRAL = {"require", "require_relative", "end", "include", "extend", "puts", "localized"}


@dataclass
class Statement:
    text: str
    line: int
    children: list[Statement] = field(default_factory=list)


@dataclass(frozen=True)
class Scope:
    """Where a route declared at this point ends up."""

    nested: str = ""      # prefix of ordinary routes
    collection: str = ""  # the enclosing resource
    member: str = ""
    guard: str | None = None
    file: str = ""
    depth: int = 0

    def at(self, prefix: str) -> Scope:
        return replace(self, nested=prefix, collection=prefix, member=prefix, depth=self.depth + 1)


def singular(name: str) -> str:
    """Close to Rails' inflector for ordinary words; it only names a path parameter."""
    if name.endswith("ies") and len(name) > 4:
        return name[:-3] + "y"
    if re.search(r"(?:ss|sh|ch|x|us)es$", name):
        return name[:-2]
    return {"people": "person", "children": "child"}.get(name, name if name.endswith("ss") else name.removesuffix("s"))


def parse(text: str) -> tuple[list[Statement], bool]:
    """Statements with their do/end or brace blocks, and whether every block was closed properly."""
    root = Statement("", 0)
    stack = [root]
    balanced, buffer, start = True, "", 0
    text = re.sub(r"^=begin\b.*?(?:^=end\b[^\n]*|\Z)", lambda match: "\n" * match.group().count("\n"), text,
                  flags=re.DOTALL | re.MULTILINE)
    for number, raw in enumerate(text.split("\n"), 1):
        line = raw.strip()
        if not line:
            continue
        start = start if buffer else number
        buffer = f"{buffer} {line}".strip()
        if len(buffer) < 4000 and (buffer.endswith((",", "\\", "=>", "(", "[")) or buffer.count("(") > buffer.count(")")
                                   or buffer.count("[") > buffer.count("]")):
            continue
        statement, buffer = Statement(buffer, start), ""
        if re.match(r"^(?:end\b|\})", statement.text):
            if len(stack) > 1:
                stack.pop()
            else:
                balanced = False
            continue
        if re.match(r"^(?:else|elsif)\b", statement.text):
            continue
        stack[-1].children.append(statement)
        if inline := INLINE.match(statement.text):
            statement.text = inline.group(1)
            statement.children = [Statement(part.strip(), start) for part in inline.group(2).split(";")]
        elif OPENS.search(statement.text) or re.match(r"^(?:if|unless|case|begin)\b", statement.text):
            statement.text = OPENS.sub("", statement.text).strip()
            stack.append(statement)
    return root.children, balanced and len(stack) == 1 and not buffer


def options(text: str) -> tuple[list[str], dict[str, str]]:
    """Positional arguments and options of a DSL call."""
    body = WORD.sub("", text, count=1).strip()
    if body.startswith("(") and body.endswith(")"):
        body = body[1:-1]
    body = re.sub(r"\s(?:if|unless)\s[^\"']{0,300}$", "", body)
    positional, named = [], dict[str, str]()
    for part in split_arguments(body):
        if key := HASH_KEY.match(part):
            named[key.group(1) or key.group(2)] = key.group(3).strip()
        elif part:
            positional.append(part)
    return positional, named


class RailsRoutes:
    def __init__(self, facts: Facts) -> None:
        self.facts = facts
        self.files: dict[str, str] = {}
        self.api_only: set[str] = set()
        self.concerns: dict[str, list[Statement]] = {}
        self.drawn: set[str] = set()
        self.trees: dict[str, list[Statement]] = {}
        self.budget = MAX_STATEMENTS

    def add(self, file: SourceFile, text: str) -> None:
        if ROUTES_FILE.search(file.rel) and not file.is_test:
            self.files[file.rel] = text
        elif file.rel.endswith("config/application.rb") and re.search(r"\bapi_only\s{0,5}=\s{0,5}true", text):
            self.api_only.add(file.rel.removesuffix("config/application.rb"))
        elif file.name.endswith("_controller.rb") and not file.is_test:
            for name in re.findall(r"^\s{0,20}before_action\s{1,5}:(\w{1,100})[!?]?", text, re.MULTILINE)[:50]:
                if knowledge.AUTH_NAME.search(name):
                    self.facts.auth(f"Rails before_action {name}", file.rel, None, "applies to actions of its controller")
                    self.facts.partial("guards set by before_action in Rails controllers", file.rel)

    def analyze(self) -> None:
        for rel, text in self.files.items():
            self.facts.checkpoint()
            self.trees[rel], balanced = parse(text)
            if not balanced:
                self._gap("blocks that could not be matched", rel)
        main = [rel for rel in self.files if rel.endswith("config/routes.rb")]
        for rel in main:
            self._run(rel)
        for rel in self.files:
            if rel not in main and rel not in self.drawn:
                if ".routes.draw" in self.files[rel]:
                    self._run(rel)
                else:
                    self._gap("a file that is never drawn", rel)
        if self.budget <= 0:
            self._gap("more statements than are evaluated", main[0] if main else "config/routes.rb")

    def _run(self, rel: str) -> None:
        self.concerns = {}
        if re.search(r"Engine\.routes\.draw", self.files[rel]):
            self._gap("an engine, whose mount point is not applied", rel)
        self._block(self.trees[rel], Scope(file=rel))

    def _gap(self, what: str, rel: str) -> None:
        self.facts.partial(f"Rails routes: {what}", rel)

    def _block(self, statements: Iterable[Statement], scope: Scope) -> None:
        for statement in statements:
            self.budget -= 1
            if self.budget <= 0:
                return
            if scope.depth > MAX_DEPTH:
                self._gap("nesting that is too deep", scope.file)
                return
            self._statement(statement, scope)

    def _statement(self, item: Statement, scope: Scope) -> None:
        text = item.text
        found = WORD.match(text)
        name = found.group(1) if found else ""
        if ".routes.draw" in text or name in TRANSPARENT and name != "draw" and item.children:
            self._block(item.children, replace(scope, depth=scope.depth + 1))
            return
        if "#{" in text or re.search(r"\.each\b", text):
            self._gap("paths computed at run time", scope.file)
            return
        positional, named = options(text)
        if named.get("shallow", "").startswith("true"):
            self._gap("shallow nesting", scope.file)
        if name in VERBS or name == "match":
            self._verb(name, positional, named, item, scope)
        elif name == "root":
            self._emit("GET", scope.nested or "/", item, scope)
        elif name in {"resources", "resource"}:
            self._resources(name == "resource", positional, named, item, scope)
        elif name == "namespace":
            names = self._names(positional)
            path = self._path(named.get("path"), scope) if "path" in named else names[0] if names else None
            self._inside(path, item, scope)
        elif name == "scope":
            paths = [self._path(part, scope) for part in positional]
            if "path" in named:
                paths.append(self._path(named["path"], scope))
            self._inside(None if None in paths else join_path(*(path or "" for path in paths)) if paths else "", item, scope)
        elif name in {"member", "collection", "nested", "new", "shallow"}:
            prefix = {"member": scope.member, "collection": scope.collection,
                      "new": f"{scope.collection}/new"}.get(name, scope.nested)
            self._block(item.children, scope.at(prefix))
        elif name == "concern":
            for concern in self._names(positional):
                self.concerns[concern] = item.children
        elif name == "concerns":
            self._concerns(" ".join(positional), scope)
        elif name in {"authenticate", "authenticated"}:
            self._block(item.children, replace(scope, guard=name, depth=scope.depth + 1))
        elif name == "draw":
            self._draw(self._names(positional), scope)
        elif name == "mount":
            self._mount(text, named, item, scope)
        elif name.startswith("devise_") or name in {"use_doorkeeper", "unauthenticated"}:
            self._gap(f"{name}, which adds routes of its own", scope.file)
            self._block(item.children, scope)
        elif name not in NEUTRAL | TRANSPARENT:
            self._gap(f"statements that were not understood ({name or 'unknown'})", scope.file)

    def _inside(self, path: str | None, item: Statement, scope: Scope) -> None:
        if path is None:
            self._gap("paths computed at run time", scope.file)
            return
        self._block(item.children, scope.at(join_path(scope.nested, path) if path else scope.nested))

    def _path(self, text: str | None, scope: Scope) -> str | None:
        """A literal path. Rails writes optional parts as `(.:format)`."""
        found = re.fullmatch(r"[\"']([^\"']{0,300})[\"']|:(\w{1,100})", (text or "").strip())
        if not found:
            return None
        return re.sub(r"\([^()]{0,100}\)", "", found.group(1)) if found.group(1) is not None else found.group(2)

    @staticmethod
    def _names(parts: list[str]) -> list[str]:
        return [left or right for part in parts for left, right in SYMBOLS.findall(part)]

    def _listed(self, text: str, scope: Scope) -> set[str] | None:
        if not LITERAL_LIST.match(text):
            self._gap("action lists computed at run time", scope.file)
            return None
        return set(re.findall(r"\w+", re.sub(r"^%[iIwW]", "", text)))

    def _verb(self, name: str, positional: list[str], named: dict[str, str], item: Statement, scope: Scope) -> None:
        # `get "x" => "c#a"` puts the path in the hash key, which options() cannot name when it has slashes.
        arrow = re.match(rf"^{name}\s{{0,5}}\(?\s{{0,5}}[\"']([^\"']{{0,300}})[\"']\s{{0,5}}=>", item.text)
        if arrow:
            paths: list[str | None] = [re.sub(r"\([^()]{0,100}\)", "", arrow.group(1))]
        else:
            paths = [self._path(part, scope) for part in positional]
        if not paths or None in paths:
            self._gap("paths computed at run time", scope.file)
        methods = [name.upper()]
        if name == "match":
            via = named.get("via", ":all")
            methods = ["ANY"] if ":all" in via else [word.upper() for word in re.findall(r"\w+", via) if word in VERBS]
        prefix = {"member": scope.member, "collection": scope.collection}.get(
            named.get("on", "").lstrip(":"), scope.nested)
        for path in paths:
            if path is not None:
                for method in methods or ["ANY"]:
                    self._emit(method, join_path(prefix, path), item, scope)

    def _resources(self, single: bool, positional: list[str], named: dict[str, str], item: Statement, scope: Scope) -> None:
        names = self._names(positional)
        if not names:
            self._gap("paths computed at run time", scope.file)
        only = self._listed(named["only"], scope) if "only" in named else None
        excluded = self._listed(named["except"], scope) or set() if "except" in named else set()
        api = any(scope.file.startswith(folder) for folder in self.api_only) or named.get("api") == "true"
        if "path_names" in named:
            self._gap("renamed new and edit paths", scope.file)
        for name in names:
            path = self._path(named["path"], scope) if "path" in named else name
            if path is None:
                self._gap("paths computed at run time", scope.file)
                continue
            parameter = (self._names([named["param"]]) or ["id"])[0] if "param" in named else "id"
            collection = join_path(scope.nested, path) if path else scope.nested
            member = collection if single else f"{collection.rstrip('/')}/{{{parameter}}}"
            nested = collection if single else (
                f"{collection.rstrip('/')}/{{{singular(name).replace('-', '_')}_{parameter}}}")
            for action, method, suffix, on_member in ACTIONS:
                if (only is not None and action not in only) or action in excluded or (single and action == "index") \
                        or (api and action in {"new", "edit"}):
                    continue
                self._emit(method, join_path(member if on_member else collection, suffix), item, scope)
            inner = replace(scope, nested=nested, collection=collection, member=member, depth=scope.depth + 1)
            if "concerns" in named:
                self._concerns(named["concerns"], inner)
            self._block(item.children, inner)

    def _concerns(self, text: str, scope: Scope) -> None:
        for name in self._names([text]) or re.findall(r"\w+", re.sub(r"^%[iIwW]", "", text)):
            if name in self.concerns:
                self._block(self.concerns[name], replace(scope, depth=scope.depth + 1))
            else:
                self._gap("concerns defined elsewhere", scope.file)

    def _draw(self, names: list[str], scope: Scope) -> None:
        for name in names:
            rel = f"{scope.file.partition('config/routes')[0]}config/routes/{name}.rb"
            if rel in self.trees and scope.depth < MAX_DEPTH:
                self.drawn.add(rel)
                self._block(self.trees[rel], replace(scope, file=rel, depth=scope.depth + 1))
            else:
                self._gap("drawn files that were not found", scope.file)

    def _mount(self, text: str, named: dict[str, str], item: Statement, scope: Scope) -> None:
        where = named.get("at") or text.rpartition("=>")[2]
        path = next(iter(quoted(where)), None)
        self._gap("mounted engines, whose own routes are not listed", scope.file)
        if path is not None:
            self._emit("ANY", join_path(scope.nested, path), item, scope)

    def _emit(self, method: str, path: str, item: Statement, scope: Scope) -> None:
        self.facts.endpoint(method, path or "/", scope.file, item.line, FRAMEWORK, scope.guard)
