"""Best-effort regex analysis for JavaScript/TypeScript, Java/Kotlin, Go and simpler facts elsewhere.

Input has comments blanked and very long lines removed. Patterns use bounded repetition so that a hostile
file cannot make them slow.
"""

from __future__ import annotations

import posixpath
import re
from bisect import bisect_left
from collections.abc import Iterator
from dataclasses import dataclass, field
from functools import lru_cache

from shrike.discovery import knowledge
from shrike.discovery.facts import Facts, Mount, Route, Router, join_path, resolve_routes
from shrike.discovery.files import SourceFile

JS_SUFFIXES = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx"}
JVM_SUFFIXES = {".java", ".kt"}
QUOTED = r"""["'`]([^"'`\n]{0,300})["'`]"""
STRING = re.compile(QUOTED)
MAX_ROUTES = 2000  # per file
VERBS = "get|post|put|patch|delete|options|head|all"

ENV_PATTERNS: dict[str, tuple[tuple[re.Pattern[str], bool], ...]] = {  # (pattern, required)
    "js": ((re.compile(r"\bprocess\.env\.([A-Za-z_]\w{0,100})"), False),
           (re.compile(r"\bprocess\.env\[\s{0,5}['\"]([A-Za-z_]\w{0,100})['\"]"), False),
           (re.compile(r"\bimport\.meta\.env\.([A-Z_]\w{0,100})"), False),
           (re.compile(r"\bconfigService\.getOrThrow(?:<\w{1,40}>)?\(\s{0,5}['\"]([A-Z_]\w{0,100})['\"]"), True)),
    "jvm": ((re.compile(r"\bSystem\.getenv\(\s{0,5}\"([A-Za-z_]\w{0,100})\""), False),),
    "go": ((re.compile(r"\bos\.(?:Getenv|LookupEnv)\(\s{0,5}\"([A-Za-z_]\w{0,100})\""), False),),
    "ruby": ((re.compile(r"\bENV\[\s{0,5}['\"]([A-Za-z_]\w{0,100})['\"]"), False),
             (re.compile(r"\bENV\.fetch\(\s{0,5}['\"]([A-Za-z_]\w{0,100})['\"]\s{0,5}\)"), True)),
    "php": ((re.compile(r"\b(?:getenv|env)\(\s{0,5}['\"]([A-Za-z_]\w{0,100})['\"]"), False),
            (re.compile(r"\$_ENV\[\s{0,5}['\"]([A-Za-z_]\w{0,100})['\"]"), False)),
    "rust": ((re.compile(r"\benv::var(?:_os)?\(\s{0,5}\"([A-Za-z_]\w{0,100})\""), False),
             (re.compile(r"(?<!option_)\benv!\(\s{0,5}\"([A-Za-z_]\w{0,100})\""), True)),
    "csharp": ((re.compile(r"\bGetEnvironmentVariable\(\s{0,5}\"([A-Za-z_]\w{0,100})\""), False),),
    "shell": ((re.compile(r"\$\{([A-Z_][A-Z0-9_]{0,100}):?\?"), True),),
}
FAMILY = {suffix: "js" for suffix in (*JS_SUFFIXES, ".vue", ".svelte")} | {
    ".java": "jvm", ".kt": "jvm", ".scala": "jvm", ".go": "go", ".rb": "ruby", ".php": "php", ".rs": "rust",
    ".cs": "csharp", ".sh": "shell", ".bash": "shell"}
HASH_COMMENTS = {".rb", ".sh", ".bash", ".graphql", ".gql"}

FIELD_NAMES = "|".join(sorted(knowledge.SENSITIVE, key=len, reverse=True)).replace("_", "_?")
# A declaration or property such as `password: string`, `String email;`, `card_number VARCHAR`, `Password string`.
SENSITIVE_FIELD = re.compile(
    rf"(?<![\w.$'\"-])[\"'`]?({FIELD_NAMES})[\"'`]?(?=\s{{0,5}}\??:|\s{{0,5}}[;=](?!=)|\s{{1,20}}(?:string|varchar|text|"
    rf"char|String|String\?|int|citext)\b)", re.IGNORECASE)
REQUEST_FIELD = re.compile(rf"\b(?:body|query|params|headers|cookies)\.({FIELD_NAMES})\b", re.IGNORECASE)
OUTBOUND = re.compile(
    rf"\b(?:fetch|axios(?:\.(?:{VERBS}))?|got|http\.(?:Get|Post)|https?\.(?:get|request))\(\s{{0,5}}"
    r"""["'`]https?://([A-Za-z0-9.-]{4,200})""")

JS_IMPORT = re.compile(
    rf"\bimport\s{{1,5}}(?:type\s{{1,5}})?(?:(\w{{1,80}})|\*\s{{1,5}}as\s{{1,5}}(\w{{1,80}})|"
    rf"(?:\w{{1,80}}\s{{0,5}},\s{{0,5}})?\{{([^{{}}]{{0,2000}})\}})\s{{1,5}}from\s{{0,5}}{QUOTED}")
JS_REQUIRE = re.compile(
    rf"\b(?:const|let|var)\s{{1,5}}(?:(\w{{1,80}})|\{{([^{{}}]{{0,2000}})\}})\s{{0,5}}=\s{{0,5}}"
    rf"require\(\s{{0,5}}{QUOTED}\s{{0,5}}\)")
JS_ANY_IMPORT = re.compile(rf"\b(?:from\s{{0,5}}|require\(\s{{0,5}}|import\(\s{{0,5}}|import\s{{1,5}}){QUOTED}")
JS_ROUTER = re.compile(
    r"\b(?:const|let|var)\s{1,5}(\w{1,80})(?:\s{0,5}:\s{0,5}[\w.<>]{1,80})?\s{0,5}=\s{0,5}(?:await\s{1,5})?"
    r"(?:new\s{1,5})?(express\.Router|express|Router|[Ff]astify|KoaRouter|Hono|"
    r"require\(['\"](?:express|fastify)['\"]\)(?:\.Router)?)(?:<[^<>\n]{0,100}>)?\(")
JS_DEFAULT_EXPORT = re.compile(r"\b(?:module\.exports\s{0,5}=|export\s{1,5}default)\s{0,5}(\w{1,80})\s{0,5}(?:;|\n|$)")
JS_ROUTE = re.compile(rf"\b(\w{{1,80}})\s{{0,20}}\.({VERBS}|use|route|register)\(")
CHAINED = re.compile(rf"\s{{0,200}}\.({VERBS})\(")
IDENTIFIER = re.compile(r"[A-Za-z_$][\w$]{0,80}")
EXPRESS_LIKE = {"Express", "Fastify", "Koa", "Hono"}

ANNOTATION = re.compile(r"@([A-Z]\w{1,60})")
CLASS_START = re.compile(r"\s{0,200}(?:(?:export|default|public|abstract|final|open|data)\s{1,20}){0,4}class\b")
NEST_VERBS = {"Get": "GET", "Post": "POST", "Put": "PUT", "Patch": "PATCH", "Delete": "DELETE", "All": "ANY",
              "Head": "HEAD", "Options": "OPTIONS", "Sse": "GET"}
SPRING_VERBS = {"GetMapping": "GET", "PostMapping": "POST", "PutMapping": "PUT", "PatchMapping": "PATCH",
                "DeleteMapping": "DELETE"}
SPRING_GUARDS = {"PreAuthorize", "Secured", "RolesAllowed", "PostAuthorize"}
SPRING_PATHS = re.compile(r"(?:^\s{0,50}|\b(?:value|path)\s{0,5}=\s{0,5})[{\[]?\s{0,50}((?:\"[^\"\n]{0,300}\"[\s,]{0,50}){1,20})")

GO_TITLE_VERBS = {"Get", "Post", "Put", "Patch", "Delete", "All"}
GO_ROUTE = re.compile(r"\b(\w{1,80})\.(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|Any|Get|Post|Put|Patch|Delete|All|"
                      r"HandleFunc|Handle)\(\s{0,20}[\"`]([^\"`\n]{0,300})[\"`]")
GO_GROUP = re.compile(r"\b(\w{1,80})\s{0,5}:?=\s{0,5}(\w{1,80})\.(?:Group|PathPrefix)\(\s{0,5}\"([^\"\n]{0,300})\"")
GO_NESTED = re.compile(r"\b\w{1,80}\.(?:Route|Group)\(\s{0,5}\"([^\"\n]{0,300})\"\s{0,5},\s{0,5}func\b")
GO_METHODS = re.compile(r"\.Methods\(([^()]{0,200})\)")
GO_IMPORT = re.compile(r"^\s{0,20}(?:import\s{1,5})?(?:[\w.]{1,60}\s{1,5})?\"([\w./-]{1,200})\"\s{0,20}$", re.MULTILINE)
GO_ROUTER_PARAMETER = re.compile(r"\*gin\.RouterGroup\b|\*echo\.Group\b|\bfiber\.Router\b")


@lru_cache(maxsize=2)
def _newlines(text: str) -> list[int]:
    return [index for index, char in enumerate(text) if char == "\n"]


def line_of(text: str, offset: int) -> int:
    return bisect_left(_newlines(text), offset) + 1


def arguments(text: str, start: int, limit: int = 5000) -> tuple[str, int]:
    """Text between the parenthesis that opens just before `start` and its partner, and the end offset."""
    depth, position, end = 1, start, min(len(text), start + limit)
    while position < end:
        char = text[position]
        if char in "\"'`":
            closing = position + 1
            while closing < end and text[closing] != char:
                closing += 2 if text[closing] == "\\" else 1
            position = closing
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if not depth:
                return text[start:position], position + 1
        position += 1
    return text[start:end], end


def guard_in(text: str) -> str | None:
    return next((name for name in IDENTIFIER.findall(STRING.sub("", text))
                 if knowledge.AUTH_NAME.search(name)), None)


@dataclass
class JsModule:
    file: SourceFile
    text: str
    imports: dict[str, tuple[str, str]] = field(default_factory=dict)  # local -> (specifier, exported name)
    default: str = ""


class OtherProject:
    def __init__(self, facts: Facts) -> None:
        self.facts = facts
        self.modules: dict[str, JsModule] = {}
        self.routers: dict[tuple[str, str], Router] = {}
        self.routes: list[Route] = []
        self.nest: list[tuple[SourceFile, str]] = []
        self.nest_prefix = ""
        self.spring: list[tuple[SourceFile, str]] = []

    def add(self, file: SourceFile, text: str) -> None:
        family = FAMILY.get(file.suffix)
        if file.is_test:
            return
        for pattern, required in ENV_PATTERNS.get(family or "", ()):
            for match in pattern.finditer(text):
                if match.group(1) != "NODE_ENV":
                    self.facts.env(match.group(1), file.rel, line_of(text, match.start()), required)
        self._sensitive(file, text)
        for match in OUTBOUND.finditer(text):
            if "." in match.group(1) and match.group(1) != "127.0.0.1":
                self.facts.integration(match.group(1), file.rel, line_of(text, match.start()), "HTTP call")
        if family == "js":
            self._js(file, text)
        elif family == "jvm":
            self._jvm(file, text)
        elif family == "go":
            self._go(file, text)

    def _sensitive(self, file: SourceFile, text: str) -> None:
        for pattern, detail in ((SENSITIVE_FIELD, "declared field"), (REQUEST_FIELD, "read from a request")):
            for match in pattern.finditer(text):
                name = match.group(1)
                self.facts.sensitive(name if knowledge.sensitive(name) else name.lower(), file.rel,
                                     line_of(text, match.start()), detail)

    # --- JavaScript and TypeScript ---------------------------------------------------------------

    def _js(self, file: SourceFile, text: str) -> None:
        module = JsModule(file, text)
        for match in JS_IMPORT.finditer(text):
            default, star, names, source = match.groups()
            if default or star:
                module.imports[default or star] = (source, "")
            self._named(module, names, source)
        for match in JS_REQUIRE.finditer(text):
            if match.group(1):
                module.imports[match.group(1)] = (match.group(3), "")
            self._named(module, match.group(2), match.group(3))
        for match in JS_ANY_IMPORT.finditer(text):
            source = match.group(1)
            if source and not source.startswith((".", "/")):
                parts = source.split("/")
                package = "/".join(parts[:2]) if source.startswith("@") else parts[0]
                self.facts.recognize(package, file.rel, line_of(text, match.start()), "import")
        found = JS_DEFAULT_EXPORT.search(text)
        module.default = found.group(1) if found else ""
        self.modules[file.rel] = module
        if "@Controller" in text:
            self.nest.append((file, text))
        if "setGlobalPrefix" in text and (prefix := re.search(rf"\bsetGlobalPrefix\(\s{{0,5}}{QUOTED}", text)):
            self.nest_prefix = prefix.group(1)

    @staticmethod
    def _named(module: JsModule, names: str | None, source: str) -> None:
        for item in (names or "").split(","):
            words = re.split(r" as | ?: ?", " ".join(item.split()))
            if words[0]:
                module.imports[words[-1]] = (source, words[0])

    def _js_file(self, module: JsModule, specifier: str) -> JsModule | None:
        if not specifier.startswith("."):
            return None
        base = posixpath.normpath(posixpath.join(module.file.folder, specifier))
        stem = re.sub(r"\.[cm]?jsx?$", "", base)
        for candidate in (base, *(stem + suffix for suffix in sorted(JS_SUFFIXES)),
                          *(f"{base}/index{suffix}" for suffix in sorted(JS_SUFFIXES))):
            if candidate in self.modules:
                return self.modules[candidate]
        return None

    def _js_locate(self, module: JsModule, expression: str) -> tuple[str, str] | None:
        """(file, variable) of a router passed to app.use(), either a name or an inline require()."""
        inline = re.search(rf"require\(\s{{0,5}}{QUOTED}\s{{0,5}}\)", expression)
        if inline:
            source, name = inline.group(1), ""
        else:
            match = IDENTIFIER.fullmatch(expression.strip())
            if not match:
                return None
            if match.group(0) not in module.imports:
                return module.file.rel, match.group(0)
            source, name = module.imports[match.group(0)]
        target = self._js_file(module, source)
        return (target.file.rel, name or target.default) if target else None

    def analyze(self) -> None:
        server = {item.name for item in self.facts.manifest.frameworks} & EXPRESS_LIKE
        if server:
            framework = min(server)
            for module in self.modules.values():
                self._js_routers(module, framework)
            for module in self.modules.values():
                self._js_routes(module)
            resolve_routes(self.facts, self.routers, self.routes)
            if not self.routes:
                self.facts.tree.gaps.append(f"{framework} is used, but none of its routes were recognized")
        for file, text in self.nest:
            self._annotated(file, text, "NestJS")
        prefix = self._spring_prefix
        for file, text in self.spring:
            self._annotated(file, text, "Spring", prefix)

    _spring_prefix = ""

    def set_spring_prefix(self, prefix: str) -> None:
        self._spring_prefix = prefix

    def _js_routers(self, module: JsModule, framework: str) -> None:
        for match in JS_ROUTER.finditer(module.text):
            constructor = match.group(2)
            if constructor.startswith("require"):  # const app = require('express')()
                package = "fastify" if "fastify" in constructor else "express"
                constructor = "express.Router" if constructor.endswith("Router") else package
            if constructor == "Router" and module.imports.get("Router", ("",))[0] in {"@angular/router", "next/router"}:
                continue
            name = {"fastify": "Fastify", "Fastify": "Fastify", "KoaRouter": "Koa", "Hono": "Hono"}.get(
                constructor, framework)
            self.routers[module.file.rel, match.group(1)] = Router(name)
            if constructor in {"express", "fastify", "Fastify", "Hono"}:
                self.facts.entry_point(module.file.rel, module.file.rel, line_of(module.text, match.start()),
                                       f"{name} application")
        # Plugins and `module.exports = (app) => {...}` receive the application as a parameter.
        for match in re.finditer(r"\b(?:function\s{0,5}\w{0,80}\s{0,5}|async\s{0,5}|=\s{0,5}|default\s{0,5})"
                                 r"\(\s{0,5}(app|router|fastify|server)\b", module.text):
            self.routers.setdefault((module.file.rel, match.group(1)), Router(framework))
            if (module.file.rel, module.default) not in self.routers:
                module.default = match.group(1)

    def _js_routes(self, module: JsModule) -> None:
        text, rel = module.text, module.file.rel
        for match in self.facts.capped(JS_ROUTE.finditer(text), MAX_ROUTES, rel):
            owner = self.routers.get((rel, match.group(1)))
            key = (rel, match.group(1))
            if owner is None:  # exported from another module and imported here
                located = self._js_locate(module, match.group(1)) if match.group(1) in module.imports else None
                if located is None or located not in self.routers:
                    continue
                key = located
            verb = match.group(2)
            body, end = arguments(text, match.end())
            first = re.match(rf"\s{{0,50}}{QUOTED}", body)
            path = first.group(1) if first else None
            line = line_of(text, match.start())
            if verb in {"use", "register"}:
                self._js_mount(module, key, body, path if first else "", first.end() if first else 0, line)
            elif path is None or "${" in path:
                if verb != "route" and "," in body:  # app.get("setting") has one argument
                    self.facts.runtime_paths.add(rel)
            elif verb == "route":
                position = end
                while chained := CHAINED.match(text, position):
                    inner, position = arguments(text, chained.end())
                    self.routes.append(Route(key, self._verb(chained.group(1)), path, line,
                                             guard_in(self._middleware(inner))))
            elif path.startswith(("/", "*")) and first and body[first.end():].lstrip().startswith(","):
                self.routes.append(Route(key, self._verb(verb), path, line,
                                         guard_in(self._middleware(body[first.end():]))))

    @staticmethod
    def _verb(verb: str) -> str:
        return "ANY" if verb == "all" else verb.upper()

    @staticmethod
    def _middleware(body: str) -> str:
        """The part of a route's arguments before the inline handler. The last named handler is not a guard."""
        head = re.split(r"=>|\bfunction\b", body[:2000], maxsplit=1)[0]
        return head if head != body[:2000] else head.rpartition(",")[0]

    def _js_mount(self, module: JsModule, parent: tuple[str, str], body: str, prefix: str | None, start: int,
                  line: int) -> None:
        if option := re.search(rf"\bprefix\s{{0,5}}:\s{{0,5}}{QUOTED}", body):  # Fastify
            prefix = option.group(1)
        if prefix and re.search(r"\b(?:graphqlHTTP|expressMiddleware|createYoga|createHandler)\b", body):
            self.routes.append(Route(parent, "POST", prefix, line))
        pieces = [piece for piece in re.split(r",(?![^()]{0,500}\))", body[start:start + 2000]) if piece.strip()]
        for piece in pieces:
            child = self._js_locate(module, piece)
            if child in self.routers and child != parent:
                assert child is not None
                others = ",".join(other for other in pieces if other is not piece)
                self.routers[child].mounts.append(Mount(parent, prefix or "", guard_in(others)))

    # --- decorators and annotations --------------------------------------------------------------

    @staticmethod
    def _runs(text: str) -> Iterator[tuple[int, dict[str, str], bool]]:
        """Groups of adjacent annotations: (offset, name -> arguments, whether they decorate a class)."""
        position = 0
        while first := ANNOTATION.search(text, position):
            run: dict[str, str] = {}
            offset = position = first.start()
            while match := ANNOTATION.match(text, position):
                position = match.end()
                body = ""
                if text[position:position + 1] == "(":
                    body, position = arguments(text, position + 1)
                run.setdefault(match.group(1), body)
                while position < len(text) and text[position].isspace():
                    position += 1
            yield offset, run, bool(CLASS_START.match(text, position))

    def _annotated(self, file: SourceFile, text: str, framework: str, root: str = "") -> None:
        prefixes, class_guard, active = [""], None, False
        for offset, run, on_class in self._runs(text):
            guard = guard_in(run["UseGuards"]) or "UseGuards" if "UseGuards" in run else next(
                (name for name in run if name in SPRING_GUARDS), None)
            if on_class:
                if framework == "NestJS":
                    active = "Controller" in run
                    found = STRING.search(run.get("Controller", ""))
                    prefixes = [join_path(self.nest_prefix, found.group(1) if found else "")]
                else:
                    active = bool({"RestController", "Controller"} & run.keys())
                    prefixes = [join_path(root, path) for path in self._spring_paths(run.get("RequestMapping", ""))]
                class_guard = guard
                continue
            if not active:
                continue
            for name, body in run.items():
                if framework == "NestJS" and name in NEST_VERBS:
                    found = STRING.search(body)
                    methods, paths = [NEST_VERBS[name]], [found.group(1) if found else ""]
                elif framework == "Spring" and name in SPRING_VERBS:
                    methods, paths = [SPRING_VERBS[name]], self._spring_paths(body)
                elif framework == "Spring" and name == "RequestMapping":
                    methods = re.findall(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b", body) or ["ANY"]
                    paths = self._spring_paths(body)
                else:
                    continue
                for method in methods:
                    for prefix in prefixes:
                        for path in paths:
                            self.facts.endpoint(method, join_path(prefix, path), file.rel, line_of(text, offset),
                                                framework, None if "Public" in run else guard or class_guard)

    @staticmethod
    def _spring_paths(body: str) -> list[str]:
        found = SPRING_PATHS.search(body)
        return re.findall(r'"([^"\n]{0,300})"', found.group(1))[:20] if found else [""]

    def _jvm(self, file: SourceFile, text: str) -> None:
        if re.search(r"\bstatic\s{1,20}void\s{1,20}main\s{0,20}\(|^\s{0,20}fun\s{1,20}main\s{0,20}\(", text, re.MULTILINE):
            boot = "@SpringBootApplication" in text
            self.facts.entry_point(file.rel, file.rel, None, "Spring Boot application" if boot else "main method")
        if re.search(r"^\s{0,20}import\s{1,5}(?:javax\.swing|javafx)\b", text, re.MULTILINE):
            self.facts.framework("JavaFX" if "javafx" in text else "Swing", file.rel, None, "import")
            self.facts.app_types.add("desktop")
        if "Controller" in text and "Mapping" in text:
            self.spring.append((file, text))
        if "@EnableWebSecurity" in text or "SecurityFilterChain" in text:
            self.facts.auth("Spring Security", file.rel, None, "security configuration")

    # --- Go --------------------------------------------------------------------------------------

    def _go(self, file: SourceFile, text: str) -> None:
        if re.search(r"^package\s{1,5}main\b", text, re.MULTILINE) and re.search(r"^func\s{1,5}main\(", text, re.MULTILINE):
            self.facts.entry_point(file.rel, file.rel, None, "Go main package")
        imports = {match.group(1) for match in GO_IMPORT.finditer(text)}
        for package in sorted(imports):
            self.facts.recognize(package, file.rel, None, "import")
        if "flag" in imports:
            self.facts.framework("flag", file.rel, None, "import")
            self.facts.possible_cli = True
        known = {knowledge.FRAMEWORKS[name][0] for name in imports if name in knowledge.FRAMEWORKS}
        frameworks = known & {"Gin", "Echo", "Fiber", "chi", "gorilla/mux"}
        if "net/http" not in imports and not frameworks:
            return
        framework = min(frameworks) if frameworks else "net/http"
        groups = {match.group(1): (match.group(2), match.group(3)) for match in GO_GROUP.finditer(text)}
        nested = [(match.start(), arguments(text, text.index("(", match.start()) + 1, 20_000)[1], match.group(1))
                  for match in self.facts.capped(GO_NESTED.finditer(text), 200, file.rel)]
        if GO_ROUTER_PARAMETER.search(text):
            self.facts.runtime_paths.add(file.rel)
        for match in self.facts.capped(GO_ROUTE.finditer(text), MAX_ROUTES, file.rel):
            receiver, verb, path = match.groups()
            method, space, rest = path.partition(" ")
            if space and method.isupper():  # Go 1.22 patterns: "GET /users/{id}"
                path = rest.strip()
            else:
                method = "ANY" if verb in {"HandleFunc", "Handle", "Any", "All"} else verb.upper()
            # `client.Get("/x")` is an outgoing call unless a router with that style is in use.
            if not path.startswith("/") or (verb in GO_TITLE_VERBS and not frameworks & {"chi", "Fiber"}):
                continue
            methods = [method]
            body, end = arguments(text, text.index("(", match.start()) + 1)
            if method == "ANY" and (chained := GO_METHODS.match(text, end)):
                methods = re.findall(r"[A-Z]{3,7}", chained.group(1).replace("http.Method", "").upper()) or methods
            prefix, hops = "", 0
            while receiver in groups and hops < 10:
                receiver, part = groups[receiver]
                prefix, hops = join_path(part, prefix), hops + 1
            outer = [part for start, stop, part in nested if start < match.start() < stop]
            for item in methods:
                self.facts.endpoint(item, join_path(*outer, prefix, path), file.rel, line_of(text, match.start()),
                                    framework, guard_in(body.partition(",")[2].rpartition(",")[0]))
        if framework == "net/http" and "ListenAndServe" in text:
            self.facts.framework("net/http", file.rel, None, "import")
            self.facts.app_types.add("api")
