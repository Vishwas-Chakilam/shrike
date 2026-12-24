"""ASP.NET Core routes: attribute-routed controllers and minimal APIs."""

from __future__ import annotations

import re
from bisect import bisect_right
from dataclasses import dataclass, field

from shrike.discovery import knowledge
from shrike.discovery.facts import Facts, Mount, Route, Router, join_path, resolve_routes
from shrike.discovery.files import SourceFile
from shrike.discovery.other_code import MAX_ROUTES, line_of
from shrike.discovery.syntax import chain, closing, first_string, quoted, split_arguments

FRAMEWORK = "ASP.NET Core"
MODIFIERS = r"(?:(?:public|private|protected|internal|sealed|abstract|static|partial|async|virtual|override|new)\s{1,20}){0,8}"
CLASS = re.compile(r"\b(?:class|record)\s{1,20}(\w{1,100})(?:<[^<>]{0,200}>)?\s{0,20}(?:\([^(){}]{0,2000}\))?\s{0,20}"
                   r"(?::\s{0,20}([\w.]{1,200}))?")
CLASS_AHEAD = re.compile(rf"\s{{0,200}}{MODIFIERS}(?=(?:class|record)\s)")
METHOD_AHEAD = re.compile(rf"\s{{0,200}}{MODIFIERS}[\w.<>\[\]?, ]{{1,200}}?\b(\w{{1,100}})\s{{0,5}}\(")
SECTION = re.compile(r"(?:^|[{};])[ \t]{0,200}\[", re.MULTILINE)
NEXT_SECTION = re.compile(r"\s{0,200}\[")
ATTRIBUTE = re.compile(r"^(?:\w{1,20}:\s{0,5})?([\w.]{1,100}?)(?:Attribute)?\s{0,5}(?:\((.*)\))?$", re.DOTALL)
HTTP = {"HttpGet": "GET", "HttpPost": "POST", "HttpPut": "PUT", "HttpPatch": "PATCH", "HttpDelete": "DELETE",
        "HttpHead": "HEAD", "HttpOptions": "OPTIONS"}
MAP = {"MapGet": "GET", "MapPost": "POST", "MapPut": "PUT", "MapPatch": "PATCH", "MapDelete": "DELETE", "Map": "ANY",
       "MapMethods": "", "MapHealthChecks": "GET", "MapHub": "WEBSOCKET"}
NOT_LISTED = {"MapControllerRoute", "MapDefaultControllerRoute", "MapAreaControllerRoute", "MapRazorPages",
              "MapRazorComponents", "MapBlazorHub", "MapGrpcService", "MapReverseProxy", "MapODataRoute",
              "MapFallbackToFile", "MapFallback", "MapIdentityApi", "MapDynamicControllerRoute"}
# Files with routes that are only reported: suffix -> (what they are, what must occur in them).
PAGES = {".cshtml": ("Razor Pages", r"@page\b"), ".razor": ("Blazor pages", r"@page\b"), ".aspx": ("Web Forms pages", ""),
         ".asmx": ("ASP.NET web services", ""), ".svc": ("WCF services", ""),
         ".fs": ("F# routes", r"\[<(?:Http\w{3,7}|Route)\b|\.Map(?:Get|Post|Put|Patch|Delete|Group)\b|\brout(?:e|ef|eCi)\s{1,5}\""),
         ".vb": ("Visual Basic routes", r"(?i)<(?:Http\w{3,7}|Route)\b|\.Map(?:Get|Post|Put|Patch|Delete|Group)\b")}
RECEIVER = re.compile(r"\b(\w{1,80})(?=\s{0,200}\.\s{0,20}(?:Map(?:[A-Z]\w{0,80})?|RequireAuthorization)\s{0,5}[(<])")
ASSIGNED = re.compile(r"\b(\w{1,80})\s{0,20}=\s{0,20}$")
EXTENSION = re.compile(r"\bstatic\s{1,20}[\w.<>?]{1,100}\s{1,20}(\w{1,100})\s{0,5}\(\s{0,20}this\s{1,20}"
                       r"(?:I?EndpointRouteBuilder|RouteGroupBuilder|WebApplication|IApplicationBuilder)\s{1,20}(\w{1,80})")
PARAMETER = re.compile(r"\{\*{0,2}(\w{1,100})[^{}]{0,300}\}")


@dataclass
class Controller:
    name: str
    base: str
    file: SourceFile
    offset: int
    attributes: list[tuple[str, str]] = field(default_factory=list)

    @property
    def is_controller(self) -> bool:
        return self.name.endswith("Controller") or self.base.endswith(("Controller", "ControllerBase")) or any(
            name == "ApiController" for name, _ in self.attributes)


class DotNetRoutes:
    def __init__(self, facts: Facts) -> None:
        self.facts = facts
        self.files: list[tuple[SourceFile, str]] = []
        self.texts: dict[str, str] = {}
        self.controllers: dict[str, Controller] = {}
        self.actions: list[tuple[Controller, str, int, list[tuple[str, str]]]] = []
        self.routers: dict[tuple[str, str], Router] = {}
        self.routes: list[Route] = []
        self.extensions: dict[str, tuple[str, str]] = {}  # method name -> its router parameter
        self.pending: list[tuple[str, tuple[str, str], str, str | None]] = []

    def add(self, file: SourceFile, text: str) -> None:
        if not file.is_test:
            self.files.append((file, text))
            self.texts[file.rel] = text

    def page(self, file: SourceFile, text: str) -> None:
        """Kinds of files that declare routes in ways that are not read."""
        kind = PAGES[file.suffix]
        if not file.is_test and (not kind[1] or re.search(kind[1], text)):
            self.facts.partial(kind[0], file.rel)

    def analyze(self) -> None:
        for file, text in self.files:
            self.facts.checkpoint()
            if "[Http" in text or "Route(" in text or "AcceptVerbs" in text or "Controller" in text:
                self._controllers(file, text)
            if re.search(r":\s{0,5}Endpoint(?:WithoutRequest|WithMapping)?\s{0,5}[<{]", text):
                self.facts.partial("FastEndpoints classes", file.rel)
            if ".Map" in text:
                self._minimal(file, text)
        for controller, method, offset, attributes in self.actions:
            self._action(controller, method, offset, attributes)
        for name, parent, prefix, guard in self.pending:
            if child := self.extensions.get(name):
                self.routers[child].mounts.append(Mount(parent, prefix, guard))
            elif name.startswith("Map") and name not in {"MapControllers", "MapWhen", "MapOpenApi", "MapSwagger",
                                                         "MapStaticAssets"}:
                self.facts.partial(f"ASP.NET Core {name}()", parent[0])
        resolve_routes(self.facts, self.routers, self.routes)

    # --- controllers -----------------------------------------------------------------------------

    def _controllers(self, file: SourceFile, text: str) -> None:
        classes = [Controller(match.group(1), match.group(2) or "", file, match.start())
                   for match in self.facts.capped(CLASS.finditer(text), MAX_ROUTES, file.rel)]
        starts = [item.offset for item in classes]
        by_offset = dict(zip(starts, classes, strict=True))
        position, count = 0, 0
        while opened := SECTION.search(text, position):
            count += 1
            if count > MAX_ROUTES * 5:
                self.facts.partial(f"attributes after the first {MAX_ROUTES * 5} in one file", file.rel)
                break
            attributes: list[tuple[str, str]] = []
            begin, position = opened.start(), opened.end()
            while True:  # adjacent [A] [B, C("x")] sections belong together
                end = closing(text, position, "[]", 5000)
                for item in split_arguments(text[position:end]):
                    if found := ATTRIBUTE.match(item):
                        attributes.append((found.group(1).rpartition(".")[2], (found.group(2) or "").strip()))
                position = end + 1
                following = NEXT_SECTION.match(text, position)
                if not following:
                    break
                position = following.end()
            if ahead := CLASS_AHEAD.match(text, position):
                if owner := by_offset.get(ahead.end()):
                    owner.attributes += attributes
                continue
            index = bisect_right(starts, begin) - 1
            method = METHOD_AHEAD.match(text, position)
            if index >= 0 and method and any(name in HTTP or name in {"Route", "AcceptVerbs"} for name, _ in attributes):
                self.actions.append((classes[index], method.group(1), begin, attributes))
        routed = {id(action[0]) for action in self.actions}
        for known in classes:
            if known.is_controller:
                self.controllers.setdefault(known.name, known)
                abstract = "abstract" in text[max(0, known.offset - 60):known.offset]
                if id(known) not in routed and not abstract:
                    self.facts.partial("ASP.NET Core controllers without route attributes (conventional routing)", file.rel)

    def _inherited(self, controller: Controller, *names: str) -> list[tuple[str, str]]:
        """Attributes with one of these names on the class, or on the nearest base class that has any."""
        for _ in range(8):
            if found := [item for item in controller.attributes if item[0] in names]:
                return found
            base = self.controllers.get(controller.base.rpartition(".")[2])
            if base is None or base is controller:
                break
            controller = base
        return []

    def _template(self, args: str, file: SourceFile) -> str | None:
        """The template of a route attribute, or None if it has none."""
        found = first_string(args)
        if found is None and args and not re.match(r"\s{0,20}(?:Name|Order)\s{0,5}=", args):
            self.facts.runtime_paths.add(file.rel)
        return found

    def _action(self, controller: Controller, method: str, offset: int, attributes: list[tuple[str, str]]) -> None:
        file = controller.file
        if not controller.is_controller:
            return
        verbs: list[tuple[str, str | None]] = []
        for name, args in attributes:
            if name in HTTP:
                verbs.append((HTTP[name], self._template(args, file)))
            elif name == "AcceptVerbs":
                route = re.search(r"\bRoute\s{0,5}=\s{0,5}\"([^\"]{0,300})\"", args)
                positional = [item for item in split_arguments(args) if "=" not in item]
                verbs += [(verb.upper(), route.group(1) if route else None) for item in positional for verb in quoted(item)]
        own = [self._template(args, file) for name, args in attributes if name == "Route"]
        templates = [item for item in own if item is not None]
        if not verbs:
            verbs = [("ANY", None)]
        parents = [self._template(args, file) or "" for _, args in self._inherited(controller, "Route")]
        area = next((first_string(args) for _, args in self._inherited(controller, "Area")), None) or "area"
        names = {name for name, _ in attributes}
        guard = None if "AllowAnonymous" in names else self._guard(attributes) or self._guard(
            [] if self._inherited(controller, "AllowAnonymous") else self._class_guards(controller))
        text = self.texts[file.rel]
        for verb, template in verbs:
            paths: list[str | None] = [template] if template is not None else [*templates] or [None]
            for path in paths:
                if path is None and not parents:
                    self.facts.partial("ASP.NET Core controllers without route attributes (conventional routing)", file.rel)
                    continue
                absolute = path is not None and path.startswith(("/", "~/"))
                for parent in parents if parents and not absolute else [""]:
                    full = join_path(parent, (path or "").removeprefix("~"))
                    for token, value in (("controller", controller.name.removesuffix("Controller")), ("action", method),
                                         ("area", area)):
                        full = full.replace(f"[{token}]", value)
                    self.facts.endpoint(verb, PARAMETER.sub(r"{\1}", full), file.rel, line_of(text, offset), FRAMEWORK,
                                        guard)

    def _class_guards(self, controller: Controller) -> list[tuple[str, str]]:
        found = list(controller.attributes)
        for _ in range(8):
            base = self.controllers.get(controller.base.rpartition(".")[2])
            if base is None or base is controller:
                break
            found += base.attributes
            controller = base
        return found

    @staticmethod
    def _guard(attributes: list[tuple[str, str]]) -> str | None:
        return next((name for name, _ in attributes if name != "AllowAnonymous" and knowledge.AUTH_NAME.search(name)), None)

    # --- minimal APIs ----------------------------------------------------------------------------

    def _minimal(self, file: SourceFile, text: str) -> None:
        scopes: list[tuple[int, int, str]] = []
        for match in self.facts.capped(EXTENSION.finditer(text), 500, file.rel):
            header = closing(text, text.index("(", match.start(1)) + 1, limit=5000)
            brace = re.compile(r"\s{0,200}(\{|=>)").match(text, header + 1)
            if brace is None:
                continue
            end = closing(text, brace.end(), "{}") if brace.group(1) == "{" else text.find(";", brace.end())
            scopes.append((brace.end(), end if end >= 0 else len(text), match.group(1)))
            key = (file.rel, f"{match.group(1)}:{match.group(2)}")
            self.routers[key] = Router(FRAMEWORK)
            self.extensions.setdefault(match.group(1), key)

        def owner(name: str, offset: int) -> tuple[str, str]:
            scope = next((label for start, end, label in scopes if start <= offset < end), "")
            return file.rel, f"{scope}:{name}" if scope else name

        for match in self.facts.capped(RECEIVER.finditer(text), MAX_ROUTES, file.rel):
            calls = list(chain(text, match.end(), 20_000))
            parent = owner(match.group(1), match.start())
            prefix, guard, routes = "", None, list[Route]()
            for call in calls:
                if call.name == "MapGroup":
                    prefix = join_path(prefix, self._path(call.args, file) or "")
                elif call.name in MAP:
                    path = self._path(call.args, file)
                    if path is None and call.name != "Map":
                        continue
                    verbs = [verb.upper() for verb in quoted(",".join(split_arguments(call.args)[1:2]))] \
                        if call.name == "MapMethods" else [MAP[call.name]]
                    if path is not None:
                        routes += [Route(parent, verb, join_path(prefix, path), line_of(text, match.start()))
                                   for verb in verbs or ["ANY"]]
                elif call.name == "MapGraphQL":
                    path = self._path(call.args, file) if call.args.strip() else "/graphql"
                    self.facts.app_types.add("graphql")
                    if path is not None:
                        routes.append(Route(parent, "POST", join_path(prefix, path), line_of(text, match.start())))
                elif call.name == "RequireAuthorization":
                    guard = "RequireAuthorization"
                elif call.name == "AllowAnonymous":
                    guard = ""
                elif call.name in NOT_LISTED:
                    self.facts.partial(f"ASP.NET Core {call.name}()", file.rel)
                elif call.name.startswith("Map"):
                    self.pending.append((call.name, parent, prefix, guard))
            for route in routes:
                route.auth = guard
                route.path = PARAMETER.sub(r"{\1}", route.path)
            self.routes += routes
            assigned = ASSIGNED.search(text[max(0, match.start() - 120):match.start()])
            if not routes and calls and calls[0].name == "MapGroup" and assigned:
                self.routers[owner(assigned.group(1), match.start())] = Router(
                    FRAMEWORK, PARAMETER.sub(r"{\1}", prefix), guard, [Mount(parent, "")])
            elif not routes and guard and calls[0].name == "RequireAuthorization" and parent in self.routers:
                self.routers[parent].auth = guard  # `group.RequireAuthorization();` as its own statement

    def _path(self, args: str, file: SourceFile) -> str | None:
        found = first_string(args)
        if found is None and args.strip() and not re.match(r"\s{0,20}\w{1,60}\s{0,5}=>", args):
            self.facts.runtime_paths.add(file.rel)
        return found
