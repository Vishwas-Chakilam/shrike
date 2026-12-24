"""Python analysis with `ast`. Files are parsed, never imported."""

from __future__ import annotations

import ast
import warnings
from collections import deque
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from shrike.discovery import knowledge
from shrike.discovery.facts import Facts, Mount, Route, Router, join_path, resolve_routes
from shrike.discovery.files import SourceFile

HTTP_METHODS = {"get", "post", "put", "patch", "delete", "options", "head", "trace"}
ROUTER_CLASSES = {
    "flask.Flask": "Flask", "flask.Blueprint": "Flask", "quart.Quart": "Quart", "quart.Blueprint": "Quart",
    "fastapi.FastAPI": "FastAPI", "fastapi.APIRouter": "FastAPI", "fastapi.routing.APIRouter": "FastAPI",
    "starlette.applications.Starlette": "Starlette",
}
FASTAPI_SECURITY = {"OAuth2PasswordBearer", "OAuth2AuthorizationCodeBearer", "HTTPBearer", "HTTPBasic", "HTTPDigest",
                    "APIKeyHeader", "APIKeyCookie", "APIKeyQuery", "OpenIdConnect"}
HTTP_CLIENTS = {"requests", "httpx", "aiohttp", "urllib.request"}
LOG_METHODS = {"debug", "info", "warning", "error", "exception", "critical", "log"}
REQUEST_ATTRIBUTES = {"form", "args", "json", "data", "values", "headers", "cookies", "POST", "GET", "query_params"}
Key = tuple[str, str]
MAX_URL_VISITS = 2000  # modules that include each other multiply without a limit
MAX_SOURCE_BYTES = 20 * 1024 * 1024  # syntax trees need far more memory than their source
ANALYZED = (ast.Assign, ast.AnnAssign, ast.Call, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef, ast.Subscript)


@dataclass
class Module:
    file: SourceFile
    tree: ast.Module
    nodes: list[ast.AST]
    package: list[str]
    imports: dict[str, tuple[str, str | None, int]] = field(default_factory=dict)  # local -> (module, name, line)
    constants: dict[str, str] = field(default_factory=dict)
    functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = field(default_factory=dict)
    classes: dict[str, ast.ClassDef] = field(default_factory=dict)

    @property
    def rel(self) -> str:
        return self.file.rel

    def qualified(self, node: ast.AST | None) -> str:
        """Dotted import path of an expression such as `flask.Flask`, or ''."""
        names: list[str] = []
        while isinstance(node, ast.Attribute):
            names.append(node.attr)
            node = node.value
        if not isinstance(node, ast.Name) or node.id not in self.imports:
            return ""
        module, name, _ = self.imports[node.id]
        return ".".join(part for part in (module, name, *reversed(names)) if part)

    def text(self, node: ast.AST | None) -> str | None:
        """A string literal, or a module-level constant holding one."""
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.Name):
            return self.constants.get(node.id)
        return None


def keyword(call: ast.Call, *names: str) -> ast.AST | None:
    return next((item.value for item in call.keywords if item.arg in names), None)


def last_name(node: ast.AST | None) -> str:
    """The final identifier of `a.b.c`, `a.b.c(...)` or a name."""
    if isinstance(node, ast.Call):
        node = node.func
    if isinstance(node, ast.Attribute):
        return node.attr
    return node.id if isinstance(node, ast.Name) else ""


def parse(file: SourceFile, source: bytes) -> Module:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # invalid escape sequences in the project are not our output
        tree = ast.parse(source)
    parts = file.rel.removesuffix(file.path.suffix).split("/")
    module = Module(file, tree, [], parts[:-1])
    for node in ast.walk(tree):
        if isinstance(node, ANALYZED):
            module.nodes.append(node)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                module.imports[alias.asname or root] = (alias.name if alias.asname else root, None, node.lineno)
        elif isinstance(node, ast.ImportFrom):
            base = module.package[:len(module.package) - node.level + 1] if node.level else []
            source_module = ".".join([*base, *([node.module] if node.module else [])])
            for alias in node.names:
                module.imports[alias.asname or alias.name] = (source_module, alias.name, node.lineno)
    if file.is_test:  # only its imports matter, so let the tree be freed
        module.tree, module.nodes = ast.Module([], []), []
        return module
    for node in tree.body:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            module.functions[node.name] = node
        elif isinstance(node, ast.ClassDef):
            module.classes[node.name] = node
        elif isinstance(node, ast.Assign | ast.AnnAssign):
            value = node.value
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                for target in targets:
                    if isinstance(target, ast.Name):
                        module.constants[target.id] = value.value
    return module


class PythonProject:
    def __init__(self, facts: Facts) -> None:
        self.facts = facts
        self.modules: dict[str, Module] = {}
        self.by_suffix: dict[str, list[str]] = {}
        self.routers: dict[Key, Router] = {}
        self.routes: list[Route] = []
        self.included_urls: set[str] = set()
        self.source_bytes = 0
        self.url_visits = 0

    def add(self, file: SourceFile, source: bytes) -> None:
        self.source_bytes += len(source)
        if self.source_bytes > MAX_SOURCE_BYTES:
            self.facts.tree.truncated = True
            self.facts.tree.skip("beyond the Python analysis limit", file.rel)
            return
        try:
            module = parse(file, source)
        except SyntaxError as error:
            self.facts.broken(file, f"Python syntax, line {error.lineno}")
            return
        except (ValueError, RecursionError, MemoryError) as error:
            self.facts.broken(file, type(error).__name__)
            return
        self.modules[file.rel] = module
        dotted = file.rel.removesuffix(file.path.suffix).removesuffix("/__init__").split("/")
        for index in range(max(0, len(dotted) - 8), len(dotted)):
            self.by_suffix.setdefault(".".join(dotted[index:]), []).append(file.rel)

    def find_module(self, dotted: str, near: str) -> Module | None:
        candidates = self.by_suffix.get(dotted, [])
        if not candidates:
            return None

        def closeness(rel: str) -> int:
            shared = 0
            for left, right in zip(rel.split("/"), near.split("/"), strict=False):
                if left != right:
                    break
                shared += 1
            return shared

        return self.modules[max(sorted(candidates), key=closeness)]

    def locate(self, module: Module, node: ast.AST | None, depth: int = 0) -> Key | None:
        """Find the (file, name) an expression refers to, following imports between project files."""
        if depth > 5:
            return None
        if isinstance(node, ast.Name):
            if node.id not in module.imports or (module.rel, node.id) in self.routers:
                return module.rel, node.id
            source, name, _ = module.imports[node.id]
            target = self.find_module(source, module.rel)
            if target is None or name is None:
                return None
            if name in target.imports and (target.rel, name) not in self.routers:
                return self.locate(target, ast.Name(id=name), depth + 1)
            return target.rel, name
        if isinstance(node, ast.Attribute):
            dotted = module.qualified(node.value)
            target = self.find_module(dotted, module.rel) if dotted else None
            return (target.rel, node.attr) if target else None
        return None

    # --- analysis --------------------------------------------------------------------------------

    def analyze(self) -> None:
        application = [module for module in self.modules.values() if not module.file.is_test]
        self._each(application, self._imports, self._find_routers)
        self._each(application, self._facts, self._decorated_routes)
        self._each(application, self._mounts)
        resolve_routes(self.facts, self.routers, self.routes)
        self._django(application)

    def _each(self, modules: list[Module], *analyses: Callable[[Module], None]) -> None:
        """One absurdly nested file must not end discovery of the others."""
        for module in modules:
            self.facts.checkpoint()
            try:
                for analysis in analyses:
                    analysis(module)
            except RecursionError:
                self.facts.broken(module.file, "nested too deeply")

    def _imports(self, module: Module) -> None:
        guarded = any(
            isinstance(node, ast.If) and isinstance(node.test, ast.Compare) and last_name(node.test.left) == "__name__"
            for node in module.tree.body)
        for source, name, line in module.imports.values():
            for package in {source.split(".")[0], source, f"{source}.{name}" if name else source}:
                if package not in self.by_suffix:  # a local module may share a package's name
                    self.facts.recognize(package, module.rel, line, "import")
            if guarded and source.split(".")[0] == "argparse":
                self.facts.framework("argparse", module.rel, line, "import")
                self.facts.possible_cli = True
        if guarded:
            self.facts.entry_point(module.rel, module.rel, None, "Python script")
        if module.file.name == "__main__.py" and module.package:
            self.facts.entry_point(f"python -m {'.'.join(module.package)}", module.rel, None, "Python module")

    def _find_routers(self, module: Module) -> None:
        for node in module.nodes:
            if not isinstance(node, ast.Assign | ast.AnnAssign) or not isinstance(node.value, ast.Call):
                continue
            qualified = module.qualified(node.value.func)
            framework = ROUTER_CLASSES.get(qualified)
            graphql = qualified.endswith(("GraphQLRouter", "GraphQL")) and qualified.startswith(
                ("strawberry.", "ariadne."))
            if not framework and not graphql:
                continue
            prefix = keyword(node.value, "url_prefix", "prefix", "root_path")
            for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                name = last_name(target)
                if not name:
                    continue
                key = (module.rel, name)
                self.routers[key] = Router(framework or "GraphQL", self._prefix(module, prefix),
                                           self._depends(keyword(node.value, "dependencies")))
                if graphql:
                    self.routes.append(Route(key, "POST", "", node.lineno))
                elif qualified in {"flask.Flask", "quart.Quart", "fastapi.FastAPI",
                                   "starlette.applications.Starlette"}:
                    kind = "WSGI" if framework == "Flask" else "ASGI"
                    dotted = module.rel.removesuffix(".py").removesuffix("/__init__").replace("/", ".")
                    factory = next((item.name for item in module.functions.values()
                                    if item.lineno <= node.lineno <= (item.end_lineno or 0)), None)
                    self.facts.entry_point(f"{dotted}:{f'{factory}()' if factory else name}", module.rel,
                                           node.lineno, f"{kind} application{' factory' if factory else ''} "
                                                        f"({framework})")

    def _prefix(self, module: Module, node: ast.AST | None) -> str:
        if node is None:
            return ""
        value = module.text(node)
        if value is None:
            self.facts.runtime_paths.add(module.rel)
        return value or ""

    @staticmethod
    def _depends(node: ast.AST | None) -> str | None:
        """The guard inside `Depends(guard)`, `Security(guard)` or a list of them."""
        if node is None:
            return None
        for call in ast.walk(node):
            if isinstance(call, ast.Call) and last_name(call) in {"Depends", "Security"} and call.args:
                name = last_name(call.args[0])
                if last_name(call) == "Security" or knowledge.AUTH_NAME.search(name):
                    return name or "Security"
        return None

    def _guard(self, function: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef) -> str | None:
        for decorator in function.decorator_list:
            name = last_name(decorator)
            if name not in {"route", *HTTP_METHODS} and knowledge.AUTH_NAME.search(name):
                return name
        if isinstance(function, ast.ClassDef):
            return next((name for base in function.bases if (name := last_name(base))
                         and knowledge.AUTH_NAME.search(name)), None)
        defaults = [*function.args.defaults, *(item for item in function.args.kw_defaults if item)]
        annotations = [arg.annotation for arg in (*function.args.args, *function.args.kwonlyargs) if arg.annotation]
        for node in (*defaults, *annotations):
            if found := self._depends(node):
                return found
        for annotation in annotations:  # the common alias `CurrentUser = Annotated[User, Depends(...)]`
            if (name := last_name(annotation)) and knowledge.snake(name) in {"current_user", "current_active_user"}:
                return name
        return None

    def _methods(self, module: Module, call: ast.Call) -> list[str]:
        node = keyword(call, "methods")
        if isinstance(node, ast.List | ast.Tuple | ast.Set):
            return [value.upper() for item in node.elts if (value := module.text(item))][:10] or ["ANY"]
        return ["GET"] if node is None else ["ANY"]

    def _decorated_routes(self, module: Module) -> None:
        for node in module.nodes:
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                for decorator in node.decorator_list:
                    if isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Attribute):
                        self._route(module, decorator, decorator.func, node)
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in {
                    "add_url_rule", "add_api_route"}:
                owner = self.locate(module, node.func.value)
                path = module.text(node.args[0] if node.args else keyword(node, "rule", "path"))
                if owner in self.routers and path is not None:
                    assert owner is not None
                    for method in self._methods(module, node):
                        self.routes.append(Route(owner, method, path, node.lineno))

    def _route(self, module: Module, call: ast.Call, func: ast.Attribute,
               handler: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        if func.attr not in {"route", "api_route", "websocket", *HTTP_METHODS}:
            return
        owner = self.locate(module, func.value)
        if owner is None or owner not in self.routers:
            return
        path = module.text(call.args[0] if call.args else keyword(call, "path", "rule"))
        if path is None:
            self.facts.runtime_paths.add(module.rel)
            return
        guard = self._guard(handler) or self._depends(keyword(call, "dependencies"))
        methods = self._methods(module, call) if func.attr in {"route", "api_route"} else [
            "WEBSOCKET" if func.attr == "websocket" else func.attr]
        for method in methods:
            self.routes.append(Route(owner, method, path, handler.lineno, guard))

    def _mounts(self, module: Module) -> None:
        for call in module.nodes:
            if not isinstance(call, ast.Call) or not isinstance(call.func, ast.Attribute):
                continue
            name = call.func.attr
            if name not in {"register_blueprint", "include_router", "mount"}:
                continue
            child_node = call.args[-1] if name == "mount" and len(call.args) > 1 else (
                call.args[0] if call.args else keyword(call, "blueprint", "router", "app"))
            child = self.locate(module, child_node)
            # An application built inside a factory function is still a parent, found by its local name.
            parent = self.locate(module, call.func.value) or (module.rel, last_name(call.func.value))
            if child is None or child not in self.routers:
                continue
            prefix = call.args[0] if name == "mount" and call.args else keyword(call, "url_prefix", "prefix")
            router = self.routers[child]
            router.replace_prefix = name == "register_blueprint"
            router.mounts.append(Mount(parent, self._prefix(module, prefix),
                                       self._depends(keyword(call, "dependencies"))))

    # --- environment, data and integrations ------------------------------------------------------

    def _facts(self, module: Module) -> None:
        for node in module.nodes:
            if isinstance(node, ast.Subscript):
                value = module.text(node.slice)
                if value is None:
                    continue
                if module.qualified(node.value) == "os.environ":
                    if isinstance(node.ctx, ast.Load):
                        self.facts.env(value, module.rel, node.lineno, required=True)
                elif last_name(node.value) in REQUEST_ATTRIBUTES:
                    self.facts.sensitive(value, module.rel, node.lineno, "read from a request")
            elif isinstance(node, ast.Call):
                self._call(module, node)
            elif isinstance(node, ast.ClassDef):
                self._class(module, node)

    def _call(self, module: Module, call: ast.Call) -> None:
        facts, qualified, name = self.facts, module.qualified(call.func), last_name(call)
        first = module.text(call.args[0]) if call.args else None
        if first is not None:
            has_default = len(call.args) > 1 or keyword(call, "default") is not None
            if qualified in {"os.getenv", "os.environ.get", "os.environ.setdefault"}:
                facts.env(first, module.rel, call.lineno)
            elif qualified in {"decouple.config", "environ.Env", "environs.Env"} or (
                    isinstance(call.func, ast.Name) and call.func.id == "env") or (
                    isinstance(call.func, ast.Attribute) and last_name(call.func.value) == "env"):
                facts.env(first, module.rel, call.lineno, required=not has_default)
            elif isinstance(call.func, ast.Attribute) and name in {"get", "getlist"} and last_name(
                    call.func.value) in REQUEST_ATTRIBUTES | {"get_json"}:
                facts.sensitive(first, module.rel, call.lineno, "read from a request")
        if name in FASTAPI_SECURITY and qualified.startswith("fastapi."):
            facts.auth(f"FastAPI {name}", module.rel, call.lineno, "security scheme")
        if qualified.rpartition(".")[0].split(".")[0] in {"requests", "httpx"} or qualified.startswith(
                "urllib.request."):
            for argument in call.args[:2]:
                url = module.text(argument)
                try:
                    host = urlsplit(url or "").hostname
                except ValueError:
                    host = None
                if host and "." in host and not host.endswith((".local", ".test", ".example")) \
                        and host != "127.0.0.1":
                    facts.integration(host, module.rel, call.lineno, "HTTP call")
        if name in LOG_METHODS | {"print"} and (name == "print" or "log" in last_name(
                call.func.value if isinstance(call.func, ast.Attribute) else None).lower()):
            for argument in call.args:
                for part in ast.walk(argument):
                    if isinstance(part, ast.Name | ast.Attribute):
                        facts.sensitive(last_name(part), module.rel, call.lineno, "written to a log")

    def _class(self, module: Module, node: ast.ClassDef) -> None:
        settings = any(last_name(base) == "BaseSettings" for base in node.bases)
        prefix = ""
        if settings:
            for item in node.body:
                if isinstance(item, ast.Assign) and isinstance(item.value, ast.Call):
                    prefix = module.text(keyword(item.value, "env_prefix")) or prefix
        for item in node.body:
            if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
                name, value = item.target.id, item.value
            elif isinstance(item, ast.Assign) and len(item.targets) == 1 and isinstance(item.targets[0], ast.Name):
                name, value = item.targets[0].id, item.value
            else:
                continue
            if settings and name != "model_config":
                self.facts.env(f"{prefix}{name}".upper(), module.rel, item.lineno, required=value is None,
                               origin="settings class")
            elif not settings:
                self.facts.sensitive(name, module.rel, item.lineno, f"field of {node.name}")

    # --- Django ----------------------------------------------------------------------------------

    def _django(self, modules: list[Module]) -> None:
        roots: list[Module] = []
        for module in modules:
            if (dotted := module.constants.get("ROOT_URLCONF")) and (found := self.find_module(dotted, module.rel)):
                roots.append(found)
            for node in module.tree.body:
                if isinstance(node, ast.Assign) and last_name(node.targets[0]) == "DATABASES":
                    self._django_databases(module, node.value)
        # A project may ship several apps without settings; then every urls.py nobody includes is a root.
        with_urls = [module for module in modules if any(self._url_lists(module))]
        self._each(roots, self._url_root)
        self._each([module for module in with_urls if module not in roots], self._url_leftover)
        if self.url_visits > MAX_URL_VISITS:
            self.facts.tree.truncated = True
            self.facts.tree.gaps.append("Django URL modules include each other too often, so routes are incomplete")

    def _url_root(self, module: Module) -> None:
        self._url_module(module, "", frozenset())

    def _url_leftover(self, module: Module) -> None:
        if module.rel not in self.included_urls:
            self._url_root(module)

    def _django_databases(self, module: Module, value: ast.AST) -> None:
        for node in ast.walk(value):
            if isinstance(node, ast.Dict):
                for key, item in zip(node.keys, node.values, strict=True):
                    if module.text(key) == "ENGINE" and (engine := module.text(item)):
                        store = knowledge.DB_ENGINES.get(engine.rpartition(".")[2])
                        if store:
                            self.facts.data_store(store, module.rel, item.lineno, "Django settings")

    @staticmethod
    def _url_lists(module: Module) -> Iterator[ast.AST]:
        for node in module.tree.body:
            if not isinstance(node, ast.Assign | ast.AugAssign | ast.AnnAssign) or node.value is None:
                continue
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if any(last_name(target) == "urlpatterns" for target in targets):
                yield node.value

    def _url_module(self, module: Module, prefix: str, seen: frozenset[str]) -> None:
        self.included_urls.add(module.rel)
        self.url_visits += 1
        if self.url_visits > MAX_URL_VISITS or module.rel in seen or len(seen) > 8 or len(self.facts.manifest.endpoints) > 4000:
            return
        for value in self._url_lists(module):
            self._url_patterns(module, value, prefix, seen | {module.rel})

    def _url_patterns(self, module: Module, value: ast.AST, prefix: str, seen: frozenset[str]) -> None:
        pending = deque([value])
        while pending:
            node = pending.popleft()
            if isinstance(node, ast.List | ast.Tuple):
                pending.extend(node.elts)
            elif isinstance(node, ast.BinOp):
                pending.extend([node.left, node.right])
            elif isinstance(node, ast.Attribute) and node.attr == "urls":
                self._drf_router(module, node.value, prefix)
            elif isinstance(node, ast.Call) and last_name(node) in {"path", "re_path", "url"}:
                path = module.text(node.args[0]) if node.args else None
                view = node.args[1] if len(node.args) > 1 else keyword(node, "view")
                if path is None or view is None:
                    self.facts.runtime_paths.add(module.rel)
                    continue
                self._url_target(module, view, join_path(prefix, path) if path else prefix, node.lineno, seen)
            elif isinstance(node, ast.Call):  # i18n_patterns(...), format_suffix_patterns([...])
                pending.extend(node.args)

    def _url_target(self, module: Module, view: ast.AST, path: str, line: int, seen: frozenset[str]) -> None:
        if isinstance(view, ast.Call) and last_name(view) == "include" and view.args:
            included = view.args[0]
            if isinstance(included, ast.Tuple) and included.elts:
                included = included.elts[0]
            dotted = module.text(included) or module.qualified(included)
            if dotted and (target := self.find_module(dotted, module.rel)):
                self._url_module(target, path, seen)
            elif isinstance(included, ast.List | ast.Attribute):
                self._url_patterns(module, included, path, seen)
            return
        if isinstance(view, ast.Attribute) and view.attr == "urls" and last_name(view.value) == "site":
            self.facts.endpoint("ANY", path, module.rel, line, "Django", "Django admin login")
            return
        guard = None
        while isinstance(view, ast.Call) and last_name(view) != "as_view" and view.args:  # login_required(view)
            if knowledge.AUTH_NAME.search(last_name(view)):
                guard = last_name(view)
            view = view.args[0]
        if isinstance(view, ast.Call) and isinstance(view.func, ast.Attribute):  # View.as_view()
            view = view.func.value
        methods, found = self._view(module, view)
        for method in methods:
            self.facts.endpoint(method, path or "/", module.rel, line, "Django", guard or found)

    def _view(self, module: Module, view: ast.AST) -> tuple[list[str], str | None]:
        """HTTP methods and guard of a view function or class, when it can be found."""
        key = self.locate(module, view)
        target = self.modules.get(key[0]) if key else None
        if key is None or target is None:
            return ["ANY"], None
        if found := target.classes.get(key[1]):
            methods = [item.name.upper() for item in found.body
                       if isinstance(item, ast.FunctionDef | ast.AsyncFunctionDef) and item.name in HTTP_METHODS]
            guard = self._guard(found)
            for item in found.body:
                if isinstance(item, ast.Assign) and last_name(item.targets[0]) == "permission_classes":
                    names = [last_name(node) for node in ast.walk(item.value)
                             if isinstance(node, ast.Name | ast.Attribute)]
                    guard = next((name for name in names if name and name != "AllowAny"), guard)
            return methods or ["ANY"], guard
        function = target.functions.get(key[1])
        if function is None:
            return ["ANY"], None
        methods = []
        for decorator in function.decorator_list:
            name = last_name(decorator)
            if name in {"require_GET", "require_POST", "require_safe"}:
                methods = ["GET"] if name != "require_POST" else ["POST"]
            elif name in {"require_http_methods", "api_view"} and isinstance(decorator, ast.Call) and decorator.args:
                listed = decorator.args[0]
                if isinstance(listed, ast.List | ast.Tuple):
                    methods = [value.upper() for item in listed.elts if (value := target.text(item))]
        return methods or ["ANY"], self._guard(function)

    def _drf_router(self, module: Module, router: ast.AST, prefix: str) -> None:
        key = self.locate(module, router)
        module = self.modules.get(key[0], module) if key else module
        name = key[1] if key else last_name(router)
        for node in module.nodes:
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "register" and last_name(node.func.value) == name and node.args):
                continue
            path = module.text(node.args[0])
            if path is None:
                self.facts.runtime_paths.add(module.rel)
                continue
            view = node.args[1] if len(node.args) > 1 else None
            found = self.locate(module, view)
            target = self.modules.get(found[0]) if found else None
            viewset = target.classes.get(found[1]) if found and target else None
            bases = {last_name(base) for base in viewset.bases} if viewset else set()
            reads, writes = [("GET", ""), ("GET", "{id}/")], [("POST", ""), ("PUT", "{id}/"), ("PATCH", "{id}/"),
                                                              ("DELETE", "{id}/")]
            # Only the standard base classes say which methods exist. Anything else is listed as ANY.
            operations = reads + writes if "ModelViewSet" in bases else (
                reads if "ReadOnlyModelViewSet" in bases else [("ANY", "")])
            guard = self._view(module, view)[1] if view else None
            for method, suffix in operations:
                self.facts.endpoint(method, join_path(prefix, path) + "/" + suffix, module.rel, node.lineno,
                                    "Django REST Framework", guard)
