"""Containers, environment files, API descriptions and other configuration. Values are never recorded."""

from __future__ import annotations

import json
import posixpath
import re
from dataclasses import dataclass, field
from typing import Any

from shrike.discovery import knowledge
from shrike.discovery.facts import Facts, command_summary, join_path
from shrike.discovery.files import TEST_DIRS, SourceFile, Tree, read_head
from shrike.discovery.structured import Malformed, items, load_json, load_yaml, mapping, strings

DOCKERFILE = re.compile(r"^(?:Dockerfile|Containerfile)(?:\.[\w.-]+)?$|^.+\.Dockerfile$", re.IGNORECASE)
COMPOSE = re.compile(r"^(?:docker-)?compose[\w.-]*\.ya?ml$", re.IGNORECASE)
ENV_EXAMPLE = re.compile(r"^\.?env[._-](?:example|sample|template|dist|defaults?)$|^(?:example|sample|template)\.env$|"
                         r"^\.env\.\w+\.(?:example|sample|template)$", re.IGNORECASE)
# Line patterns use [ \t] and not \s, which would run on into following lines (and take quadratic time there).
ENV_LINE = re.compile(r"^[ \t]{0,50}(?:export[ \t]{1,50})?([A-Za-z_]\w{0,120})[ \t]{0,50}=[ \t]{0,50}(.*)$", re.MULTILINE)
ASSIGNMENT = re.compile(r"""([A-Za-z_]\w{0,120})=("(?:\\.|[^"\\])*"?|'[^']*'?|\S*)""")
INTERPOLATION = re.compile(r"(?<!\$)\$\{([A-Za-z_]\w{0,120})(:?[-?+])?")
URL_SCHEME = re.compile(r"\b(?:jdbc:)?([a-z]{4,12})(?:\+\w{1,30})?:(?:[/@]|\w)", re.IGNORECASE)
API_MARKER = re.compile(r"""^[ \t]{0,50}["']?(?:openapi|swagger)["']?[ \t]{0,50}:[ \t]{0,50}["']?[\d.]""", re.MULTILINE)
API_NAME = re.compile(r"openapi|swagger", re.IGNORECASE)
GRAPHQL_ROOT = re.compile(r"\b(?:extend\s+)?type\s+(Query|Mutation|Subscription)\b[^{}]{0,300}\{([^{}]{0,50000})\}")
GRAPHQL_FIELD = re.compile(r"^[ \t]{0,50}([A-Za-z_]\w{0,100})[ \t]{0,50}(?:\([^()]{0,2000}\))?[ \t]{0,50}:", re.MULTILINE)
METHODS = ("get", "post", "put", "patch", "delete", "head", "options")
FORM_FIELD = re.compile(r"""<(?:input|textarea|select)\b[^<>]{0,500}?\bname\s{0,20}=\s{0,20}["']([\w.-]{1,80})["']""", re.IGNORECASE)


def store_from_url(value: str) -> str | None:
    found = URL_SCHEME.search(value[:500])
    return knowledge.URL_STORES.get(found.group(1).lower()) if found else None


@dataclass
class Service:
    name: str
    built: bool
    store: str | None
    depends_on: list[str] = field(default_factory=list)


class Infra:
    def __init__(self, tree: Tree, facts: Facts) -> None:
        self.tree = tree
        self.facts = facts
        self.services: dict[str, Service] = {}
        self.openapi: list[tuple[SourceFile, dict[str, Any]]] = []
        self.spring_prefix = ""

    def analyze(self, file: SourceFile) -> bool:
        """Handle the file if it is configuration this class understands."""
        name = file.name
        try:
            if file.is_test and (COMPOSE.match(name) or DOCKERFILE.match(name)):
                # A fixture's container is not the application, and must not be built as if it were.
                self.tree.skip("in a test folder, not treated as the application's container", file.rel)
            elif DOCKERFILE.match(name) and not name.endswith((".md", ".dockerignore")):
                self._dockerfile(file)
            elif COMPOSE.match(name):
                self._compose(file)
            elif ENV_EXAMPLE.match(name):
                self._env_example(file)
            elif name == ".env" or name.startswith(".env."):
                # A real environment file: remember which names it provides and nothing else.
                self.facts.documented_env.update(m.group(1) for m in ENV_LINE.finditer(self.tree.text(file) or ""))
            elif name == "Procfile":
                for line in (self.tree.text(file) or "").splitlines()[:100]:
                    process, colon, command = line.partition(":")
                    if colon and re.fullmatch(r"[\w-]{1,50}", process):
                        self.facts.entry_point(f"Procfile {process}", file.rel, None, command_summary(command))
            elif re.fullmatch(r"application[\w-]*\.(properties|ya?ml)", name):
                self._spring_config(file)
            elif name == "schema.prisma":
                self._prisma(file)
            elif file.suffix in {".json", ".yaml", ".yml"}:
                self._api_description(file)
            elif file.suffix in {".html", ".htm", ".jinja", ".jinja2", ".j2", ".ejs", ".hbs", ".vue"}:
                self._forms(file)
                return file.suffix != ".vue"
            elif name == ".npmrc":
                for line in (self.tree.text(file) or "").splitlines():
                    key, _, value = line.partition("=")
                    if key.strip().endswith("registry") and not key.lstrip().startswith(("#", ";")) \
                            and "registry.npmjs.org" not in value:
                        self.facts.blocker(f"{file.rel} uses a custom package registry, which may need credentials")
            else:
                return False
        except Malformed as error:
            self.facts.broken(file, str(error))
            if COMPOSE.match(name):
                self.facts.blocker(f"{file.rel} is {error}")
        return True

    # --- containers ------------------------------------------------------------------------------

    def _dockerfile(self, file: SourceFile) -> None:
        text = self.tree.text(file)
        if text is None:
            return
        self.facts.manifest.dockerfiles.append(self.facts.clean(file.rel))
        command = ""
        for line in re.sub(r"\\\s*\n", " ", text).splitlines():
            word, _, rest = line.strip().partition(" ")
            word, rest = word.upper(), rest.strip()
            if word in {"ENV", "ARG"}:
                names = [match.group(1) for match in ASSIGNMENT.finditer(rest)]
                for name in names or rest.split(None, 1)[:1]:
                    self.facts.env(name, file.rel, None, False, f"Dockerfile {word}")
                    self.facts.documented_env.add(name)
            elif word in {"CMD", "ENTRYPOINT"}:
                try:
                    parts = json.loads(rest) if rest.startswith("[") else rest
                except (ValueError, RecursionError):
                    parts = rest
                command = command_summary(" ".join(strings(parts)))
        if command:
            self.facts.entry_point(f"container {file.rel}", file.rel, None, command)

    def _compose(self, file: SourceFile) -> None:
        text = self.tree.text(file)
        if text is None:
            return
        documents = load_yaml(text)
        services = mapping(mapping(documents[0] if documents else None).get("services"))
        if not services:
            raise Malformed("not a compose file with services")
        self.facts.manifest.compose_files.append(self.facts.clean(file.rel))
        for match in INTERPOLATION.finditer(text):
            required = (match.group(2) or "").endswith("?")
            self.facts.env(match.group(1), file.rel, None, required, "compose interpolation")
        for name, raw in list(services.items())[:200]:
            service = mapping(raw)
            image = service.get("image") if isinstance(service.get("image"), str) else ""
            base = str(image).split("@")[0].rpartition("/")[2].partition(":")[0].lower()
            store = knowledge.IMAGE_STORES.get(base)
            depends = service.get("depends_on")
            self.services[name] = Service(name, "build" in service, store,
                                          strings(depends) if isinstance(depends, list) else list(mapping(depends)))
            if store:
                self.facts.data_store(store, file.rel, None, f"compose service {name}")
            self._compose_environment(file, service, bool(store))
            self._compose_paths(file, name, service)

    def _compose_environment(self, file: SourceFile, service: dict[str, Any], store: bool) -> None:
        environment = service.get("environment")
        pairs = [(entry.partition("=")[0], entry.partition("=")[2]) for entry in strings(environment)] or [
            (key, value if isinstance(value, str) else "") for key, value in mapping(environment).items()]
        for name, value in pairs[:300]:
            self.facts.env(name.strip(), file.rel, None, False, "compose environment")
            self.facts.documented_env.add(name.strip())
            if not store and (found := store_from_url(value)):
                self.facts.data_store(found, file.rel, None, f"connection setting {name.strip()}")

    def _compose_paths(self, file: SourceFile, name: str, service: dict[str, Any]) -> None:
        def inside(relative: str) -> str:
            return posixpath.normpath(posixpath.join(file.folder, relative))

        # Never call str() on parsed YAML: shared aliases make a small file expand without limit.
        build = service.get("build")
        options = mapping(build)
        source = build if isinstance(build, str) else options.get("context", ".")
        if build is not None and isinstance(source, str) and "$" not in source and "://" not in source:
            context, dockerfile = inside(source), options.get("dockerfile")
            wanted = posixpath.normpath(posixpath.join(context, dockerfile if isinstance(dockerfile, str) else "Dockerfile"))
            if "dockerfile_inline" not in options and not self.tree.exists(wanted):
                self.facts.blocker(f"Compose service {name} builds from {wanted}, which does not exist")
        listed = service.get("env_file")
        for entry in listed if isinstance(listed, list) else [listed]:
            path = mapping(entry).get("path") if isinstance(entry, dict) else entry
            if isinstance(path, str) and mapping(entry).get("required") is not False and "$" not in path \
                    and not self.tree.exists(inside(path)):
                self.facts.blocker(f"Compose service {name} needs the environment file {path}, which is missing")

    def _env_example(self, file: SourceFile) -> None:
        for match in ENV_LINE.finditer(self.tree.text(file) or ""):
            name, value = match.groups()
            self.facts.env(name, file.rel, None, False, "documented example")
            self.facts.documented_env.add(name)
            if store := store_from_url(value):
                self.facts.data_store(store, file.rel, None, f"connection setting {name}")

    # --- framework configuration -----------------------------------------------------------------

    def _spring_config(self, file: SourceFile) -> None:
        text = self.tree.text(file) or ""
        for match in re.finditer(r"\$\{([A-Z][A-Z0-9_]{1,100})(:)?", text):
            self.facts.env(match.group(1), file.rel, None, not match.group(2), "Spring configuration")
        if file.suffix == ".properties":
            found = re.search(r"^[ \t]{0,50}server\.servlet\.context-path[ \t]{0,50}[=:][ \t]{0,50}(\S{1,200})", text, re.MULTILINE)
            url = re.search(r"^[ \t]{0,50}spring\.datasource\.url[ \t]{0,50}[=:][ \t]{0,50}(\S{1,300})", text, re.MULTILINE)
            prefix, address = found.group(1) if found else "", url.group(1) if url else ""
        else:
            prefix = address = ""
            for document in load_yaml(text)[:20]:
                root = mapping(document)
                servlet = mapping(mapping(root.get("server")).get("servlet"))
                source = mapping(mapping(root.get("spring")).get("datasource"))
                prefix = next(iter(strings(servlet.get("context-path"))), prefix)[:200]
                address = next(iter(strings(source.get("url"))), address)[:300]
        if prefix and "${" not in prefix:
            self.spring_prefix = prefix
        if store := store_from_url(address.removeprefix("jdbc:")):
            self.facts.data_store(store, file.rel, None, "Spring datasource")

    def _prisma(self, file: SourceFile) -> None:
        text = self.tree.text(file) or ""
        block = re.search(r"\bdatasource\s+\w+\s*\{([^{}]{0,2000})\}", text)
        provider = re.search(r'\bprovider\s*=\s*"(\w+)"', block.group(1)) if block else None
        if provider and (store := knowledge.DB_ENGINES.get(provider.group(1))):
            self.facts.data_store(store, file.rel, None, "Prisma schema")
        for match in re.finditer(r'\benv\("([A-Za-z_]\w{0,100})"\)', text):
            self.facts.env(match.group(1), file.rel, None, True, "Prisma schema")
        for match in re.finditer(r"^\s{1,20}(\w{1,80})\s{1,20}[A-Z]\w{1,40}", text, re.MULTILINE):
            self.facts.sensitive(match.group(1), file.rel, None, "database column")

    def _forms(self, file: SourceFile) -> None:
        if not file.is_test:
            for match in FORM_FIELD.finditer(self.tree.text(file) or ""):
                self.facts.sensitive(match.group(1), file.rel, None, "form field")

    # --- API descriptions ------------------------------------------------------------------------

    def _api_description(self, file: SourceFile) -> None:
        folders = {part.lower() for part in file.rel.split("/")[:-1]}
        if folders & (TEST_DIRS - {"spec", "specs"}):
            return
        try:
            head = read_head(file.path, 4000).decode("utf-8", "replace")
        except OSError:
            return
        if not API_NAME.search(file.name) and not API_MARKER.search(head):
            return
        text = self.tree.text(file)
        if text is None:
            return
        documents = [load_json(text)] if file.suffix == ".json" else load_yaml(text)
        document = mapping(documents[0] if documents else None)
        if not {"openapi", "swagger"} & document.keys():
            return
        self.facts.manifest.openapi_files.append(self.facts.clean(file.rel))
        self.openapi.append((file, document))

    def finish_openapi(self) -> None:
        """Add documented operations that the code analysis did not already find."""
        def shape(path: str) -> str:
            return re.sub(r"\{[^{}]*\}", "{}", path).rstrip("/") or "/"

        known = {(item.method, shape(item.path)) for item in self.facts.manifest.endpoints}
        for file, document in self.openapi:
            schemes = {**mapping(mapping(document.get("components")).get("securitySchemes")),
                       **mapping(document.get("securityDefinitions"))}
            for name, scheme in list(schemes.items())[:50]:
                kind = " ".join(str(mapping(scheme).get(key)) for key in ("type", "scheme")
                                if isinstance(mapping(scheme).get(key), str))
                self.facts.auth(f"{name} ({kind or 'unspecified'})", file.rel, None, "OpenAPI security scheme")
            servers = items(document.get("servers"))
            server = mapping(servers[0]).get("url") if servers else document.get("basePath")
            prefix = re.sub(r"^https?://[^/]*", "", server) if isinstance(server, str) else ""
            for path, operations in list(mapping(document.get("paths")).items())[:3000]:
                for method, operation in mapping(operations).items():
                    if method.lower() not in METHODS:
                        continue
                    full = join_path(prefix, path)
                    if (method.upper(), shape(full)) in known or (method.upper(), shape(path)) in known:
                        continue
                    security = items(mapping(operation).get("security", document.get("security")))
                    guard = next((key for item in security for key in mapping(item)), None)
                    self.facts.endpoint(method, full, file.rel, None, "OpenAPI", guard)
            definitions = {**mapping(mapping(document.get("components")).get("schemas")),
                           **mapping(document.get("definitions"))}
            for schema, body in list(definitions.items())[:1000]:
                for name in mapping(mapping(body).get("properties")):
                    self.facts.sensitive(name, file.rel, None, f"field of API schema {schema}")

    def graphql(self, file: SourceFile, text: str) -> None:
        """Operations of a GraphQL schema, from a .graphql file or a template string in code."""
        for match in GRAPHQL_ROOT.finditer(text):
            self.facts.app_types.add("graphql")
            for name in GRAPHQL_FIELD.findall(match.group(2))[:200]:
                self.facts.entry_point(f"{match.group(1)}.{name}", file.rel, None, "GraphQL operation")
