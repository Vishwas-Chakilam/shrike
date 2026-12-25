"""Repository discovery (DISC-01 to DISC-13): a deterministic manifest of what the project contains."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable
from typing import Protocol

from shrike.context import StepContext
from shrike.contracts import Action, Manifest, StepResult, StepStatus
from shrike.discovery import knowledge
from shrike.discovery.diagram import architecture
from shrike.discovery.dotnet_routes import PAGES, DotNetRoutes
from shrike.discovery.facts import Facts
from shrike.discovery.files import TEST_DIRS, SourceFile, Tree, census, clean, scan_tree
from shrike.discovery.infra import Infra
from shrike.discovery.laravel_routes import LaravelRoutes
from shrike.discovery.locks import is_transitive
from shrike.discovery.nextjs_routes import SUFFIXES, NextRoutes
from shrike.discovery.other_code import FAMILY, HASH_COMMENTS, OtherProject
from shrike.discovery.packages import Packages
from shrike.discovery.python_code import PythonProject
from shrike.discovery.rails_routes import RailsRoutes
from shrike.gateway import Cancelled
from shrike.source_state import SEEN, SeenFiles, stamp

JS_LANGUAGES = {"JavaScript", "TypeScript"}
SERVED = {"web", "api", "graphql"}
SERVER_FRAMEWORKS = {"Flask", "Quart", "Express", "Bottle", "Spring Boot"}
PAGE_FOLDERS = {"templates", "views", "public", "static", "www", "pages"}
SCHEMA_SUFFIXES = {".sql", ".graphql", ".gql", ".proto"}


class RouteReader(Protocol):
    def add(self, file: SourceFile, text: str) -> None: ...

    def analyze(self) -> None: ...


def run(ctx: StepContext) -> StepResult:
    ctx.gateway.confirm("discovery", Action.READ_SOURCE, "Read the project's source files")

    def checkpoint() -> None:
        if ctx.gateway.stopped():
            raise Cancelled("Scan was cancelled")

    tree = scan_tree(ctx.target, checkpoint)
    if not tree.files:
        return StepResult(status=StepStatus.ERROR, summary="Nothing to assess",
                          reason="The project contains no readable files", coverage_gaps=tree.coverage_gaps())
    manifest = Manifest(target=str(ctx.target), files_total=len(tree.files))
    facts = Facts(tree, manifest, checkpoint=checkpoint)
    infra = Infra(tree, facts)
    packages, python, other = Packages(tree, facts), PythonProject(facts), OtherProject(facts)
    dotnet, rails, laravel, nextjs = DotNetRoutes(facts), RailsRoutes(facts), LaravelRoutes(facts), NextRoutes(facts)
    frameworks: tuple[RouteReader, ...] = (dotnet, rails, laravel, nextjs)
    route_files: dict[str, RouteReader] = {".cs": dotnet, ".rb": rails, ".php": laravel}
    route_files.update(dict.fromkeys(SUFFIXES, nextjs))
    languages: Counter[str] = Counter()
    for file in tree.files:
        checkpoint()
        if language := knowledge.LANGUAGES.get(file.suffix):
            languages[language] += 1
        if packages.analyze(file) and file.suffix != ".py" or infra.analyze(file):
            continue
        if language == "Python":
            source = tree.bytes(file)
            if source is not None:
                python.add(file, source)
        elif file.suffix in PAGES:
            dotnet.page(file, tree.text(file) or "")
        elif file.suffix in FAMILY or file.suffix in SCHEMA_SUFFIXES:
            if file.name.endswith(".min.js"):
                tree.skip("minified", file.rel)
                continue
            text = tree.code(file, file.suffix in HASH_COMMENTS)
            if text is not None:
                other.add(file, text)
                if file.suffix in route_files:
                    route_files[file.suffix].add(file, text)
                if not file.is_test and ("type Query" in text or "type Mutation" in text):
                    infra.graphql(file, text)
    manifest.languages = dict(sorted(languages.items(), key=lambda item: (-item[1], item[0])))
    checkpoint()
    packages.finish()
    hidden = _hidden_source(tree, set(languages), checkpoint)
    python.analyze()
    other.set_spring_prefix(infra.spring_prefix)
    other.analyze()
    for framework in frameworks:
        framework.analyze()
    infra.finish_openapi()
    _route_guards(facts)
    _test_suites(facts, python)
    manifest.app_types = _app_types(facts, infra)
    _blockers(facts)
    _limits(facts)
    manifest.architecture_mermaid = architecture(manifest, infra.services.values())
    gaps = tree.coverage_gaps()
    tests = {file.rel for file in tree.files if file.is_test}
    path = ctx.save("manifest", manifest)
    ctx.save(SEEN, SeenFiles(files={file.rel: stamp(file.path) for file in tree.files}))
    transitive = sum(is_transitive(item) for item in manifest.dependencies)
    kinds = ", ".join(manifest.app_types) or "unknown type"
    return StepResult(
        status=StepStatus.COMPLETED, artifacts=[path], coverage_gaps=gaps,
        summary=f"{len(tree.files)} files, {kinds}: {len(manifest.endpoints)} endpoints, "
                f"{len(manifest.dependencies) - transitive} direct and {transitive} transitive dependencies, "
                f"{len(manifest.blockers)} blockers",
        metrics={"files": len(tree.files), "endpoints": len(manifest.endpoints),
                 "dependencies": len(manifest.dependencies), "transitive_dependencies": transitive, "malformed_files": len(facts.malformed),
                 "truncated": tree.truncated,
                 # Something relevant may be in what could not be read, so absence proves nothing.
                 "uncertain": tree.truncated or hidden or any(rel not in tests for rel in facts.malformed)})


def _hidden_source(tree: Tree, seen: set[str], checkpoint: Callable[[], None]) -> bool:
    """Whether a skipped folder may hold the only source of some language."""
    found, complete = census(tree, knowledge.LANGUAGES, checkpoint)
    # Bundlers turn one of these into the other, and generated styles say nothing about the application.
    if seen & JS_LANGUAGES:
        seen = seen | JS_LANGUAGES
    only = {language: folder for language, folder in found.items() if language not in seen | {"CSS"}}
    if only:
        listed = ", ".join(f"{language} ({clean(folder)})" for language, folder in sorted(only.items()))
        tree.gaps.append(f"Skipped folders hold the only source in these languages: {listed}")
    if not complete:
        tree.gaps.append("Skipped folders were too large to check for source that exists nowhere else")
    return bool(only) or not complete


def _route_guards(facts: Facts) -> None:
    for endpoint in facts.manifest.endpoints:
        if endpoint.auth_hint and endpoint.framework != "OpenAPI":
            facts.auth(f"Route guard {endpoint.auth_hint}", endpoint.file, endpoint.line, endpoint.framework)


def _test_folder(file: SourceFile) -> str:
    """The outermost test directory, which is where a runner would be pointed."""
    parts = file.rel.split("/")[:-1]
    for index, part in enumerate(parts):
        if part.lower() in TEST_DIRS:
            return "/".join(parts[:index + 1])
    return "/".join(parts) or "."


def _test_suites(facts: Facts, python: PythonProject) -> None:
    found: Counter[tuple[str, str]] = Counter()
    for file in facts.tree.files:
        name = file.name
        if file.suffix == ".py" and re.match(r"test_.*|.*_test\.py$|tests\.py$", name):
            module = python.modules.get(file.rel)
            imports = {item[0].split(".")[0] for item in module.imports.values()} if module else set()
            unittest = "unittest" in imports or "django" in imports
            runner = "pytest" if facts.uses_pytest or "pytest" in imports or not unittest else "unittest"
            found[runner, _test_folder(file)] += 1
        elif name.endswith("_test.go"):
            found["go test", _test_folder(file)] += 1
        elif file.suffix in {".java", ".kt"} and "src/test/" in f"/{file.rel}":
            found["gradle test" if "gradle" in facts.manifest.package_managers else "maven test",
                  _test_folder(file)] += 1
        elif name.endswith("_spec.rb"):
            found["rspec", _test_folder(file)] += 1
        elif re.fullmatch(r"test_.*\.rb|.*_test\.rb", name) and name != "test_helper.rb":
            found["minitest", _test_folder(file)] += 1
        elif re.search(r"Tests?\.(cs|fs|vb)$", name):
            found["dotnet test", _test_folder(file)] += 1
        elif name in {"phpunit.xml", "phpunit.xml.dist"}:
            found["phpunit", file.folder or "."] += 1
        elif file.suffix == ".rs" and file.is_test:
            found["cargo test", _test_folder(file)] += 1
    for (runner, folder), count in sorted(found.items()):
        facts.test_suite(runner, folder, f"{count} test file{'s' if count != 1 else ''}")


def _app_types(facts: Facts, infra: Infra) -> list[str]:
    manifest, types = facts.manifest, set(facts.app_types)
    names = {item.name for item in manifest.frameworks}
    html = [file for file in facts.tree.files if not file.is_test and file.suffix in {".html", ".htm", ".ejs", ".hbs"}]
    pages = any(set(file.rel.lower().split("/")[:-1]) & PAGE_FOLDERS for file in html)
    if manifest.endpoints or names & SERVER_FRAMEWORKS:
        looks_like_api = any(re.search(r"/(?:api|v\d+)(?:/|$)", item.path) for item in manifest.endpoints)
        if pages:
            types.add("web")
        if looks_like_api or not types & {"web", "api"}:
            types.add("api")
    elif any(file.name.lower() == "index.html" for file in html) and not types:
        types.add("web")  # a static site
    if manifest.openapi_files:
        types.add("api")
    if names & {"Electron", "Tauri"} and not manifest.endpoints:
        types.discard("web")  # the pages are only shown inside the desktop shell
    if facts.possible_cli and not types & (SERVED | {"desktop", "service"}):
        types.add("cli")
    built = sum(service.built for service in infra.services.values())
    if built > 1 or len({path.rpartition("/")[0] for path in manifest.dockerfiles}) > 1:
        types.add("microservices")
    if not types and (manifest.dockerfiles or manifest.compose_files):
        types.add("service")
    packaged = any(file.name == "__init__.py" and not file.is_test for file in facts.tree.files)
    if not types and (manifest.package_managers or packaged):
        types.add("library")
    order = ["web", "api", "graphql", "cli", "desktop", "service", "microservices", "ai_agent", "library"]
    return [kind for kind in order if kind in types]


def _blockers(facts: Facts) -> None:
    manifest = facts.manifest
    missing = sorted(name for name in facts.required_env if name not in facts.documented_env)
    if missing:
        shown = ", ".join(f"{name} ({facts.required_env[name]})" for name in missing[:8])
        facts.blocker(f"Required environment variables without a documented example: {shown}"
                      + (f" and {len(missing) - 8} more" if len(missing) > 8 else ""))
    if not manifest.entry_points and not manifest.dockerfiles and not manifest.compose_files \
            and set(manifest.app_types) - {"library"}:
        facts.blocker("No entry point, Dockerfile or compose file was found, so the application cannot be started")


def _limits(facts: Facts) -> None:
    """State where the static route analysis is known to be incomplete."""
    unsupported = sorted({item.name for item in facts.manifest.frameworks} & knowledge.UNSUPPORTED_ROUTES)
    if unsupported:
        facts.tree.gaps.append(f"Endpoints are not extracted for: {', '.join(unsupported)}")
    kinds = sorted(facts.unlisted.items())
    if len(kinds) > 40:  # project names occur in these, so a crafted project could hide a real gap among many
        more_files = {file for _, files in kinds[40:] for file in files}
        facts.tree.gaps.append(f"{len(kinds) - 40} more kinds of routes were not extracted, in {len(more_files)} file(s): "
                               + ", ".join(clean(name) for name in sorted(more_files)[:10]))
    for what, files in kinds[:40]:
        shown = ", ".join(clean(name) for name in dict.fromkeys(files[:5]))
        more = f" and {len(files) - 5} more" if len(files) > 5 else ""
        facts.tree.gaps.append(f"Not extracted: {what} in {shown}{more}")
    if facts.runtime_paths:
        names = ", ".join(clean(name) for name in sorted(facts.runtime_paths)[:10])
        facts.tree.gaps.append(f"Some routes or prefixes are computed at run time and may be missing or partial: {names}"
                                + (f" and {len(facts.runtime_paths) - 10} more" if len(facts.runtime_paths) > 10 else ""))

