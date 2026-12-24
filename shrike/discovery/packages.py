"""Dependency manifests: direct dependencies, commands and entry points. See locks.py for transitive ones."""

from __future__ import annotations

import ast
import configparser
import re
from collections.abc import Callable
from typing import Any

from shrike.discovery import knowledge
from shrike.discovery.facts import Facts, command_summary
from shrike.discovery.files import MAX_LOCK_BYTES, SourceFile, Tree
from shrike.discovery.locks import LOCKFILES, Lock, package_key, parse_lock
from shrike.discovery.structured import Malformed, items, load_json, load_toml, load_xml, mapping, strings

DEV_GROUP = re.compile(r"dev|test|lint|doc|type|ci\b|format", re.IGNORECASE)
REQUIREMENT = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]{0,200})\s*(?:\[[^\]]{0,300}\])?\s*(.{0,300})$")
PIN = re.compile(r"^={2,3}\s*([^\s,*]+)$")
GEM = re.compile(r"""^[ \t]{0,50}gem[ \t]{0,50}\(?[ \t]{0,50}['"]([\w./-]{1,200})['"](?:[ \t]{0,50},[ \t]{0,50}['"]([^'"\n]{1,100})['"])?""", re.MULTILINE)
GRADLE = re.compile(
    r"""^[ \t]{0,50}(\w{0,60}(?:[iI]mplementation|[aA]pi|compile|[cC]ompileOnly|[rR]untimeOnly))[ \t]{0,50}\(?[ \t]{0,50}(?:platform\([ \t]{0,50})?"""
    r"""['"]([\w.-]{1,200}:[\w.-]{1,200})(?::([\w.$ {}()+,\[\]-]{1,100}))?['"]""", re.MULTILINE)
GO_REQUIRE = re.compile(
    r"^[ \t]{0,50}(?:require[ \t]{1,50})?([\w-]{1,100}(?:\.[\w-]{1,100}){1,10}/[\w./~-]{1,300})[ \t]{1,50}"
    r"(v[\w.+-]{1,200})([ \t]{0,50}//[ \t]{0,50}indirect)?[ \t]{0,50}\r?$", re.MULTILINE)


def is_requirements(file: SourceFile) -> bool:
    name = file.name.lower()
    return name.endswith(".txt") and ("requirements" in name or file.folder.lower().endswith("requirements"))


class Packages:
    def __init__(self, tree: Tree, facts: Facts) -> None:
        self.tree = tree
        self.facts = facts
        self.locks: dict[str, Lock | None] = {}
        self.handlers: dict[str, Callable[[SourceFile, str], None]] = {
            "pyproject.toml": self._pyproject, "setup.py": self._setup_py, "setup.cfg": self._setup_cfg,
            "Pipfile": self._pipfile, "package.json": self._package_json, "go.mod": self._go_mod,
            "build.gradle": self._gradle, "build.gradle.kts": self._gradle, "Cargo.toml": self._cargo,
            "Gemfile": self._gemfile, "composer.json": self._composer}

    def analyze(self, file: SourceFile) -> bool:
        """Read the file if it is a dependency manifest."""
        handler = self._requirements if is_requirements(file) else self.handlers.get(file.name)
        project_file = file.suffix in {".csproj", ".fsproj"}
        if handler is None and file.name != "pom.xml" and not project_file:
            return False
        try:
            if handler:
                text = self.tree.text(file)
                if text is not None:
                    handler(file, text)
            elif (data := self.tree.bytes(file)) is not None:
                self._csproj(file, data) if project_file else self._pom(file, data)
        except Malformed as error:
            self.facts.broken(file, str(error))
            self.facts.blocker(f"{file.rel} is {error}, so its dependencies are unknown")
        return True

    def _lock(self, file: SourceFile, *names: str) -> Lock | None:
        """The nearest lockfile, next to the manifest or in a parent folder for workspaces."""
        folder = file.folder
        while True:
            for name in names:
                rel = f"{folder}/{name}" if folder else name
                if self.tree.exists(rel) and (lock := self._read_lock(rel)):
                    self.facts.package_manager(LOCKFILES[name][0])
                    lock.only_tests &= file.is_test
                    return lock
            if not folder:
                return None
            folder = folder.rpartition("/")[0]

    def _read_lock(self, rel: str) -> Lock | None:
        if rel not in self.locks:
            source = SourceFile(self.tree.root / rel, rel, False)
            self.locks[rel] = None
            text = self.tree.text(source, MAX_LOCK_BYTES)
            if text is not None:
                try:
                    self.locks[rel] = parse_lock(rel, text)
                except Malformed as error:
                    self.facts.broken(source, str(error))
        return self.locks[rel]

    def finish(self) -> None:
        """Add transitive dependencies last, once every workspace member has named its direct ones."""
        known = set(self.locks)
        for file in self.tree.files:
            if file.name in LOCKFILES and file.name != "go.sum" and file.rel not in known and not file.is_test:
                self.facts.checkpoint()
                if self._read_lock(file.rel):
                    self.tree.gaps.append(f"{file.rel} has no manifest beside it, so all its packages are listed as "
                                          "transitive")
            elif file.name == "bun.lockb":
                self.tree.gaps.append(f"{file.rel} is a binary lockfile, so transitive dependencies are not listed")
        for lock in self.locks.values():
            if lock and not lock.packages and (lock.direct or lock.rel not in known):
                self.tree.gaps.append(f"No package could be read from {lock.rel}, so transitive dependencies are missing")
            for item in lock.transitive() if lock else ():
                assert lock is not None
                self.facts.dependency(item.name, item.version, lock.ecosystem, lock.rel,
                                      item.dev or (lock.only_tests and lock.rel in known), every_version=True)

    def _add(self, file: SourceFile, name: str, version: str | None, ecosystem: str, dev: bool = False,
             lock: Lock | None = None) -> None:
        if lock:
            key = package_key(name, ecosystem)
            lock.direct.add(key)
            version = lock.resolved.get(key) or version
        self.facts.dependency(name, version, ecosystem, file.rel, dev or file.is_test)
        if name.lower() == "pytest":
            self.facts.uses_pytest = True
        # Development tools say nothing about the application, except desktop shells and front ends built with them.
        known = knowledge.FRAMEWORKS.get(name.lower())
        shipped = ecosystem == "npm" and known is not None and {"web", "desktop"} & set(known[1])
        if not file.is_test and (not dev or shipped):
            self.facts.recognize(name, file.rel, None, "dependency")

    # --- Python ----------------------------------------------------------------------------------

    def _requirement(self, file: SourceFile, text: str, dev: bool = False, lock: Lock | None = None) -> None:
        found = REQUIREMENT.match(" ".join(text.split(";", 1)[0].split()))
        if not found:
            return
        version: str | None = found.group(2).strip().strip("()")
        if version and (pin := PIN.match(version)):
            version = pin.group(1)
        self._add(file, found.group(1), version or None, "PyPI", dev, lock)

    def _requirements(self, file: SourceFile, text: str) -> None:
        self.facts.package_manager("pip")
        dev = bool(DEV_GROUP.search(file.name.lower().replace("requirements", "")))
        for line in text.replace("\\\r\n", " ").replace("\\\n", " ").splitlines():
            line = re.sub(r"(^|\s)#.*", "", line).strip()
            if line.startswith(("--index-url", "--extra-index-url", "-i ")) and "pypi.org" not in line:
                self.facts.blocker(f"{file.rel} installs from a custom package index, which may need credentials")
            egg = re.search(r"#egg=([\w.-]{1,200})", line)
            if egg:
                self._add(file, egg.group(1), None, "PyPI", dev)
            elif line and not line.startswith("-") and "://" not in line.split("@", 1)[0]:
                self._requirement(file, line.split(" --", 1)[0], dev)

    def _pyproject(self, file: SourceFile, text: str) -> None:
        data = load_toml(text)
        project, tool = mapping(data.get("project")), mapping(data.get("tool"))
        poetry = mapping(tool.get("poetry"))
        lock = self._lock(file, "uv.lock", "poetry.lock", "pdm.lock", "pylock.toml")
        if poetry:
            self.facts.package_manager("poetry")
        elif project and not lock:
            self.facts.package_manager("pip")
        for item in strings(project.get("dependencies")):
            self._requirement(file, item, False, lock)
        for section in (mapping(project.get("optional-dependencies")), mapping(data.get("dependency-groups"))):
            for group, listed in section.items():
                for item in strings(listed):
                    self._requirement(file, item, bool(DEV_GROUP.search(group)), lock)
        groups = [(mapping(poetry.get("dependencies")), False), (mapping(poetry.get("dev-dependencies")), True)]
        groups += [(mapping(mapping(group).get("dependencies")), bool(DEV_GROUP.search(name)))
                   for name, group in mapping(poetry.get("group")).items()]
        for table, dev in groups:
            for name, value in table.items():
                if name.lower() != "python":
                    self._add(file, name, version_of(value), "PyPI", dev, lock)
        for scripts, kind in ((project.get("scripts"), "console script"), (poetry.get("scripts"), "console script"),
                              (project.get("gui-scripts"), "graphical application")):
            for name, value in mapping(scripts).items():
                self.facts.entry_point(name, file.rel, None, f"{kind} {value if isinstance(value, str) else ''}")
                self.facts.app_types.add("cli" if kind == "console script" else "desktop")
        if "ini_options" in mapping(tool.get("pytest")):
            self.facts.uses_pytest = True

    def _setup_py(self, file: SourceFile, text: str) -> None:
        self.facts.package_manager("pip")
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError, RecursionError, MemoryError) as error:
            raise Malformed("not valid Python") from error
        for node in ast.walk(tree):
            if not isinstance(node, ast.keyword):
                continue
            literals = [item.value for item in ast.walk(node.value)
                        if isinstance(item, ast.Constant) and isinstance(item.value, str)]
            if node.arg in {"install_requires", "tests_require"}:
                for item in literals:
                    self._requirement(file, item, node.arg == "tests_require")
            elif node.arg == "entry_points":
                self._entry_points(file, literals)

    def _entry_points(self, file: SourceFile, lines: list[str]) -> None:
        for line in lines:
            name, equals, value = line.partition("=")
            if equals and ":" in value and re.fullmatch(r"\s*[\w.-]{1,100}\s*", name):
                self.facts.entry_point(name.strip(), file.rel, None, f"console script {value.strip()}")
                self.facts.app_types.add("cli")

    def _setup_cfg(self, file: SourceFile, text: str) -> None:
        parser = configparser.ConfigParser(interpolation=None, strict=False)
        try:
            parser.read_string(text)
        except configparser.Error as error:
            raise Malformed("not valid INI") from error
        for item in parser.get("options", "install_requires", fallback="").splitlines():
            self._requirement(file, item)
        self._entry_points(file, parser.get("options.entry_points", "console_scripts", fallback="").splitlines())

    def _pipfile(self, file: SourceFile, text: str) -> None:
        self.facts.package_manager("pipenv")
        lock = self._lock(file, "Pipfile.lock")
        data = load_toml(text)
        for section, dev in (("packages", False), ("dev-packages", True)):
            for name, value in mapping(data.get(section)).items():
                self._add(file, name, version_of(value), "PyPI", dev, lock)

    # --- JavaScript ------------------------------------------------------------------------------

    def _package_json(self, file: SourceFile, text: str) -> None:
        data = load_json(text)
        if not isinstance(data, dict):
            raise Malformed("not a package manifest")
        lock = self._lock(file, "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock")
        if lock is None:
            self.facts.package_manager("npm")
        for section, dev in (("dependencies", False), ("optionalDependencies", False), ("peerDependencies", False),
                             ("devDependencies", True)):
            for name, value in mapping(data.get(section)).items():
                version = value if isinstance(value, str) and re.match(r"^[\^~<>=v\d*x]", value) else None
                self._add(file, name, version, "npm", dev, lock)
                if runner := knowledge.TEST_RUNNERS.get(name):
                    self.facts.test_suite(runner, file.folder or ".", f"dependency of {file.rel}")
        if file.is_test:
            return
        scripts = {name: value for name, value in mapping(data.get("scripts")).items() if isinstance(value, str)}
        if "start" in scripts:
            self.facts.entry_point("npm start", file.rel, None, command_summary(scripts["start"]))
        if "test" in scripts and "no test specified" not in scripts["test"]:
            self.facts.test_suite("npm test", file.folder or ".", command_summary(scripts["test"]))
        if isinstance(main := data.get("main"), str):
            self.facts.entry_point(main, file.rel, None, "package main module")
        binaries = data.get("bin")
        if isinstance(binaries, str):
            binaries = {str(data.get("name") or "cli"): binaries}
        for name, value in mapping(binaries).items():
            self.facts.entry_point(name, file.rel, None, f"console script {value if isinstance(value, str) else ''}")
            self.facts.app_types.add("cli")

    # --- other ecosystems ------------------------------------------------------------------------

    def _go_mod(self, file: SourceFile, text: str) -> None:
        self.facts.package_manager("go")
        required = GO_REQUIRE.findall(text)
        # go.mod marks indirect modules itself. They are in go.sum as well, which is cited for them.
        checksums = f"{file.folder}/go.sum".lstrip("/")
        for name, version, indirect in required:
            if not indirect:
                self._add(file, name, version, "Go")
            elif self.tree.exists(checksums):
                self.facts.dependency(name, version, "Go", checksums, file.is_test, every_version=True)
        if any(item[2] for item in required) and not self.tree.exists(checksums):
            self.tree.gaps.append(f"{file.rel} has no go.sum, so its indirect modules are not listed")

    def _pom(self, file: SourceFile, data: bytes) -> None:
        self.facts.package_manager("maven")
        root = load_xml(data)
        properties = {item.tag: (item.text or "").strip() for item in root.findall("properties/*")}
        properties["project.version"] = root.findtext("version", "").strip()

        def value(raw: str | None) -> str | None:
            text = re.sub(r"\$\{([\w.-]{1,100})\}", lambda match: properties.get(match.group(1), match.group(0)),
                          (raw or "").strip())
            return None if not text or "${" in text else text

        for item in root.findall("dependencies/dependency"):
            group, artifact = value(item.findtext("groupId")), value(item.findtext("artifactId"))
            if group and artifact:
                self._add(file, f"{group}:{artifact}", value(item.findtext("version")), "Maven",
                          item.findtext("scope", "").strip() == "test")

    def _gradle(self, file: SourceFile, text: str) -> None:
        self.facts.package_manager("gradle")
        lock = self._lock(file, "gradle.lockfile")
        for configuration, name, version in GRADLE.findall(text):
            self._add(file, name, None if "$" in version else version or None, "Maven",
                      configuration.lower().startswith("test"), lock)

    def _cargo(self, file: SourceFile, text: str) -> None:
        self.facts.package_manager("cargo")
        data = load_toml(text)
        lock = self._lock(file, "Cargo.lock")
        for section, dev in (("dependencies", False), ("build-dependencies", True), ("dev-dependencies", True)):
            for name, value in mapping(data.get(section)).items():
                self._add(file, name, version_of(value), "crates.io", dev, lock)
        for binary in items(data.get("bin")):
            if title := mapping(binary).get("name"):
                self.facts.entry_point(str(title), file.rel, None, "Rust binary")

    def _gemfile(self, file: SourceFile, text: str) -> None:
        self.facts.package_manager("bundler")
        lock = self._lock(file, "Gemfile.lock")
        for name, version in GEM.findall(text):
            self._add(file, name, version or None, "RubyGems", False, lock)

    def _composer(self, file: SourceFile, text: str) -> None:
        self.facts.package_manager("composer")
        data = mapping(load_json(text))
        lock = self._lock(file, "composer.lock")
        for section, dev in (("require", False), ("require-dev", True)):
            for name, value in mapping(data.get(section)).items():
                if "/" in name:  # `php` and `ext-*` are platform requirements
                    self._add(file, name, version_of(value), "Packagist", dev, lock)

    def _csproj(self, file: SourceFile, data: bytes) -> None:
        self.facts.package_manager("nuget")
        root = load_xml(data)
        if root.get("Sdk") == "Microsoft.NET.Sdk.Web":
            self.facts.framework("ASP.NET Core", file.rel, None, "project SDK")
            self.facts.app_types.add("web")
        if any((root.findtext(f"PropertyGroup/{name}") or "").strip().lower() == "true"
               for name in ("UseWPF", "UseWindowsForms")):
            self.facts.framework("Windows desktop (.NET)", file.rel, None, "project SDK")
            self.facts.app_types.add("desktop")
        lock = self._lock(file, "packages.lock.json")
        for item in root.iter("PackageReference"):
            if name := item.get("Include"):
                self._add(file, name, item.get("Version") or item.findtext("Version"), "NuGet", False, lock)


def version_of(value: Any) -> str | None:
    """The version from `"1.2"` or `{version = "1.2"}`; None for git, path and URL sources."""
    version = value.get("version") if isinstance(value, dict) else value
    return version if isinstance(version, str) and version != "*" else None
