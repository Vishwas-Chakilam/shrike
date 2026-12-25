"""Finds a project's own tests and runs project code in throwaway containers, never on the host.

Two containers are involved. The first has internet access, needs approval, and sees only dependency and build
manifests, so an install script cannot read the rest of the project. The second has the source but no network.
"""

from __future__ import annotations

import ast
import configparser
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import tomllib
import xml.etree.ElementTree as ET
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any
from xml.parsers import expat

from shrike.context import StepContext
from shrike.contracts import ToolOutcome
from shrike.paths import is_remote, real
from shrike.redaction import MASK, redact
from shrike.sandbox import Sandbox, tail
from shrike.toolspecs import NODE_IMAGE, PYTHON_IMAGE

IMAGES = {"python": PYTHON_IMAGE, "node": NODE_IMAGE}
SETUP_FAILED = 97  # our own exit code: the container could not prepare the working copy
MAX_FILES = 50_000
MAX_REPORT = 50 * 1024 * 1024
WORK = "/tmp/work"
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", ".nox", "site-packages", "dist", "build",
             ".mypy_cache", ".pytest_cache", ".ruff_cache", "fixtures", "__fixtures__", "testdata", "vendor"}
PYTHON_ROOTS = {"pyproject.toml", "setup.py", "setup.cfg", "pytest.ini", "tox.ini", "requirements.txt", "Pipfile"}


# --- reading the target ----------------------------------------------------------------------------


def walk(target: Path) -> tuple[list[str], bool]:
    """POSIX paths of regular files, without following links. The flag says whether the list was cut short."""
    found: list[str] = []
    for folder, directories, names in os.walk(target, followlinks=False):
        here = Path(folder)
        directories[:] = sorted(name for name in directories if name not in SKIP_DIRS
                                and not (here / name).is_symlink() and not (here / name).is_junction())
        for name in sorted(names):
            if len(found) >= MAX_FILES:
                return found, True
            if not (here / name).is_symlink():
                found.append((here / name).relative_to(target).as_posix())
    return found, False


def safe_relative(relative: str) -> bool:
    """Whether a path taken from project data stays inside whatever folder it is joined to, on any system."""
    return bool(relative) and not is_remote(relative) and relative.isprintable() and not relative.startswith("/") \
        and not set(relative) & set("\\:") and ".." not in relative.split("/")


def locate(target: Path, relative: str) -> Path | None:
    """An existing path in the project, or None. Refuses links in every folder on the way, without following them.

    The text is checked before the disk is touched: only looking at a network path makes Windows log in to it.
    """
    if not safe_relative(relative):
        return None
    path = target
    for part in PurePosixPath(relative).parts:
        path /= part
        try:
            if path.is_symlink() or path.is_junction():
                return None
            path.lstat()
        except (OSError, ValueError):
            return None
    return path


def has_file(target: Path, relative: str) -> bool:
    path = locate(target, relative)
    return path is not None and path.is_file()


def has_folder(target: Path, relative: str) -> bool:
    path = locate(target, relative)
    return path is not None and path.is_dir()


def read_text(target: Path, relative: str, limit: int = 1_000_000) -> str:
    """File content as data, or "" if it is missing, outside the project, behind a link, or too large."""
    path = locate(target, relative)
    try:
        if path is None or not path.is_file() or path.stat().st_size > limit:
            return ""
        return path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return ""


def read_toml(target: Path, relative: str) -> dict[str, Any]:
    try:
        return tomllib.loads(read_text(target, relative))
    except tomllib.TOMLDecodeError:
        return {}


def read_json(target: Path, relative: str) -> dict[str, Any]:
    try:
        data = json.loads(read_text(target, relative) or "{}")
    except (json.JSONDecodeError, RecursionError):
        return {}
    return data if isinstance(data, dict) else {}


def read_ini(text: str) -> configparser.ConfigParser:
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    try:
        parser.read_string(text)
    except configparser.Error:
        return configparser.ConfigParser()
    return parser


def join(root: str, name: str) -> str:
    return name if root == "." else f"{root}/{name}"


def parent(path: str) -> str:
    return PurePosixPath(path).parent.as_posix()


def table(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def strings(value: Any) -> list[str]:
    return [item for item in value if isinstance(item, str)] if isinstance(value, list) else []


# --- dependencies ----------------------------------------------------------------------------------


@dataclass
class Dependencies:
    ecosystem: str
    root: str
    files: dict[str, str] = field(default_factory=dict)  # what the networked container may see
    names: list[str] = field(default_factory=list)
    runtime: bool = False  # the program itself needs packages, not only its tests
    gaps: list[str] = field(default_factory=list)
    image: str = ""  # these four are set by toolchains.py; Python and Node have defaults
    script: str = ""
    env: dict[str, str] | None = None
    runs: str = ""  # project-written build code that runs during the download

    @property
    def needed(self) -> bool:
        return bool(self.names)

    @property
    def key(self) -> str:
        body = json.dumps([self.ecosystem, self.root, self.files], sort_keys=True)
        return hashlib.sha256(body.encode()).hexdigest()


TEST_GROUPS = {"test", "tests", "testing", "dev", "develop", "development"}
PACKAGE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*")


def package_name(requirement: str) -> str:
    match = PACKAGE.match(requirement)
    return re.sub(r"[-_.]+", "-", match.group()).lower() if match else ""


def _requirement_file(target: Path, path: str, gaps: list[str], seen: set[str]) -> list[str]:
    if path in seen:
        return []
    seen.add(path)
    lines: list[str] = []
    for raw in re.sub(r"\\\r?\n", " ", read_text(target, path)).splitlines():
        line = re.sub(r"(^|\s)#.*$", "", raw).strip()
        if not line:
            continue
        include = re.match(r"^(?:-r|--requirement)[ =]?\s*(\S+)$", line)
        if include:
            nested = os.path.normpath(join(parent(path), include.group(1))).replace("\\", "/")
            lines += _requirement_file(target, nested, gaps, seen)
            continue
        if "--hash" in line:
            gaps.append(f"{path}: package hashes were not checked during the test install")
            line = re.sub(r"\s*--hash[= ]\S+", "", line)
        # Options could redirect the install to another index; local and VCS packages need the source or git.
        if line.startswith(("-", ".", "/")) or "git+" in line or "file:" in line or not PACKAGE.match(line):
            gaps.append(f"{path}: ignored the line {line.split()[0][:60]!r} (pip options, local and VCS packages "
                        "are not installed)")
            continue
        lines.append(line)
    return lines


def _version_table(items: dict[str, Any], where: str, gaps: list[str]) -> list[str]:
    """Poetry and Pipfile tables: name -> version or {version, extras}."""
    result = []
    for name, spec in items.items():
        if name.lower() == "python" or not PACKAGE.fullmatch(name):
            continue
        extras = ",".join(strings(table(spec).get("extras")))
        version = table(spec).get("version", "") if isinstance(spec, dict) else spec
        if not isinstance(version, str) or (isinstance(spec, dict) and {"path", "git", "url"} & set(spec)):
            gaps.append(f"{where}: {name} is not a plain index package and was not installed")
            continue
        parts = []
        for part in filter(None, (p.strip() for p in version.split(","))):
            numbers = re.match(r"^(\^|~)\s*(\d+(?:\.\d+)*)", part)
            if numbers and not part.startswith("~="):
                parts.append(_caret(numbers.group(1), numbers.group(2)))
            elif part != "*":
                parts.append(f"=={part}" if part[0].isdigit() else part)
        result.append(name + (f"[{extras}]" if extras else "") + ",".join(parts))
    return result


def _caret(operator: str, version: str) -> str:
    numbers = [int(part) for part in version.split(".")]
    if operator == "~":
        index = min(1, len(numbers) - 1)
    else:  # caret: the first non-zero part may not change
        index = next((i for i, part in enumerate(numbers) if part), len(numbers) - 1)
    upper = [*numbers[:index], numbers[index] + 1]
    return f">={version},<{'.'.join(map(str, upper))}"


def _setup_py(source: str) -> tuple[list[str], list[str]]:
    """install_requires and test extras, if they are written as literals. The file is never executed."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        return [], []
    runtime: list[str] = []
    extra: list[str] = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and getattr(node.func, "id", getattr(node.func, "attr", "")) == "setup"):
            continue
        for keyword in node.keywords:
            try:
                value = ast.literal_eval(keyword.value)
            except (ValueError, TypeError, RecursionError):
                continue
            if keyword.arg == "install_requires":
                runtime += strings(value)
            elif keyword.arg == "tests_require":
                extra += strings(value)
            elif keyword.arg == "extras_require":
                extra += [item for name, items in table(value).items() if name in TEST_GROUPS
                          for item in strings(items)]
    return runtime, extra


def python_dependencies(target: Path, root: str, files: Iterable[str], extra: Sequence[str] = ()) -> Dependencies:
    """Everything the project declares, for running and for testing, as one generated requirements file."""
    deps = Dependencies("python", root)
    data = read_toml(target, join(root, "pyproject.toml"))
    project, tool = table(data.get("project")), table(data.get("tool"))
    runtime = strings(project.get("dependencies"))
    tests: list[str] = []
    for name, items in table(project.get("optional-dependencies")).items():
        tests += strings(items) if name.lower() in TEST_GROUPS else []
    groups = table(data.get("dependency-groups"))
    for name, items in groups.items():
        if name.lower() in TEST_GROUPS:
            tests += strings(items)
            for item in items if isinstance(items, list) else []:
                tests += strings(groups.get(table(item).get("include-group", "")))
    tests += strings(table(tool.get("uv")).get("dev-dependencies"))
    poetry = table(tool.get("poetry"))
    where = join(root, "pyproject.toml")
    runtime += _version_table(table(poetry.get("dependencies")), where, deps.gaps)
    tests += _version_table(table(poetry.get("dev-dependencies")), where, deps.gaps)
    for name, group in table(poetry.get("group")).items():
        if name.lower() in TEST_GROUPS:
            tests += _version_table(table(table(group).get("dependencies")), where, deps.gaps)
    pipfile = read_toml(target, join(root, "Pipfile"))
    runtime += _version_table(table(pipfile.get("packages")), join(root, "Pipfile"), deps.gaps)
    tests += _version_table(table(pipfile.get("dev-packages")), join(root, "Pipfile"), deps.gaps)

    setup_cfg = read_ini(read_text(target, join(root, "setup.cfg")))
    runtime += setup_cfg.get("options", "install_requires", fallback="").split("\n")
    if setup_cfg.has_section("options.extras_require"):
        for name, text in setup_cfg.items("options.extras_require"):
            tests += text.split("\n") if name in TEST_GROUPS else []
    found = _setup_py(read_text(target, join(root, "setup.py")))
    runtime += found[0]
    tests += found[1]

    seen: set[str] = set()
    for path in files:
        name = PurePosixPath(path).name.lower()
        if not (name.endswith(".txt") and "requirements" in path.lower()
                and parent(path) in {root, join(root, "requirements")}):
            continue
        is_test = bool(re.search(r"dev|test", name))
        if is_test or name in {"requirements.txt", "base.txt", "main.txt"}:
            (tests if is_test else runtime).extend(_requirement_file(target, path, deps.gaps, seen))

    own = package_name(str(project.get("name") or poetry.get("name") or ""))
    runtime = [line.strip() for line in runtime if package_name(line.strip()) not in {"", own}]
    wanted = [*runtime, *(line.strip() for line in tests if package_name(line.strip()) not in {"", own})]
    have = {package_name(line) for line in wanted}
    wanted += [item for item in extra if package_name(item) not in have]
    if wanted and is_package(target, root):
        # The offline container builds the project itself, so its build tools must already be there.
        wanted += strings(table(data.get("build-system")).get("requires")) or ["setuptools", "wheel"]
    wanted = sorted({line for line in wanted if "\n" not in line and "git+" not in line and "file:" not in line})
    if wanted:
        deps.names = sorted({package_name(line) for line in wanted})
        deps.files = {"requirements.txt": "\n".join(wanted) + "\n"}
        deps.runtime = bool(runtime)
        for lock in ("poetry.lock", "uv.lock", "Pipfile.lock", "pdm.lock"):
            if has_file(target, join(root, lock)):
                deps.gaps.append(f"{join(root, lock)} was not used, so installed versions may differ from it")
    return deps


def suite_dependencies(target: Path, root: str, files: Iterable[str], runner: str = "") -> Dependencies:
    """The packages of a Python project and its test runner. The test and command-line steps both use this list, so that
    one approved install serves both. The coverage tool is added only when something is installed anyway."""
    extra = ["pytest"] if runner == "pytest" else []
    files = list(files)
    deps = python_dependencies(target, root, files, extra)
    return python_dependencies(target, root, files, [*extra, "coverage"]) if deps.needed else deps


def is_package(target: Path, root: str) -> bool:
    data = read_toml(target, join(root, "pyproject.toml"))
    return bool(data.get("project") or data.get("build-system") or has_file(target, join(root, "setup.py")))


def node_install_root(target: Path, root: str) -> str:
    """npm workspaces are installed from the folder that declares them."""
    here = root
    while here != ".":
        here = parent(here)
        if read_json(target, join(here, "package.json")).get("workspaces"):
            return here
    return root


def node_dependencies(target: Path, root: str, files: Iterable[str]) -> Dependencies:
    top = node_install_root(target, root)
    deps = Dependencies("node", top)
    names: set[str] = set()
    for path in files:
        if PurePosixPath(path).name != "package.json" or not (top == "." or path.startswith(f"{top}/")):
            continue
        data = read_json(target, path)
        workspaces = bool(read_json(target, join(top, "package.json")).get("workspaces"))
        if parent(path) != top and not workspaces:
            continue
        runtime = {**table(data.get("dependencies")), **table(data.get("optionalDependencies"))}
        names |= {*runtime, *table(data.get("devDependencies")), *table(data.get("peerDependencies"))}
        if parent(path) in {root, top}:
            deps.runtime = deps.runtime or bool(runtime)
        deps.files[os.path.relpath(path, top).replace("\\", "/")] = read_text(target, path)
    if not names:
        return Dependencies("node", top)
    deps.names = sorted(names)
    for lock in ("package-lock.json", "npm-shrinkwrap.json"):
        if content := read_text(target, join(top, lock), 20_000_000):
            deps.files[lock] = content
            break
    else:
        deps.gaps.append(f"{join(top, 'package.json')}: no npm lockfile, so installed versions may differ from the "
                         "project's own")
    deps.gaps.append("Node packages were installed without their install scripts")
    if has_file(target, join(top, ".npmrc")):
        deps.gaps.append(f"{join(top, '.npmrc')} was not used because it can hold credentials")
    return deps


# --- containers ------------------------------------------------------------------------------------


class InstallError(Exception):
    """Dependencies could not be prepared. `blocked` means configuration forbids it, not that it broke."""

    def __init__(self, message: str, blocked: bool = False) -> None:
        super().__init__(message)
        self.blocked = blocked


PIP_INSTALL = """
python -m venv /tmp/deps && /tmp/deps/bin/python -m pip install --no-cache-dir --disable-pip-version-check \
  --no-input --prefer-binary -r /in/requirements.txt && tar -C /tmp -cf /out/deps.tar deps
"""
NPM_INSTALL = """
mkdir -p "/tmp/work/$1" && cp -R /in/. "/tmp/work/$1/" && cd "/tmp/work/$1" || exit 97
if [ -f package-lock.json ] || [ -f npm-shrinkwrap.json ]; then verb=ci; else verb=install; fi
npm "$verb" --ignore-scripts --no-audit --no-fund || exit 1
cd /tmp && find work -name node_modules -prune -print0 | tar --null -T - -cf /out/deps.tar
"""
# Everything from the project arrives as a positional parameter and is never interpolated into the script.
RUN = """
root=$1; project=$2; shift 2
mkdir -p /tmp/work && tar -C /src --exclude=.git --exclude=node_modules --exclude=.venv --exclude=__pycache__ \
  --exclude-tag-all=pyvenv.cfg -cf /tmp/src.tar . && tar --no-same-owner -C /tmp/work -xf /tmp/src.tar || exit 97
rm -f /tmp/src.tar
if [ -f /deps/deps.tar ]; then tar --no-same-owner -C /tmp -xf /deps/deps.tar || exit 97; fi
# Installing provides package metadata and plugins; PYTHONPATH still makes the source folder win.
if [ "$project" = yes ] && [ -x /tmp/deps/bin/python ]; then
  if ! /tmp/deps/bin/python -m pip install -q --no-index --no-deps --no-build-isolation --disable-pip-version-check \
    "/tmp/work/$root" >/tmp/project.log 2>&1 && [ -d /out ]; then tail -c 2000 /tmp/project.log >/out/project.log; fi
fi
cd "/tmp/work/$root" || exit 97
exec "$@"
"""


def container_user() -> str:
    """Bind mounts belong to the host user, and root without capabilities could not write to them."""
    if sys.platform == "win32":
        return "1000:1000"  # Docker Desktop lets any user write to a bind mount
    return f"{os.getuid()}:{os.getgid()}"


def environment(extra: dict[str, str] | None = None, path: bool = True) -> dict[str, str]:
    """`path` puts installed Python programs first; images with their own compilers keep their own PATH."""
    base = {"HOME": "/tmp", "CI": "true", "NO_COLOR": "1", "PYTHONDONTWRITEBYTECODE": "1",
            "npm_config_update_notifier": "false"}
    if path:
        base["PATH"] = "/tmp/deps/bin:/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin"
    return base | (extra or {})


def fresh_dir(ctx: StepContext, relative: str) -> Path:
    """An empty folder in the run directory, so a retry can never read an old result."""
    path = real(ctx.run_dir) / relative
    if os.path.lexists(path):
        shutil.rmtree(path)
    path.mkdir(parents=True)
    return path


def installed(ctx: StepContext, deps: Dependencies) -> Path | None:
    """The folder of a finished install of exactly these dependencies, by any agent."""
    base = real(ctx.run_dir) / "deps" / deps.key[:16]
    done = sorted(base.glob("*.ok"))
    return base / done[0].stem if done else None


def install(ctx: StepContext, agent: str, deps: Dependencies) -> Path | None:
    """Install once per scan and return the folder to mount, or None if nothing is needed.

    Lets ApprovalRequired and Denied propagate.
    """
    if not deps.needed:
        return None
    if ready := installed(ctx, deps):
        return ready
    if ctx.config.scan.offline:
        raise InstallError("Dependencies must be downloaded but scan.offline is set", blocked=True)
    base = f"deps/{deps.key[:16]}/{agent}"
    inputs, output = fresh_dir(ctx, f"{base}.in"), fresh_dir(ctx, base)
    for name, content in deps.files.items():
        if not safe_relative(name):  # names come from project files, and this writes to the host
            raise InstallError(f"The dependency files name an unsafe path: {name[:100]!r}")
        path = inputs / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8", newline="")
    sandbox = Sandbox(ctx.gateway, agent)
    image = deps.image or IMAGES[deps.ecosystem]
    sandbox.ensure_image(image)
    script = deps.script or (PIP_INSTALL if deps.ecosystem == "python" else NPM_INSTALL)
    listed = ", ".join(deps.names[:40]) + (f" and {len(deps.names) - 40} more" if len(deps.names) > 40 else "")
    outcome = sandbox.run(
        f"{agent}-deps-{deps.key[:8]}", image, ["-c", script, "shrike", deps.root],
        f"Download {len(deps.names)} {deps.ecosystem} packages and what they depend on from the internet ({listed}) "
        "into a container that cannot see the source code"
        + (f". Runs {deps.runs} there, with internet access" if deps.runs else ""), entrypoint="sh",
        # The approval covers the request's arguments, so the label ties it to the exact package list.
        network="bridge", labels=[f"shrike.dependencies={deps.key}"], user=container_user(),
        env=environment(deps.env, path=not deps.image),
        mounts=[(inputs, "/in", True), (output, "/out", False)], timeout_s=1500)
    if outcome.timed_out or outcome.exit_code or not written(output, "deps.tar"):
        ctx.evidence("container_log", "Dependency installation failed", f"install/{agent}-{deps.key[:8]}.txt",
                     tail(outcome.stdout_path, 20_000) + tail(outcome.stderr_path, 20_000))
        why = "timed out" if outcome.timed_out else (_last_line(tail(outcome.stderr_path)) or "no output")
        raise InstallError(f"{deps.ecosystem} dependencies of {deps.root} could not be installed: {why}")
    (output.parent / f"{agent}.ok").touch()
    return output


def _last_line(text: str) -> str:
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    errors = [line for line in lines if re.search(r"error", line, re.IGNORECASE)]
    return (errors or lines or [""])[-1][:300]


def execute(ctx: StepContext, agent: str, name: str, ecosystem: str, root: str, command: Sequence[str],
            purpose: str, *, deps: Path | None = None, output: Path | None = None, support: Path | None = None,
            env: dict[str, str] | None = None, timeout_s: int = 1200, project: bool = False,
            image: str = "", network: str = "none", memory: str | None = None,
            shm_size: str | None = None) -> ToolOutcome:
    """Run project code on a private copy of the source, without internet access. `name` must be unique per agent.

    `network` is none, or app to reach the sandboxed application and nothing else.
    """
    sandbox = Sandbox(ctx.gateway, agent)
    sandbox.ensure_image(image or IMAGES[ecosystem])
    mounts = [(real(ctx.target), "/src", True)]
    for folder, place, readonly in ((deps, "/deps", True), (support, "/shrike", True), (output, "/out", False)):
        if folder:
            mounts.append((folder, place, readonly))
    return sandbox.run(f"{agent}-{name}", image or IMAGES[ecosystem],
                       ["-c", RUN, "shrike", root, "yes" if project else "no", *command], purpose, entrypoint="sh",
                       network=network, mounts=mounts, env=environment(env, path=not image), user=container_user(),
                       timeout_s=timeout_s, memory=memory, shm_size=shm_size)


def python_path(*roots: str) -> str:
    folders = [WORK if root == "." else f"{WORK}/{root}" for root in dict.fromkeys(roots)]
    return ":".join(["/shrike", *(place for base in folders for place in (f"{base}/src", base))])


# --- test suites -----------------------------------------------------------------------------------


@dataclass
class Suite:
    ecosystem: str
    runner: str  # pytest, unittest, django, node:test, jest, vitest, mocha, npm, playwright, or a key of TOOLCHAINS
    root: str
    files: list[str]
    script: bool = False  # the package has its own `npm test`
    ignore: list[str] = field(default_factory=list)  # nested projects that are run separately
    base: str = ""  # the folder that declares the dependencies, if that is not `root`

    @property
    def home(self) -> str:
        return self.base or self.root

    @property
    def slug(self) -> str:
        digest = hashlib.sha256(f"{self.runner}\0{self.root}".encode()).hexdigest()[:8]
        return f"{self.runner.replace(':', '')}-{digest}"

    @property
    def title(self) -> str:
        return f"{self.runner} in {self.root}"


PYTEST_STYLE = re.compile(r"^(?:async )?def test|^\s*(?:import|from) pytest\b|^class Test\w*(?:\(\))?:", re.MULTILINE)
UNITTEST_STYLE = re.compile(r"\bunittest\b|TestCase\b")
NODE_TEST_FILE = re.compile(r"(?:\.(?:test|spec)\.[cm]?[jt]sx?|(?:^|/)(?:test|tests|__tests__)/.*\.[cm]?[jt]sx?)$")


PLAYWRIGHT_TEST = re.compile(r"[\"']@playwright/(?:test|experimental-ct-[\w-]+)[\"']")
CYPRESS_FILES = (".config.js", ".config.ts", ".config.mjs", ".config.cjs", ".json")


def nearest(path: str, roots: Iterable[str]) -> str | None:
    """The closest of `roots` that contains this file."""
    known, folder = set(roots), parent(path)
    while folder not in known:
        if folder == ".":
            return None
        folder = parent(folder)
    return folder


def python_suites(target: Path, files: list[str]) -> list[Suite]:
    roots = {parent(path) for path in files if PurePosixPath(path).name in PYTHON_ROOTS} | {"."}
    managed = {parent(path) for path in files if PurePosixPath(path).name == "manage.py"
               and "django" in read_text(target, path)}
    grouped: dict[str, list[str]] = {}
    styles: dict[str, str] = {}
    for path in files:
        if not re.search(r"(?:^|/)(?:test_[^/]*|[^/]*_test|tests)\.py$", path):
            continue
        text = read_text(target, path)
        style = "pytest" if PYTEST_STYLE.search(text) else "unittest" if UNITTEST_STYLE.search(text) else ""
        if not style:
            continue
        root = parent(path)
        while root not in roots:
            root = parent(root)
        grouped.setdefault(root, []).append(path)
        if style == "pytest":
            styles[root] = style
    suites = []
    projects: dict[str, list[str]] = {}  # Django projects, by the folder of manage.py
    for root, paths in sorted(grouped.items()):
        config = read_toml(target, join(root, "pyproject.toml"))
        uses_pytest = root in styles or "pytest" in table(config.get("tool")) or any(
            has_file(target, join(root, name)) for name in ("pytest.ini", "conftest.py", "tests/conftest.py"))
        nested = [other for other in grouped if other != root and (root == "." or other.startswith(f"{root}/"))]
        # Without its plugin, pytest cannot set up Django, so such tests need manage.py even if pytest is configured.
        if root not in styles and any(nearest(path, managed) for path in paths) and not (
                uses_pytest and "pytest-django" in python_dependencies(target, root, files).names):
            rest: list[str] = []
            for path in paths:
                folder = nearest(path, managed)
                (rest if folder is None else projects.setdefault(folder, [])).append(path)
            paths = rest
        if paths:
            suites.append(Suite("python", "pytest" if uses_pytest else "unittest", root, paths, ignore=sorted(nested)))
    return suites + [Suite("python", "django", folder, items, base=nearest(join(folder, "manage.py"), roots) or ".")
                     for folder, items in sorted(projects.items())]


def node_suites(target: Path, files: list[str]) -> tuple[list[Suite], list[str]]:
    suites, gaps = [], []
    roots = sorted({parent(path) for path in files if PurePosixPath(path).name == "package.json"})
    owned: dict[str, list[str]] = {root: [] for root in roots}
    orphans = []
    for path in files:
        if not NODE_TEST_FILE.search(path):
            continue
        root = parent(path)
        while root not in owned and root != ".":
            root = parent(root)
        if PLAYWRIGHT_TEST.search(read_text(target, path)):
            continue  # see playwright_suites.py
        if root in owned:
            owned[root].append(path)
        elif "node:test" in read_text(target, path):
            orphans.append(path)
    if orphans:
        suites.append(Suite("node", "node:test", ".", orphans))
    for root in roots:
        data = read_json(target, join(root, "package.json"))
        script = table(data.get("scripts")).get("test")
        script = script if isinstance(script, str) and "no test specified" not in script else ""
        declared = {*table(data.get("dependencies")), *table(data.get("devDependencies"))}
        builtin = any("node:test" in read_text(target, path) for path in owned[root])
        if re.search(r"\bcypress\b", script) or any(has_file(target, join(root, f"cypress{end}")) for end in CYPRESS_FILES):
            gaps.append(f"{root}: the Cypress suite was not run, because Cypress is not supported")
        runner = next((name for name, pattern in (
            ("vitest", r"\bvitest\b"), ("jest", r"\bjest\b|react-scripts test"), ("mocha", r"\bmocha\b"),
            ("node:test", r"\bnode\b.*--test\b")) if re.search(pattern, script)), "")
        if re.search(r"\b(?:playwright|cypress)\b", script):
            script = ""  # it starts a browser suite too, so any other runner is started on its own
        if not runner and builtin:
            runner = "node:test"
        if not runner and not script and owned[root]:
            runner = next((name for name in ("vitest", "jest", "mocha") if name in declared), "")
            if not runner:
                gaps.append(f"Test files in {root} were not run: no known test runner is configured")
        if not runner and script:
            if data.get("workspaces") and any(other != root and owned[other] for other in roots):
                continue  # the script only fans out to packages that are run on their own
            runner = "npm"
        if runner:
            suites.append(Suite("node", runner, root, owned[root], script=bool(script)))
    return suites, gaps


# --- running a suite -------------------------------------------------------------------------------

# Adds each test's marker to the report, because JUnit output does not carry markers.
PYTEST_PLUGIN = '''\
def pytest_collection_modifyitems(items):
    for item in items:
        for marker in item.iter_markers():
            if marker.name.lower() in {"integration", "e2e", "end_to_end", "unit", "functional"}:
                item.user_properties.append(("shrike_category", marker.name.lower()))
'''
# unittest has no machine-readable output, so this writes the same JUnit shape pytest does.
RESULT_MODULE = '''\
import inspect, os, time, traceback, unittest
import xml.etree.ElementTree as ET

report = ET.Element("testsuite")


class Result(unittest.TextTestResult):
    def startTest(self, test):
        self.began, self.kept = time.time(), len(report)
        super().startTest(test)

    def add(self, test, tag=None, message="", text=""):
        name = getattr(test, "_testMethodName", str(test))
        case = ET.SubElement(report, "testcase", name=name, classname=type(test).__module__ + "." + type(test).__qualname__,
                             time=str(time.time() - getattr(self, "began", time.time())))
        try:
            method = getattr(type(test), name)
            case.set("file", os.path.relpath(inspect.getsourcefile(method)))
            case.set("line", str(inspect.getsourcelines(method)[1] - 1))
        except (AttributeError, TypeError, OSError, ValueError):
            pass
        if type(test).__name__ == "_FailedTest":  # how unittest reports a module that cannot be imported
            message = "collection failure"
        if tag:
            detail = ET.SubElement(case, tag, message=clean(message))
            detail.text = clean(text)

    def addSuccess(self, test):
        super().addSuccess(test)
        self.add(test)

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self.add(test, "failure", brief(err), self._exc_info_to_string(err, test))

    def addError(self, test, err):
        super().addError(test, err)
        self.add(test, "error", brief(err), self._exc_info_to_string(err, test))

    def addSkip(self, test, reason):
        super().addSkip(test, reason)
        self.add(test, "skipped", reason)

    def addExpectedFailure(self, test, err):
        super().addExpectedFailure(test, err)
        self.add(test, "skipped", "expected failure")

    def addUnexpectedSuccess(self, test):
        super().addUnexpectedSuccess(test)
        self.add(test, "failure", "unexpected success")

    def addSubTest(self, test, subtest, err):
        super().addSubTest(test, subtest, err)
        if err is not None:
            self.add(test, "failure", brief(err), self._exc_info_to_string(err, test))


def brief(err):
    return "".join(traceback.format_exception_only(err[0], err[1])).strip()[:2000]


def clean(text):
    return "".join(c for c in text if c in "\\t\\n\\r" or " " <= c <= "\\ud7ff" or "\\ue000" <= c <= "\\ufffd"
                   or c > "\\uffff")


def save(path):
    ET.ElementTree(report).write(path, encoding="utf-8", xml_declaration=True)
'''
UNITTEST_DRIVER = '''\
import os, sys, traceback, unittest
import xml.etree.ElementTree as ET
from shrike_result import Result, clean, report, save

suite, loader, broken = unittest.TestSuite(), unittest.TestLoader(), []
for path in sys.argv[2:]:
    folder, module = os.path.dirname(os.path.abspath(path)), os.path.splitext(os.path.basename(path))[0]
    while os.path.isfile(os.path.join(folder, "__init__.py")):
        folder, module = os.path.dirname(folder), os.path.basename(folder) + "." + module
    if folder not in sys.path:
        sys.path.insert(0, folder)
    try:
        __import__(module)
        loaded = sys.modules[module]
        if os.path.realpath(loaded.__file__) != os.path.realpath(path):
            raise ImportError("another module named " + module + " was loaded instead")
        suite.addTests(loader.loadTestsFromModule(loaded))
    except unittest.SkipTest:
        pass
    except BaseException:
        broken.append((path, traceback.format_exc()))
broken += [("load_tests", text) for text in loader.errors]
for path, text in broken:
    case = ET.SubElement(report, "testcase", name=path, classname="")
    ET.SubElement(case, "error", message="collection failure").text = clean(text)
outcome = unittest.TextTestRunner(resultclass=Result, verbosity=2).run(suite)
save(sys.argv[1])
sys.exit(0 if outcome.wasSuccessful() and not broken else 1)
'''
# For projects without their own coverage.py settings: count every Python file outside the tests.
COVERAGE_SETTINGS = """[run]
source = .
omit =
    */tests/*
    */test/*
    */test_*.py
    */*_test.py
    */tests.py
    */conftest.py
    */setup.py
[report]
include_namespace_packages = true
"""
# Given to `manage.py test --testrunner`. It adds the report to whichever runner the project has chosen.
DJANGO_RUNNER = '''\
from django.conf import settings
from django.test.utils import get_runner
from shrike_result import Result, save


class Runner(get_runner(settings)):
    def get_resultclass(self):
        return Result

    def run_suite(self, suite, **kwargs):
        try:
            return super().run_suite(suite, **kwargs)
        finally:
            save("/out/junit.xml")
'''


def support_dir(ctx: StepContext) -> Path:
    ctx.store.save_text(ctx.scan_id, "support/shrike_pytest.py", PYTEST_PLUGIN)
    ctx.store.save_text(ctx.scan_id, "support/shrike_result.py", RESULT_MODULE)
    ctx.store.save_text(ctx.scan_id, "support/shrike_unittest.py", UNITTEST_DRIVER)
    ctx.store.save_text(ctx.scan_id, "support/coverage.ini", COVERAGE_SETTINGS)
    ctx.store.save_text(ctx.scan_id, "support/shrike_django.py", DJANGO_RUNNER)
    return real(ctx.run_dir) / "support"


def _within(suite: Suite, path: str) -> str:
    return path if suite.root == "." else path.removeprefix(f"{suite.root}/")


def command_for(suite: Suite) -> tuple[list[str], dict[str, str], str]:
    """The command, its extra variables and the report file it writes ("" if there is none)."""
    files = [_within(suite, path) for path in suite.files]
    if suite.runner == "pytest":
        ignored = [f"--ignore={_within(suite, path)}" for path in suite.ignore]
        return (["python", "-m", "pytest", "-p", "no:cacheprovider", "-p", "shrike_pytest",
                 "--continue-on-collection-errors", "-o", "junit_family=xunit1", "--junitxml=/out/junit.xml", *ignored],
                {"PYTHONPATH": python_path(suite.root)}, "junit.xml")
    if suite.runner == "unittest":
        return (["python", "/shrike/shrike_unittest.py", "/out/junit.xml", *files],
                {"PYTHONPATH": python_path(suite.root)}, "junit.xml")
    if suite.runner == "django":
        return (["python", "manage.py", "test", "--noinput", "--testrunner", "shrike_django.Runner"],
                {"PYTHONPATH": python_path(suite.root, suite.home)}, "junit.xml")
    if suite.runner == "node:test":
        # Set through the environment because options placed after the file names would be ignored.
        options = ("--test-reporter=junit --test-reporter-destination=/out/junit.xml "
                   "--test-reporter=spec --test-reporter-destination=stdout")
        command = ["npm", "test"] if suite.script else ["node", "--test", *files]
        return command, {"NODE_OPTIONS": options}, "junit.xml"
    if suite.runner == "npm":
        return ["npm", "test"], {}, ""
    arguments = {"jest": ["--ci", "--json", "--outputFile=/out/jest.json"],
                 "vitest": ["--run", "--reporter=junit", "--outputFile=/out/junit.xml"],
                 "mocha": ["--reporter", "xunit", "--reporter-option", "output=/out/junit.xml"]}[suite.runner]
    command = ["npm", "test", "--"] if suite.script else ["npx", "--no-install", suite.runner]
    return [*command, *arguments], {}, "jest.json" if suite.runner == "jest" else "junit.xml"


def run_suite(ctx: StepContext, agent: str, suite: Suite, deps: Path | None) -> tuple[ToolOutcome, Path]:
    output = fresh_dir(ctx, f"output/{agent}/{suite.slug}")
    command, env, _ = command_for(suite)
    project = suite.ecosystem == "python" and deps is not None and is_package(ctx.target, suite.root)
    outcome = execute(ctx, agent, suite.slug, suite.ecosystem, suite.root, command,
                      f"Run the project's own tests ({suite.title}) without network access", deps=deps,
                      output=output, support=support_dir(ctx), env=env, project=project)
    return outcome, output


# --- reading results -------------------------------------------------------------------------------


@dataclass
class TestReport:
    __test__ = False
    name: str
    group: str
    status: str  # passed, failed, skipped or collection (the file could not be loaded)
    message: str = ""
    trace: str = ""
    file: str = ""
    line: int | None = None
    seconds: float | None = None
    marker: str = ""


class ReportError(Exception):
    """The runner's report is missing or cannot be trusted."""


def written(folder: Path, name: str) -> bool:
    """Whether a container wrote this as a regular file. A link is not one, wherever it points."""
    try:
        return stat.S_ISREG((folder / name).lstat().st_mode) and not (folder / name).is_junction()
    except OSError:
        return False


def read_output_bytes(folder: Path, name: str, limit: int = MAX_REPORT) -> bytes:
    """Read a file that hostile code wrote: it may be missing, huge, or a link to something on the host."""
    path = folder / name
    if not os.path.lexists(path):
        raise ReportError(f"The test runner did not write {name}")
    if not written(folder, name):
        raise ReportError(f"{name} is not a regular file")
    try:
        # O_NOFOLLOW does not exist on Windows, where a Linux container cannot create a link that Windows follows.
        with os.fdopen(os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)),
                       "rb") as stream:
            data = stream.read(limit + 1)
    except OSError as error:
        raise ReportError(f"{name} could not be read: {type(error).__name__}") from error
    if len(data) > limit:
        raise ReportError(f"{name} is larger than {limit // 1024 // 1024} MB")
    return data


def read_output(folder: Path, name: str) -> str:
    return read_output_bytes(folder, name).decode("utf-8", "replace").replace("\r\n", "\n")


def parse_xml(text: str) -> ET.Element:
    """Parse XML but refuse any DTD, which is where entity expansion and external entities come from."""
    def refuse(*_: object) -> None:
        raise ReportError("The report contains a DTD")

    data = text.encode("utf-8")
    checker = expat.ParserCreate()
    checker.StartDoctypeDeclHandler = refuse
    try:
        for start in range(0, len(data), 4096):  # small pieces, so parsing stops soon after a DTD starts
            checker.Parse(data[start:start + 4096], False)
        checker.Parse(b"", True)
        return ET.fromstring(data)
    except (expat.ExpatError, ET.ParseError, RecursionError) as error:
        raise ReportError(f"The report is not valid XML: {error}") from error


def _number(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def parse_junit(text: str, suite: Suite) -> list[TestReport]:
    reports = []
    file_names = {name for path in suite.files for name in (_within(suite, path), PurePosixPath(path).name)}
    for case in parse_xml(text).iter("testcase"):
        report = TestReport(case.get("name", "unnamed"), case.get("classname", ""), "passed",
                            file=(case.get("file") or "").replace("\\", "/"), seconds=_number(case.get("time")))
        line = _number(case.get("line"))
        report.line = int(line) + 1 if line is not None else None
        for item in case.iter("property"):
            if item.get("name") == "shrike_category":
                report.marker = item.get("value", "")
        problem = next((child for tag in ("error", "failure", "skipped") if (child := case.find(tag)) is not None), None)
        if problem is not None:
            report.status = "skipped" if problem.tag == "skipped" else "failed"
            report.message = problem.get("message") or (problem.text or "").strip().split("\n")[0]
            report.trace = problem.text or ""
            if report.message == "collection failure":
                report.status = "collection"
        crashed = report.message == "test failed" and "exitCode:" in report.trace
        if suite.runner == "node:test" and (crashed or _is_file_entry(report.name, file_names)):
            # Node reports a file that registers no tests as one passing test named after the file, and a file
            # whose process failed (a bad import, a crash) as one failing test.
            report.status = "empty" if report.status == "passed" else "collection"
        elif suite.runner == "vitest" and problem is not None and report.name == report.group:
            report.status = "collection"
        reports.append(report)
    return reports


def _is_file_entry(name: str, file_names: set[str]) -> bool:
    cleaned = name.replace("\\", "/").removeprefix(f"{WORK}/")
    return cleaned in file_names or (cleaned.startswith("/") and PurePosixPath(cleaned).name in file_names)


def parse_jest(text: str) -> list[TestReport]:
    try:
        data = json.loads(text)
        reports = []
        for item in data["testResults"]:
            path = str(item["name"]).removeprefix(f"{WORK}/")
            if item["status"] == "failed" and not item["assertionResults"]:
                reports.append(TestReport(path, "", "collection", "The file could not be loaded",
                                          str(item.get("message", "")), path))
            for case in item["assertionResults"]:
                messages = "\n".join(map(str, case.get("failureMessages") or []))
                status = {"passed": "passed", "failed": "failed"}.get(case["status"], "skipped")
                reports.append(TestReport(str(case["fullName"]), path, status, messages.split("\n")[0], messages, path,
                                          seconds=(case.get("duration") or 0) / 1000))
        return reports
    except (KeyError, TypeError, ValueError, AttributeError, RecursionError) as error:
        raise ReportError(f"jest's report could not be read: {error!r}") from error


# An error caused by the sandbox having no network, which is not the project's fault. Match error messages only.
NO_NETWORK = re.compile(r"ENOTFOUND|ECONNREFUSED|EAI_AGAIN|ENETUNREACH|ConnectionRefusedError|ConnectionError\b|"
                        r"ConnectError\b|gaierror|Name or service not known|name resolution|Network is unreachable|"
                        r"Connection refused|could not translate host name|no such host|UnknownHostException|"
                        r"ConnectException|network is unreachable|failed to resolve host|Can't connect to .{0,20}server|"
                        r"Unknown \w+ server host|ERR_CONNECTION_REFUSED|ERR_NAME_NOT_RESOLVED|"
                        r"ERR_INTERNET_DISCONNECTED|ERR_ADDRESS_UNREACHABLE", re.IGNORECASE)
# A test that starts its own browser, which the plain Python and Node images do not have.
NO_BROWSER = re.compile(r"Executable doesn't exist at|Unable to obtain driver|cannot find Chrome binary|"
                        r"Could not find Chrome")
NAMED_SECRET = re.compile(r"(?i)(?:password|passwd|secret|token|api_?key|private_?key|access_?key)\w{0,40}[\"']?"
                          r"\s{0,4}[:=]\s{0,4}[\"']([^\"'\\\s]{6,200})[\"']")


def clean(text: str, context: str = "") -> str:
    """Redact, and shorten container paths.

    A test failure repeats values without their names (`assert 'x' == ''`), which redaction alone cannot
    recognise, so a value assigned to a secret-looking name anywhere in `text` or `context` is masked everywhere.
    """
    values = set(NAMED_SECRET.findall(f"{text}\n{context}")) - {MASK}
    for value in sorted(values, key=len, reverse=True):
        text = text.replace(value, MASK)
    return redact(text.replace(f"{WORK}/", ""))
