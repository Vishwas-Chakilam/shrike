"""Helpers for the environment step and the dynamic steps: staging, synthetic settings, compose, sidecars."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

from shrike import toolspecs
from shrike.config import ConfigError, resolve
from shrike.context import StepContext
from shrike.contracts import Action, CaseStatus, StepResult, StepStatus, TestCase, ToolOutcome
from shrike.gateway import COMPOSE_SERVICE_KEYS, SAFE_CAPS, Denied
from shrike.packages import CORE
from shrike.paths import is_remote, real
from shrike.redaction import redact
from shrike.sandbox import Sandbox, tail
from shrike.sidecar.probe import disguises, mask

PROBE_IMAGE = toolspecs.PYTHON_IMAGE
CAPS = tuple(sorted(SAFE_CAPS))  # stock images need these to drop root themselves; everything else is dropped
MAX_STAGE_BYTES = 1024 ** 3
MAX_STAGE_FILES = 50_000
SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__", ".tox", ".mypy_cache",
             ".pytest_cache", ".ruff_cache", ".terraform", ".aws", ".ssh", ".gnupg", ".kube"}
KEY_FILE = re.compile(r"(?i)(\.(pem|key|p12|pfx|jks|keystore)|^id_(rsa|dsa|ecdsa|ed25519)|^\.(npmrc|pypirc|netrc)"
                      r"|^\.git-credentials|^credentials(\.json)?|^service[-_]?account.*\.json)$")
ENV_FILE = re.compile(r"^\.env(\..+)?$|^.+\.env$")
EXAMPLE = re.compile(r"(?i)(example|sample|template|dist|defaults?)")
SECRET_NAME = re.compile(r"(?i)pass(word|wd|phrase)?(_|$)|pwd|secret|token|credential|private|salt|api_?key"
                         r"|(^|_)key(_|$)|(^|_)auth$")
NOT_SECRET = re.compile(r"(?i)(_file|_path|_name|_type|_algorithm|_expir\w*|_ttl|_minutes|_seconds|_hours|_days"
                        r"|_length|_url|_uri|_enabled)$|^public_|_public_")
FLAG_VALUE = re.compile(r"(?i)^(|true|false|yes|no|on|off|0|1)$")
URL_PASSWORD = re.compile(r"([a-zA-Z][\w+.-]*://[^\s:/@]*:)([^\s@/]+)(@)")
VARIABLE = re.compile(r"\$\$|\$\{([A-Za-z_]\w*)(?:(:?[-?+])([^{}]*))?\}|\$([A-Za-z_]\w*)")

DATASTORE = re.compile(r"(?i)postgres|postgis|timescale|pgvector|mysql|mariadb|mongo|redis|valkey|memcached|rabbitmq"
                       r"|elasticsearch|opensearch|cassandra|minio|kafka|zookeeper|nats|clickhouse|qdrant|weaviate"
                       r"|influxdb|cockroach|etcd")
TOOLING = re.compile(r"(?i)adminer|pgadmin|phpmyadmin|mailhog|mailpit|maildev|grafana|prometheus|jaeger|zipkin"
                     r"|portainer|redis-?commander|mongo-?express|flower")
HEALTHCHECKS = (
    (r"postgres|postgis|timescale|pgvector", "pg_isready -h 127.0.0.1"),
    (r"mysql|mariadb", "mariadb-admin ping -h 127.0.0.1 --silent || mysqladmin ping -h 127.0.0.1 --silent"),
    (r"redis|valkey", "redis-cli ping || valkey-cli ping"),
    (r"mongo", "mongosh --quiet --eval 'db.runCommand({ping: 1})'"),
)


class NotRunnable(Exception):
    """The target cannot be started. The message names exactly what is missing."""


def slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "service"


# --- synthetic settings --------------------------------------------------------------------------


class Synthetic:
    """Replaces credentials with made-up values, keeping equal secrets equal so services can still log in.

    Values are derived from the scan id and variable name, so a retry produces the same containers.
    """

    def __init__(self, scan_id: str) -> None:
        self.scan_id = scan_id
        self.examples: dict[str, str] = {}
        self.withheld: set[str] = set()
        self._replaced: dict[str, str] = {}

    def secret(self, name: str) -> str:
        return "shrike-" + hashlib.sha256(f"{self.scan_id}\0{name.upper()}".encode()).hexdigest()[:40]

    def _swap(self, name: str, value: str) -> str:
        if value.startswith("shrike-"):
            return value
        return self._replaced.setdefault(value, self.secret(name))

    @staticmethod
    def is_secret(name: str) -> bool:
        return bool(SECRET_NAME.search(name)) and not NOT_SECRET.search(name)

    def scrub(self, name: str, value: str) -> str:
        if self.is_secret(name) and not FLAG_VALUE.match(value):
            return self._swap(name, value)
        value = URL_PASSWORD.sub(lambda m: m[1] + self._swap(name, m[2]) + m[3], value)
        return self.scrub_text(value)

    def scrub_text(self, value: str) -> str:
        # Plain words such as "postgres" are also user and host names, so only password-like values are replaced.
        for old, new in self._replaced.items():
            if len(old) >= 8 and not old.isalpha():
                value = value.replace(old, new)
        return value

    def lookup(self, name: str) -> str:
        """A value for a variable the project expects from its environment."""
        if name in self.examples:
            return self.scrub(name, self.examples[name])
        if self.is_secret(name):
            return self.secret(name)
        if re.search(r"(?i)allowed_hosts$", name):
            return "*"
        if re.search(r"(?i)(user(name)?|_db|database|db_?name)$", name):
            return "shrike"
        self.withheld.add(name)
        return ""

    def interpolate(self, text: str) -> str:
        """Expand compose variables here, so Docker never fills them from the host or the project's .env."""
        def expand(match: re.Match[str]) -> str:
            if match[0] == "$$":
                return "$$"
            name, operator, word = match[1] or match[4], match[2] or "", match[3] or ""
            if operator.endswith("+"):
                return word
            value = word if operator.endswith("-") and name not in self.examples else self.lookup(name)
            return value.replace("$", "$$")
        return VARIABLE.sub(expand, text)


def parse_env(text: str) -> dict[str, str]:
    values = {}
    for line in text.splitlines():
        match = re.match(r"\s*(?:export\s+)?([A-Za-z_][\w.]*)\s*=\s*(.*?)\s*$", line)
        if match:
            value = match[2]
            if len(value) > 1 and value[0] == value[-1] and value[0] in "\"'":
                value = value[1:-1]
            else:
                value = re.sub(r"\s+#.*$", "", value)
            values[match[1]] = value
    return values


# --- staging -------------------------------------------------------------------------------------


def _is_link(entry: os.DirEntry[str]) -> bool:
    return entry.is_symlink() or entry.is_junction()


def _make_writable(function: Callable[..., Any], path: str, error: BaseException) -> None:
    """Git objects and similar files are read-only on Windows, which stops rmtree."""
    if os.name != "nt" or os.path.islink(path):  # a container may have planted a link to a file of the user
        raise error
    os.chmod(path, stat.S_IWRITE)
    function(path)


def discard(path: Path) -> None:
    """Delete a directory. On Linux a container may have left files that only root can delete; move those aside."""
    if not os.path.lexists(path):
        return
    try:
        shutil.rmtree(path, onexc=_make_writable)
    except OSError:
        number = next(n for n in range(1, 10_000) if not os.path.lexists(path.with_name(f"{path.name}.old{n}")))
        path.rename(path.with_name(f"{path.name}.old{number}"))


def read_output(path: Path, limit: int = 50 * 1024 * 1024) -> bytes:
    """Read a file a container wrote. A link, a pipe or an oversized file raises OSError instead of being followed."""
    if path.is_symlink() or path.is_junction() or not stat.S_ISREG(os.lstat(path).st_mode):
        raise OSError(f"{path.name} is not a plain file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as handle:
        found = os.fstat(handle.fileno())
        if not stat.S_ISREG(found.st_mode):
            raise OSError(f"{path.name} is not a plain file")
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise OSError(f"{path.name} is larger than {limit} bytes")
    return data


def stage(ctx: StepContext, synthetic: Synthetic, gaps: list[str]) -> Path:
    """Copy the project into the run directory without credentials. Containers only ever see this copy."""
    root = real(ctx.run_dir) / "stage"
    discard(root)
    root.mkdir(parents=True)
    env_files: list[tuple[Path, Path]] = []
    withheld: list[str] = []
    unreadable = total = count = links = 0
    pending = [(ctx.target, root)]
    while pending:
        source, destination = pending.pop()
        for entry in sorted(os.scandir(source), key=lambda item: item.name):
            path = Path(entry.path)
            relative = path.relative_to(ctx.target).as_posix()
            if _is_link(entry):
                links += 1
            elif entry.is_dir():
                if entry.name in SKIP_DIRS or real(path).is_relative_to(real(ctx.store.root)):
                    continue
                (destination / entry.name).mkdir()
                pending.append((path, destination / entry.name))
            elif not entry.is_file():
                continue
            elif ENV_FILE.match(entry.name):
                env_files.append((path, destination / entry.name))
            elif KEY_FILE.search(entry.name):
                withheld.append(relative)
            else:
                total += entry.stat().st_size
                count += 1
                if total > MAX_STAGE_BYTES or count > MAX_STAGE_FILES:
                    raise NotRunnable("The project is too large to copy into an isolated build directory "
                                      f"(limit {MAX_STAGE_FILES} files or 1 GiB)")
                try:
                    shutil.copy2(path, destination / entry.name)
                except OSError:
                    unreadable += 1
    if withheld:
        gaps.append(f"Key and credential files were not given to the containers: {', '.join(withheld[:10])}")
    if links:
        gaps.append(f"{links} symbolic links were not copied into the test environment")
    if unreadable:
        gaps.append(f"{unreadable} files could not be read and were not copied into the test environment")
    _stage_env_files(env_files, synthetic, gaps)
    return root


def _stage_env_files(files: list[tuple[Path, Path]], synthetic: Synthetic, gaps: list[str]) -> None:
    """Write each .env file again with the same names. Real values stay in memory, only to match equal secrets."""
    parsed = [(source, destination, parse_env(source.read_text(encoding="utf-8", errors="replace")))
              for source, destination in files]
    for source, _, values in parsed:
        if EXAMPLE.search(source.name):
            for name, value in values.items():
                synthetic.examples.setdefault(name, value)
    replaced = []
    for source, destination, values in parsed:
        example = bool(EXAMPLE.search(source.name))
        lines = []
        for name, value in values.items():
            if example or synthetic.is_secret(name):
                lines.append(f"{name}={synthetic.scrub(name, value)}")
            elif chosen := synthetic.lookup(name):
                lines.append(f"{name}={chosen}")
        destination.write_text("\n".join(lines) + "\n", encoding="utf-8")
        if example:
            real = destination.with_name(".env")
            if not any(other == real for _, other, _ in parsed):
                shutil.copyfile(destination, real)
        else:
            replaced.append(source.name)
    if replaced:
        gaps.append(f"Values in {', '.join(sorted(set(replaced)))} were replaced with synthetic ones")


# --- compose -------------------------------------------------------------------------------------


@dataclass
class ComposeProject:
    file: Path
    services: dict[str, dict[str, Any]]
    builds: dict[str, tuple[Path, Path]] = field(default_factory=dict)  # service -> (Dockerfile, context)
    ports: dict[str, list[int]] = field(default_factory=dict)           # service -> published container ports


def inside(path: Path, root: Path) -> bool:
    """Whether a path the project chose stays below `root`.

    The spelling is judged first: on Windows, merely resolving //host/share connects to that host and offers it the
    user's credentials.
    """
    if is_remote(str(path)) or not path.is_absolute():
        return False
    spelled, top = (os.path.normcase(os.path.normpath(item)) for item in (path, root))
    if not (spelled == top or spelled.startswith(top.rstrip(os.sep) + os.sep)):
        return False
    return real(path).is_relative_to(real(root))


def _walk(value: Any, change: Callable[[str], str]) -> Any:
    if isinstance(value, str):
        return change(value)
    if isinstance(value, list):
        return [_walk(item, change) for item in value]
    if isinstance(value, dict):
        return {key: _walk(item, change) for key, item in value.items()}
    return value


def _env_paths(entry: Any) -> list[str]:
    items = entry if isinstance(entry, list) else [entry]
    return [str(item.get("path", "")) if isinstance(item, dict) else str(item) for item in items]


BUILD_KEYS = {"context", "dockerfile", "dockerfile_inline", "args", "target"}


def _join(base: Path, value: str) -> Path:
    """base/value, spelled as the project wrote it so that `inside` can judge it before anything is opened."""
    return Path(value) if is_remote(value) else base / value


def _extended(services: dict[str, Any], name: str, gaps: list[str], active: tuple[str, ...] = ()) -> dict[str, Any]:
    """Merge a parent service from the same file. Compose itself would also open parents in other files."""
    child = dict(services[name])
    extends = child.pop("extends", None)
    parent = extends.get("service") if isinstance(extends, dict) else extends
    if not extends:
        return child
    if isinstance(extends, dict) and extends.get("file"):
        gaps.append(f"Compose service {name}: extends from another file was ignored")
        return child
    if parent not in services or parent in active or parent == name:
        raise NotRunnable(f"Compose service {name} extends {parent}, which is missing or circular")
    merged = _extended(services, parent, gaps, (*active, name))
    for key, value in child.items():
        old = merged.get(key)
        if key == "environment":
            merged[key] = _environment(old) | _environment(value)
        elif isinstance(old, dict) and isinstance(value, dict):
            merged[key] = old | value
        elif isinstance(old, list) and isinstance(value, list) and key in {"ports", "expose", "volumes", "env_file"}:
            merged[key] = old + value
        else:
            merged[key] = value
    return merged


def prepare_compose(source: Path, staged: Path, synthetic: Synthetic, gaps: list[str]) -> Path:
    """First pass, before Docker parses the file: nothing in it may make compose read outside the staged copy."""
    try:
        data = yaml.safe_load(source.read_text(encoding="utf-8"))
        services = data["services"]
        if not isinstance(services, dict) or not all(isinstance(item, dict) for item in services.values()):
            raise TypeError("services must be a mapping")
    except (OSError, UnicodeDecodeError, yaml.YAMLError, KeyError, TypeError, RecursionError) as error:
        raise NotRunnable(f"{source.name} could not be parsed: {str(error).splitlines()[0]}") from error
    if data.pop("include", None):
        gaps.append(f"{source.name}: include was ignored")
    # Shrike resolves these itself or refuses them, so compose must not open the files they point to.
    for section in ("secrets", "configs"):
        data.pop(section, None)
    base = source.parent
    for name in list(services):
        services[name] = _extended(services, name, gaps)
    for name in list(services):
        service = services[name]
        if service.get("profiles"):
            gaps.append(f"Compose service {name} needs a profile and was not started")
            del services[name]
            continue
        for key in ("configs", "secrets", "label_file", "provider", "develop"):
            if service.pop(key, None) and key != "develop":
                gaps.append(f"Compose service {name}: {key} was dropped")
        if "env_file" in service:
            # Compose leaves env_file unresolved with --no-interpolate, so the staged copies are merged here.
            merged: dict[str, str | None] = {}
            for item in _env_paths(service.pop("env_file")):
                path = _join(base, synthetic.interpolate(item))
                if inside(path, staged) and path.is_file():
                    merged |= {key: value.replace("$", "$$") for key, value in parse_env(
                        path.read_text(encoding="utf-8", errors="replace")).items()}
                else:
                    gaps.append(f"Compose service {name}: env_file {item} is missing or outside the project")
            service["environment"] = merged | _environment(service.get("environment"))
        build = service.get("build")
        if build:
            spec = build if isinstance(build, dict) else {"context": build}
            context = _join(base, synthetic.interpolate(str(spec.get("context", "."))))
            if not inside(context, staged) or not inside(
                    _join(context, synthetic.interpolate(str(spec.get("dockerfile") or "Dockerfile"))), staged):
                raise NotRunnable(f"Compose service {name} is built from outside the project: "
                                  f"{redact(str(spec.get('context', '.')))}")
            if extra := set(spec) - BUILD_KEYS:  # contexts, secrets and caches that would be read from elsewhere
                gaps.append(f"Compose service {name}: build options {', '.join(sorted(map(str, extra)))} were dropped")
            service["build"] = {key: value for key, value in spec.items() if key in BUILD_KEYS}
        mounts = service.get("volumes") or []
        kept = [item for item in mounts if not is_remote(synthetic.interpolate(
            str(item.get("source", "") if isinstance(item, dict) else item)))]
        if len(kept) < len(mounts):
            gaps.append(f"Compose service {name}: mounts of network paths were dropped")
            service["volumes"] = kept
    prepared = base / ".shrike-compose.yaml"
    prepared.write_text(yaml.safe_dump(_walk(data, synthetic.interpolate), sort_keys=False), encoding="utf-8")
    return prepared


def _environment(value: Any) -> dict[str, str | None]:
    if isinstance(value, dict):
        return {str(k): None if v is None else str(v) for k, v in value.items()}
    pairs = [str(item).partition("=") for item in value or []]
    return {key: text if joined else None for key, joined, text in pairs}


def _port_numbers(entries: Iterable[Any]) -> list[int]:
    found = []
    for entry in entries or []:
        text = str(entry.get("target", "") if isinstance(entry, dict) else entry)
        match = re.search(r"(\d+)(?:/tcp)?$", text)
        if match and 0 < int(match[1]) < 65536:
            found.append(int(match[1]))
    return found


def sanitize_compose(ctx: StepContext, normalized: dict[str, Any], staged: Path, synthetic: Synthetic,
                     gaps: list[str]) -> ComposeProject:
    """Second pass, on compose's own output: keep what is safe, record what is dropped, add the sandbox limits."""
    limits = ctx.config.sandbox
    project = ComposeProject(real(ctx.run_dir) / "provision" / "compose.yaml", {})
    volumes: dict[str, dict[str, Any]] = {}
    raw: dict[str, dict[str, Any]] = normalized.get("services") or {}
    if not raw:
        raise NotRunnable("The compose file defines no service that starts by default")
    # Credentials are collected from every service first, so a password reused elsewhere is recognized.
    environments = {name: _environment(service.get("environment")) for name, service in raw.items()}
    for values in environments.values():
        for key, value in values.items():
            if value:
                synthetic.scrub(key, value.replace("$$", "$"))
    handled = COMPOSE_SERVICE_KEYS | {"build", "ports"}
    for name, service in raw.items():
        dropped = sorted(key for key, value in service.items() if value and (
            key not in handled or key in {"container_name", "labels", "restart", "security_opt"}))
        project.ports[name] = _port_numbers(service.get("ports") or [])
        if project.ports[name]:
            dropped.append("published ports")
        clean = {key: service[key] for key in ("image", "command", "entrypoint", "healthcheck", "working_dir",
                                               "user", "tmpfs", "read_only", "init", "shm_size", "expose",
                                               "hostname") if service.get(key) not in (None, [], {})}
        for key in ("command", "entrypoint", "healthcheck"):
            if key in clean:
                clean[key] = _walk(clean[key], synthetic.scrub_text)
        if extra := set(service.get("cap_add") or []) - SAFE_CAPS:
            dropped.append(f"capabilities {', '.join(sorted(extra))}")
        environment = {}
        for key, value in environments[name].items():
            text = synthetic.lookup(key) if value is None else synthetic.scrub(key, value.replace("$$", "$"))
            environment[key] = text.replace("$", "$$")
        if environment:
            clean["environment"] = environment
        mounts = []
        for mount in service.get("volumes") or []:
            kept = _mount(mount, staged, volumes)
            if kept:
                mounts.append(kept)
            else:
                shown = mount.get("source") if isinstance(mount, dict) else mount
                dropped.append(f"mount {redact(str(shown))}")
        if mounts:
            clean["volumes"] = mounts
        build = service.get("build")
        if build:
            image = f"{ctx.gateway.network}-{slug(name)}"
            clean["image"] = image
            project.builds[name] = _compose_build(name, build, staged, project.file.parent, synthetic, dropped)
        elif not clean.get("image"):
            raise NotRunnable(f"Compose service {name} has neither an image nor a build section")
        clean |= {"cap_drop": ["ALL"], "cap_add": list(CAPS), "security_opt": ["no-new-privileges"],
                  "mem_limit": limits.memory, "pids_limit": limits.pids, "cpus": limits.cpus,
                  "labels": {"shrike": "1"}, "pull_policy": "never", "logging": {"driver": "local"},
                  "networks": {"default": {"aliases": [f"shrike-{slug(name)}"]}}}
        project.services[name] = clean
        if dropped:
            gaps.append(f"Compose service {name}: dropped {', '.join(dropped)}")
    _order(raw, project.services)
    if len({net for service in raw.values() for net in (service.get("networks") or {})}) > 1:
        gaps.append("Compose networks were merged into one isolated network, so segmentation was not tested")
    document = {"services": project.services,
                "networks": {"default": {"name": ctx.gateway.network, "external": True}}}
    if volumes:
        document["volumes"] = volumes
    project.file.parent.mkdir(parents=True, exist_ok=True)
    project.file.write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")
    return project


def _mount(mount: Any, staged: Path, volumes: dict[str, dict[str, Any]]) -> dict[str, Any] | None:
    if not isinstance(mount, dict) or not mount.get("target") or not (str(mount["target"])
                                                                      + str(mount.get("source", ""))).isprintable():
        return None
    kept = {"type": mount.get("type"), "target": mount["target"]}
    if mount.get("read_only"):
        kept["read_only"] = True
    if mount.get("type") == "volume":
        if mount.get("source"):
            kept["source"] = slug(str(mount["source"]))
            volumes[kept["source"]] = {}  # always a new, empty volume, even if the project named an external one
        return kept
    source = Path(str(mount.get("source")))
    if mount.get("type") != "bind" or not inside(source, staged):
        return None
    if not source.exists():
        source.mkdir(parents=True)
    return kept | {"source": str(real(source))}


def _compose_build(name: str, build: Any, staged: Path, output: Path, synthetic: Synthetic,
                   dropped: list[str]) -> tuple[Path, Path]:
    spec = build if isinstance(build, dict) else {"context": build}
    context = Path(str(spec.get("context", staged)))
    if not inside(context, staged) or not context.is_dir():
        raise NotRunnable(f"Compose service {name}: build context is missing or outside the project")
    if inline := spec.get("dockerfile_inline"):
        text = str(inline).replace("$$", "$")
    else:
        dockerfile = _join(context, str(spec.get("dockerfile") or "Dockerfile"))
        if not inside(dockerfile, staged) or not dockerfile.is_file():
            raise NotRunnable(f"Compose service {name}: Dockerfile {spec.get('dockerfile') or 'Dockerfile'} "
                              "does not exist in the project")
        text = dockerfile.read_text(encoding="utf-8", errors="replace")
    if extra := set(spec) - BUILD_KEYS:
        dropped.append(f"build options {', '.join(sorted(extra))}")
    arguments = {key: synthetic.lookup(key) if value is None else synthetic.scrub(key, value.replace("$$", "$"))
                 for key, value in _environment(spec.get("args")).items()}
    text = adapt_dockerfile(text, arguments, spec.get("target"))
    ignore = None if inline else dockerfile.with_name(f"{dockerfile.name}.dockerignore")
    return write_dockerfile(output / f"{slug(name)}.Dockerfile", text, ignore, dropped), real(context)


SYNTAX = re.compile(r"(?i)^\ufeff?\s*(#|//)\s*syntax\s*=.*$")


def write_dockerfile(path: Path, text: str, ignore: Path | None, dropped: list[str]) -> Path:
    """Save the Dockerfile Shrike builds, without a `# syntax=` line.

    That line replaces Docker's own parser with an image the project chooses, which could ignore the private cache
    namespace and hide the base images from the check below.
    """
    lines, header = [], True
    for line in text.lstrip("\ufeff").splitlines():
        header = header and (not line.strip() or line.lstrip().startswith(("#", "//")))
        if header and SYNTAX.match(line):
            dropped.append("the Dockerfile's syntax line")
        else:
            lines.append(line)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    beside = path.with_name(f"{path.name}.dockerignore")  # Docker looks for this name next to the Dockerfile
    beside.unlink(missing_ok=True)
    if ignore and ignore.is_file():
        shutil.copyfile(ignore, beside)
    return path


def base_images(text: str) -> list[str]:
    """Images a Dockerfile takes content from: FROM, COPY --from and RUN --mount=from. ARG defaults are filled in."""
    # Join lines exactly as Docker does, or a FROM could be hidden in what looks like a continuation.
    escape = re.search(r"(?im)\A(?:[ \t]*#.*\n)*?[ \t]*#[ \t]*escape[ \t]*=[ \t]*(\S)", text)
    text = re.sub(r"(?m)^[ \t]*#.*(?:\n|\Z)", "", text)
    text = re.sub(re.escape(escape[1] if escape else "\\") + r"[ \t]*\n", " ", text)
    values: dict[str, str] = {}
    stages: set[str] = set()
    found: list[str] = []
    before_from = True

    def note(reference: str) -> None:
        reference = re.sub(r"\$\{(\w+)(?::?-([^}]*))?\}|\$(\w+)", lambda m: values.get(m[1] or m[3], m[2] or m[0]),
                           reference.strip("\"'"))
        if reference.lower() not in stages | {"scratch"} and not reference.isdigit() and reference not in found:
            found.append(reference)

    for line in text.splitlines():
        if argument := re.match(r"(?i)\s*ARG\s+(\w+)=(\S*)", line):
            if before_from:
                values[argument[1]] = argument[2].strip("\"'")
        elif start := re.match(r"(?i)\s*FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?", line):
            before_from = False
            note(start[1])
            if start[2]:
                stages.add(start[2].lower())
        else:
            for reference in re.findall(r"(?i)^\s*(?:ONBUILD\s+)?(?:COPY|ADD)\s.*?--from=(\S+)", line):
                note(reference)
            for options in re.findall(r"--mount=(\S+)", line):
                for reference in re.findall(r"(?:^|,)from=([^,]+)", options):
                    note(reference)
    return found


def adapt_dockerfile(text: str, arguments: dict[str, str], stage_name: str | None) -> str:
    """Express build arguments and a target stage in the Dockerfile itself; the gateway accepts neither flag."""
    lines, found = [], False
    for line in text.splitlines():
        start = re.match(r"(?i)\s*FROM\s+.*?(?:\s+AS\s+(\S+))?\s*$", line)
        if start and found:
            break
        found = found or bool(start and stage_name and (start[1] or "").lower() == stage_name.lower())
        argument = re.match(r"(?i)\s*ARG\s+([A-Za-z_]\w*)", line)
        if argument and argument[1] in arguments:
            escaped = arguments[argument[1]].replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$")
            line = f'ARG {argument[1]}="{escaped}"'
        lines.append(line)
    if stage_name and not found:
        raise NotRunnable(f"Dockerfile has no build stage named {stage_name}")
    return "\n".join(lines) + "\n"


def _order(raw: dict[str, dict[str, Any]], services: dict[str, dict[str, Any]]) -> None:
    """Keep declared dependencies, and make everything else wait until the databases are healthy."""
    stores = [name for name, service in services.items()
              if name in raw and not raw[name].get("build") and DATASTORE.search(str(service.get("image")))]
    for name in stores:
        if "healthcheck" not in services[name]:
            command = next((c for pattern, c in HEALTHCHECKS if re.search(pattern, services[name]["image"])), None)
            if command:
                services[name]["healthcheck"] = {"test": ["CMD-SHELL", command], "interval": "2s", "timeout": "5s",
                                                 "retries": 60}
    for name, service in services.items():
        declared = raw[name].get("depends_on") or {}
        if isinstance(declared, list):
            declared = {item: {"condition": "service_started"} for item in declared}
        wanted = {item: {"condition": (detail or {}).get("condition", "service_started")}
                  for item, detail in declared.items() if item in services}
        if name not in stores:
            for store in stores:
                healthy = "healthcheck" in services[store] and not services[store]["healthcheck"].get("disable")
                wanted[store] = {"condition": "service_healthy" if healthy else "service_started"}
        if wanted:
            service["depends_on"] = wanted


def without_default_port(url: str) -> str:
    """Browsers and ZAP leave :80 and :443 out, so results can be matched only if Shrike does as well."""
    return re.sub(r"^(http://[^/]+):80(?=/|$)|^(https://[^/]+):443(?=/|$)", lambda m: m[1] or m[2], url)


# --- what dynamic steps test ---------------------------------------------------------------------


@dataclass(frozen=True)
class Target:
    base_url: str     # as a sidecar reaches it: scheme://host:port, without a path
    start_url: str    # base_url plus the path the user gave
    shown_url: str    # the origin as the user knows it
    host_header: str
    external: bool

    @property
    def user_url(self) -> str:
        """The start page as the user would type it."""
        return self.shown_url + self.start_url.removeprefix(self.base_url)

    @property
    def via(self) -> str:
        """host:port to connect to for `user_url`, which a sidecar cannot reach by name if it is a loopback address."""
        parts = urlsplit(self.base_url)
        return parts.netloc if parts.port else f"{parts.netloc}:{443 if parts.scheme == 'https' else 80}"

    @property
    def placement(self) -> dict[str, Any]:
        """Arguments for Sandbox.run. The label is what makes the gateway ask before touching the target."""
        return {"network": "bridge", "labels": ("shrike.egress=target",)} if self.external else {"network": "app"}


def find_target(ctx: StepContext) -> Target | StepResult:
    """The application a dynamic step may test, or the result to return when there is none."""
    url = ctx.options.get("target_url")
    if not url:
        app = ctx.app()
        if app is None or not app.base_url:
            return StepResult(status=StepStatus.SKIPPED, summary="No running application to test",
                              reason="env.provision did not start the application; see its result")
        base = without_default_port(app.base_url.rstrip("/"))
        return Target(base, f"{base}/", base, urlsplit(base).netloc, False)
    try:
        parts = urlsplit(str(url))
        port = parts.port
    except ValueError:
        parts, port = urlsplit(""), None
    if parts.scheme not in {"http", "https"} or not parts.hostname or parts.username or parts.password:
        return StepResult(status=StepStatus.BLOCKED, summary="Target URL is not usable",
                          reason="target_url must be an http(s) URL with a host and without credentials")
    host = parts.hostname
    if host == "localhost" or host.startswith("127.") or host in {"::1", "0.0.0.0"}:
        host = "host.docker.internal"  # loopback inside a sidecar is the sidecar itself
    netloc = (f"[{host}]" if ":" in host else host) + (f":{port}" if port else "")
    base = without_default_port(f"{parts.scheme}://{netloc}")
    shown = without_default_port(f"{parts.scheme}://{parts.netloc}")
    return Target(base, base + (parts.path or "/"), shown, urlsplit(shown).netloc, True)


def tool_image(ctx: StepContext, sandbox: Sandbox, image: str) -> StepResult | None:
    """Make sure a Shrike image is present. In offline mode a missing one blocks the step."""
    if ctx.config.scan.offline and sandbox.docker(["image", "inspect", "--format", "{{.Id}}", image],
                                                  f"Look for image {image}").exit_code:
        return StepResult(status=StepStatus.BLOCKED, summary="A required container image is missing",
                          reason=f"scan.offline is set and {image} is not on this machine; run docker pull {image}")
    if not ctx.config.scan.offline:
        sandbox.ensure_image(image)
    return None


def output_dir(ctx: StepContext, name: str) -> Path:
    """An empty directory a container may write to. It is open because the container's user id is not ours."""
    path = real(ctx.run_dir) / "sidecar" / name
    discard(path)
    path.mkdir(parents=True)
    path.chmod(0o777)
    return path


# --- test account --------------------------------------------------------------------------------

LOGIN_HELP = ("The application has a login, but no test account is configured, so pages behind it were not tested. "
              "Set test_account in your own configuration ($SHRIKE_HOME/shrike.yaml or --config)")


@dataclass
class Login:
    """A test account on its way to one sidecar. `problem` says why a configured account cannot be used."""

    folder: Path | None = None
    problem: str = ""
    secrets: list[str] = field(default_factory=list, repr=False)

    @property
    def mounts(self) -> list[tuple[Path, str, bool]]:
        return [(self.folder, "/login", False)] if self.folder else []

    def clean(self, value: Any) -> Any:
        """Mask the password in anything that came back, however the application spelled it."""
        return mask(value, self.secrets)

    def clean_logs(self, outcome: ToolOutcome) -> None:
        for name in (outcome.stdout_path, outcome.stderr_path) if self.secrets else ():
            path = Path(name)
            text = path.read_bytes().decode("utf-8", "replace")
            if (cleaned := self.clean(text)) != text:
                path.write_text(cleaned, encoding="utf-8", newline="")

    def case(self, case_id: str, seen: dict[str, Any] | None) -> tuple[TestCase, str]:
        """The login as a test case, and the coverage gap to report when it did not work."""
        seen = seen or {}
        problem = self.problem or ("" if seen.get("ok") else seen.get("detail") or "The login was not tried")
        # Only a login that was attempted can fail. Otherwise permission, configuration or a usable form is missing.
        status = CaseStatus.PASSED if not problem else (
            CaseStatus.FAILED if not self.problem and seen.get("found") else CaseStatus.BLOCKED)
        case = TestCase(case_id=case_id, title="Sign in with the test account", category="authentication",
                        status=status, detail=redact(problem or str(seen["detail"]))[:500])
        return case, redact(f"Tested without signing in: {problem}") if problem else ""


@contextmanager
def account_for(ctx: StepContext, agent: str, name: str, target: Target) -> Iterator[Login | None]:
    """Hand the configured account to a sidecar through a file that is gone when the step ends, however it ends.

    Yields None when no account is configured. The user approves the use of the account on this target first.
    """
    account = ctx.config.test_account
    if account is None:
        yield None
        return
    denied = ""
    try:
        ctx.gateway.confirm(agent, Action.PROVIDE_CREDENTIALS,
                            f"Sign in to {target.shown_url} as test account {account.username!r}")
    except Denied as error:  # the rest of the step is still worth running, and says that it was not signed in
        denied = str(error)
    if denied:
        yield Login(problem=f"the test account may not be used: {denied}")
        return
    password, reason = None, f"{account.password} has no value"
    try:
        password = resolve(account.password)
    except ConfigError as error:
        reason = str(error)
    if not password:
        yield Login(problem=f"the test account's password is not available: {reason}")
        return
    parent = real(ctx.run_dir) / "login"
    folder = parent / name
    file = folder / "account.json"
    try:
        parent.mkdir(exist_ok=True)
        parent.chmod(0o700)  # keeps other users of this machine out; the container sees only the open folder in it
        discard(folder)
        folder.mkdir()
        folder.chmod(0o777)
        file.write_text(json.dumps(account.model_dump() | {"password": password}), encoding="utf-8")
        yield Login(folder, "", disguises(password) + disguises(f"{account.username}:{password}"))
    finally:
        file.unlink(missing_ok=True)
        discard(folder)


def run_probe(ctx: StepContext, agent: str, name: str, mode: str, spec: dict[str, Any], purpose: str,
              target: Target | None = None, timeout_s: int = 600,
              login: Login | None = None) -> dict[str, Any] | StepResult:
    """Run sidecar/probe.py next to the target and return what it observed."""
    sandbox = Sandbox(ctx.gateway, agent)
    if blocked := tool_image(ctx, sandbox, PROBE_IMAGE):
        return blocked
    folder = output_dir(ctx, name)
    (folder / "input.json").write_text(json.dumps(spec), encoding="utf-8")
    command = ["python", "-B", "/shrike/probe.py", mode, "--input", "/work/input.json"]
    placement: dict[str, Any] = {"network": "app"}
    if target:
        # On the command line, not only in the input file: approvals cover the arguments.
        command += ["--base", target.base_url, "--host", target.host_header]
        placement = target.placement
    if login and login.folder:
        command += ["--account", "/login/account.json"]
    outcome = sandbox.run(
        name, PROBE_IMAGE, command, purpose, timeout_s=timeout_s, read_only=True, user="65534:65534",
        mounts=[(CORE / "sidecar" / "probe.py", "/shrike/probe.py", True),
                (CORE / "redaction.py", "/shrike/redaction.py", True), (folder, "/work", True), *(login.mounts if login else [])], **placement)
    if login:
        login.clean_logs(outcome)
    if outcome.timed_out:
        return StepResult(status=StepStatus.ERROR, summary="Probe timed out", reason=f"No result in {timeout_s} s")
    try:
        result: dict[str, Any] = json.loads(Path(outcome.stdout_path).read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        return StepResult(status=StepStatus.ERROR, summary="Probe failed",
                          reason=f"exit {outcome.exit_code}: {redact(tail(outcome.stderr_path, 800)).strip()}")
    if login:
        result = login.clean(result)
    if target and not result.get("reachable"):
        return unreachable(target, str(result.get("error", "")))
    return result


def unreachable(target: Target, error: str) -> StepResult:
    if not target.external:
        return StepResult(status=StepStatus.ERROR, summary="The application stopped answering",
                          reason=f"{target.shown_url} did not respond: {error}")
    hint = ""
    if "host.docker.internal" in target.base_url:
        hint = (". The server must listen on more than 127.0.0.1 unless Docker Desktop is used, and Docker Engine "
                "on Linux does not define host.docker.internal")
    return StepResult(status=StepStatus.BLOCKED, summary="The target URL is not reachable from the sandbox",
                      reason=f"{target.shown_url}: {error}{hint}")


def remove_images(ctx: StepContext, sandbox: Sandbox) -> list[str]:
    """Delete the images env.provision built for this scan. Call it after sandbox.cleanup, which removes only
    containers: Docker keeps an image that a container still uses. Returns the images that were removed."""
    record = ctx.run_dir / "provision" / "images.json"
    images: list[str] = json.loads(record.read_text(encoding="utf-8")) if record.is_file() else []
    if not images:
        return []
    outcome = sandbox.docker(["image", "rm", "--force", *images], "Remove images built for this scan", 300)
    if outcome.exit_code:
        return []  # the record stays, so env.cleanup can tell the user what is left
    record.unlink()
    return images
