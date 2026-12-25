"""Build and start the target on an internal network, then record how other steps can reach it.

Building runs commands written by the project with network access, so it always needs approval. Running does
not: the containers can reach each other and nothing else.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from shrike import target, toolspecs
from shrike.context import StepContext
from shrike.contracts import AppRuntime, Manifest, StepResult, StepStatus
from shrike.gateway import ApprovalRequired
from shrike.paths import real
from shrike.redaction import redact
from shrike.sandbox import Sandbox, SandboxError, cleanup, tail
from shrike_web import app_settings
from shrike_web import provisioning as p

SERVER_TYPES = {"web", "api", "graphql", "service", "microservices"}
DB_PASSWORD = "SHRIKE_DB_PASSWORD"
COMMON_PORTS = [8000, 8080, 3000, 5000, 80, 5173, 4200, 8501, 7860, 4000, 9000]
READY_SECONDS = 120
LOG_BYTES = 1024 * 1024
GENERATED = "generated.Dockerfile"
SLICE_SECONDS = 15  # between slices the container state is checked, so a crash is reported at once


@dataclass
class Running:
    """What was started, whichever way it was started."""

    containers: list[str]
    urls: list[str]               # candidates, best first
    owners: dict[str, str]        # url -> container that serves it
    images: dict[str, str] = field(default_factory=dict)  # container -> image
    essential: list[str] = field(default_factory=list)    # if one of these exits, stop waiting


@dataclass
class Backing:
    """A database Shrike starts itself when the project has no compose file."""

    kind: str
    image: str
    port: int
    command_env: dict[str, str]
    url: str
    names: str  # variables that receive the URL


def run(ctx: StepContext) -> StepResult:
    for stale in ("state/app_runtime.json", "provision/used.json"):  # left by an earlier attempt
        (ctx.run_dir / stale).unlink(missing_ok=True)
    if ctx.options.get("target_url"):
        return StepResult(status=StepStatus.SKIPPED, summary="Testing a URL supplied by the user",
                          reason="target_url was given, so nothing needs to be built or started")
    manifest = ctx.manifest()
    gaps: list[str] = []
    if not _candidates(ctx, manifest):
        return StepResult(status=StepStatus.SKIPPED, summary="No server to start",
                          reason="No web application, API or service was found; libraries and CLIs do not need one")
    sandbox = Sandbox(ctx.gateway, "environment")
    sandbox.check()
    synthetic = p.Synthetic(ctx.scan_id)
    try:
        if ctx.config.scan.offline:
            raise p.NotRunnable("scan.offline is set, but building the application needs the network")
        staged = p.stage(ctx, synthetic, gaps)
        running = _start(ctx, sandbox, manifest, staged, synthetic, gaps)
        ready = _wait(ctx, sandbox, running, manifest)
    except (p.NotRunnable, SandboxError) as error:
        logs = _logs(ctx, sandbox)
        missing = _missing(ctx, logs, synthetic)
        try:
            app_settings.ask(ctx, missing, synthetic)
        except ApprovalRequired:
            cleanup(ctx.gateway, _containers(sandbox))  # an answer can take days
            raise
        reason = redact(str(error))
        if missing:
            reason = f"{reason.rstrip('. ')}. {app_settings.needs(missing)}"
        return StepResult(status=StepStatus.BLOCKED, summary="The application could not be started",
                          reason=reason, coverage_gaps=gaps, artifacts=logs)
    if isinstance(ready, StepResult):
        return ready.model_copy(update={"coverage_gaps": gaps})
    owner, base_url = running.owners[ready["url"]], target.without_default_port(ready["url"])
    others = [url for url in running.urls if running.owners[url] != owner]
    if others and running.essential:
        gaps.append(f"Dynamic steps test {base_url} only; also published: {', '.join(dict.fromkeys(others))}")
    gaps += app_settings.guessed(synthetic)
    ctx.save("app_runtime", AppRuntime(network=ctx.gateway.network, containers=running.containers,
                                       base_url=base_url, image=running.images.get(owner),
                                       health_path=ready.get("health"), html=ready.get("html")))
    return StepResult(status=StepStatus.COMPLETED, coverage_gaps=gaps, artifacts=_logs(ctx, sandbox),
                      summary=f"Started {len(running.containers)} containers; the application answers at "
                              f"{base_url} (HTTP {ready['status']})",
                      metrics={"containers": running.containers, "base_url": base_url,
                               "images_built": _built(ctx)})


# --- choosing how to start -----------------------------------------------------------------------


def _candidates(ctx: StepContext, manifest: Manifest) -> bool:
    """Whether there is anything that looks like a server. A CLI with a Dockerfile is not one."""
    if SERVER_TYPES & set(manifest.app_types) or manifest.endpoints:
        return True
    if any((ctx.target / name).is_file() for name in manifest.compose_files):
        return True
    return any(re.search(r"(?im)^\s*EXPOSE\s+\S", _read(ctx.target / name)) for name in manifest.dockerfiles)


def _read(path: Path) -> str:
    if not path.is_file() or path.stat().st_size > 1_000_000:
        return ""
    return path.read_text(encoding="utf-8", errors="replace")


def _start(ctx: StepContext, sandbox: Sandbox, manifest: Manifest, staged: Path, synthetic: p.Synthetic,
           gaps: list[str]) -> Running:
    compose = [name for name in manifest.compose_files if (staged / name).is_file()
               and not re.search(r"(?i)(override|prod|test|ci)[^/]*\.ya?ml$", name)]
    compose.sort(key=lambda name: (name.count("/"), "dev" in name, len(name), name))
    if compose:
        if len(compose) > 1:
            gaps.append(f"Used {compose[0]}; other compose files were ignored: {', '.join(compose[1:])}")
        try:
            return _start_compose(ctx, sandbox, staged / compose[0], staged, synthetic, gaps)
        except NoWebService:
            gaps.append(f"{compose[0]} defines no service that could be the application, so it was not used")
        except p.NotRunnable as error:
            if not manifest.dockerfiles:
                raise
            gaps.append(f"{compose[0]} was not usable ({redact(str(error))}); trying the Dockerfile")
    dockerfile, context = _dockerfile(ctx, manifest, staged, gaps)
    return _start_dockerfile(ctx, sandbox, manifest, dockerfile, context, synthetic, gaps)


class NoWebService(p.NotRunnable):
    pass


def _in_turn(requests: list[Callable[[], None]]) -> None:
    """Run each request, but let every one of them ask for approval first, so the user answers once."""
    waiting: ApprovalRequired | None = None
    for request in requests:
        try:
            request()
        except ApprovalRequired as error:
            waiting = waiting or error
    if waiting:
        raise waiting


def _build(ctx: StepContext, sandbox: Sandbox, image: str, dockerfile: Path, context: Path) -> None:
    bases = p.base_images(dockerfile.read_text(encoding="utf-8"))
    for base in bases:
        name = base.rsplit("/", 1)[-1]
        if name.startswith("shrike-") and not name.startswith(f"{ctx.gateway.network}-"):
            raise p.NotRunnable(f"The Dockerfile uses {base}, an image that belongs to another Shrike scan")
    # Docker prefers an image that is already here, even a private one the project should not see. Shrike cannot tell
    # those from public ones, so the person who approves the build is told.
    shown = [base + (" (already on this computer)" if not sandbox.docker(
        ["image", "inspect", "--format", "{{.Id}}", base], f"Look for image {base}").exit_code else "")
        for base in bases]
    outcome = sandbox.build(
        image, context, "Build the application image. This runs the project's own build commands with internet access. "
        f"It takes content from these images: {', '.join(shown) or 'none'}", dockerfile=dockerfile)
    if outcome.timed_out:
        raise p.NotRunnable(f"Building {image} took longer than 30 minutes")
    if outcome.exit_code:
        log = redact(tail(outcome.stderr_path, 60_000))
        ctx.evidence("container_log", "Image build log", f"{image}-build.log", log)
        raise p.NotRunnable(f"docker build failed: {_build_error(log)}")
    record = ctx.run_dir / "provision" / "images.json"
    record.parent.mkdir(parents=True, exist_ok=True)
    record.write_text(json.dumps(sorted({*_built(ctx), image})), encoding="utf-8")


def _built(ctx: StepContext) -> list[str]:
    record = ctx.run_dir / "provision" / "images.json"
    return json.loads(record.read_text(encoding="utf-8")) if record.is_file() else []


def _missing(ctx: StepContext, logs: list[str], synthetic: p.Synthetic) -> list[str]:
    """Settings the containers' logs ask for."""
    text = "\n".join((ctx.run_dir / name).read_text(encoding="utf-8", errors="replace") for name in logs)
    known = {item.name for item in ctx.manifest().env_vars} | synthetic.withheld | synthetic.made_up
    return app_settings.named_in(text, known)


def _build_error(log: str) -> str:
    if match := re.search(r'"?/?(\S*\.env\S*?|\S+\.(?:pem|key))"?: not found', log):
        return f"it copies {match[1].strip(chr(34))}, which Shrike does not hand to containers"
    lines = [re.sub(r"^#\d+\s+([\d.]+\s+)?", "", line).strip() for line in log.splitlines()]
    errors = [line for line in lines if re.search(r"(?i)\berror\b|not found|failed", line)
              and "failed to solve" not in line]
    return " | ".join(errors[:3])[:600] or " | ".join([line for line in lines if line][-3:])[:600]


def _image_config(sandbox: Sandbox, image: str) -> dict[str, Any]:
    outcome = sandbox.docker(["image", "inspect", "--format", "{{json .Config}}", image],
                             "Read the ports the image declares")
    try:
        return json.loads(Path(outcome.stdout_path).read_text(encoding="utf-8")) or {}
    except json.JSONDecodeError:
        return {}


def _exposed(config: dict[str, Any]) -> list[int]:
    ports = [int(item.partition("/")[0]) for item in config.get("ExposedPorts") or {} if not item.endswith("/udp")]
    # 443 and similar would need TLS certificates that the sandbox does not have, so they come last.
    return sorted(ports, key=lambda port: (port in {443, 8443}, port))


# --- compose -------------------------------------------------------------------------------------


def _start_compose(ctx: StepContext, sandbox: Sandbox, source: Path, staged: Path, synthetic: p.Synthetic,
                   gaps: list[str]) -> Running:
    project_name = f"{ctx.gateway.network}-app"
    prepared = p.prepare_compose(source, staged, synthetic, gaps)
    outcome = sandbox.docker(["compose", "-f", str(prepared), "-p", project_name, "config", "--format", "json",
                              "--no-interpolate"], "Read the project's compose file")
    if outcome.exit_code:
        raise p.NotRunnable(f"{source.name} is not valid: {redact(tail(outcome.stderr_path, 500)).strip()}")
    normalized = json.loads(Path(outcome.stdout_path).read_text(encoding="utf-8"))
    project = p.sanitize_compose(ctx, normalized, staged, synthetic, gaps)
    web = [name for name, service in project.services.items()
           if (name in project.builds or not p.DATASTORE.search(str(service.get("image"))))
           and not p.TOOLING.search(f"{name} {service.get('image')}")]
    if not web:
        raise NoWebService("The compose file only defines supporting services")

    requests: list[Callable[[], None]] = []
    for name, service in project.services.items():
        image = str(service["image"])
        if name in project.builds:
            dockerfile, context = project.builds[name]
            requests.append(lambda i=image, d=dockerfile, c=context: _build(ctx, sandbox, i, d, c))  # type: ignore[misc]
        else:
            requests.append(lambda i=image: sandbox.ensure_image(i))  # type: ignore[misc]
    declared = {key for service in project.services.values() for key in service.get("environment") or {}}
    values: dict[str, str] = {}
    requests.append(lambda: values.update(app_settings.supplied(
        ctx, declared | synthetic.made_up | synthetic.withheld, gaps)))
    _in_turn(requests)
    synthetic.made_up -= set(values)
    synthetic.withheld -= set(values)
    p.record_images(ctx, [p.UsedImage(
        name, str(service["image"]), built=name in project.builds,
        bases=p.base_images(_read(project.builds[name][0])) if name in project.builds else [])
        for name, service in project.services.items()])

    def score(name: str) -> tuple[bool, bool, bool, str]:
        front = re.search(r"(?i)web|front|ui|nginx|proxy|gateway|caddy|traefik|app", name)
        return (not project.ports[name], name not in project.builds and not front, not front, name)

    urls, owners, images = [], {}, {}
    for name in sorted(web, key=score):
        service = project.services[name]
        container = f"{project_name}-{name}-1"
        images[container] = str(service["image"])
        ports = [*project.ports[name], *p._port_numbers(service.get("expose") or []),
                 *_exposed(_image_config(sandbox, str(service["image"])))]
        for port in dict.fromkeys(ports or COMMON_PORTS):
            url = f"http://shrike-{target.slug(name)}:{port}"
            urls.append(url)
            owners[url] = container

    file = str(project.file)
    sandbox.ensure_network()
    sandbox.docker(["compose", "-f", file, "-p", project_name, "down", "--volumes", "--remove-orphans"],
                   "Remove what an earlier attempt started")
    with_values = p.with_supplied(project, values, synthetic) if values else None
    synthetic.made_up -= set(values)  # looking a value up counts as making it up
    try:
        outcome = sandbox.docker(["compose", "-f", str(with_values or file), "-p", project_name, "up", "--detach",
                                  "--pull", "never", "--no-build"], "Start the application and its databases", 900)
    finally:
        if with_values:
            with_values.unlink(missing_ok=True)
    if outcome.exit_code or outcome.timed_out:
        raise p.NotRunnable("Services did not start: " + _diagnose(ctx, sandbox)
                            + redact(tail(outcome.stderr_path, 600)).strip())
    return Running(_containers(sandbox), urls, owners, images, [owners[urls[0]]])


# --- Dockerfile ----------------------------------------------------------------------------------


def _dockerfile(ctx: StepContext, manifest: Manifest, staged: Path, gaps: list[str]) -> tuple[Path, Path]:
    files = sorted((name for name in manifest.dockerfiles if (staged / name).is_file()),
                   key=lambda name: (name.count("/"), not name.endswith("Dockerfile"), len(name), name))
    if files:
        if len(files) > 1:
            gaps.append(f"Used {files[0]}; other Dockerfiles were not built: {', '.join(files[1:10])}")
        path = staged / files[0]
        nested = path.parent.name in {"docker", ".docker", "build", "deploy", "deployment", "ops"}
        dropped: list[str] = []
        copy = p.write_dockerfile(real(ctx.run_dir) / "provision" / "app.Dockerfile", _read(path),
                                  path.with_name(f"{path.name}.dockerignore"), dropped)
        gaps += [f"{files[0]}: dropped {item}" for item in dropped]
        return copy, staged if nested else path.parent
    text, context = _generate(staged, manifest)
    path = real(ctx.run_dir) / "provision" / GENERATED
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    gaps.append("The project has no Dockerfile, so Shrike generated one; the result may differ from production")
    return path, context


def _generate(staged: Path, manifest: Manifest) -> tuple[str, Path]:
    markers = ("manage.py", "requirements.txt", "pyproject.toml", "package.json", "index.html", "app.py", "main.py",
               "server.py")
    folders = [staged, *sorted(path for path in staged.iterdir() if path.is_dir())]
    for folder in folders:
        if any((folder / marker).is_file() for marker in markers):
            text = _python(folder) or _node(folder) or _static(folder)
            if text:
                return text, folder
    raise p.NotRunnable("There is no Dockerfile or compose file, and no start command could be worked out. "
                        "Add a Dockerfile that starts the application")


def _python(folder: Path) -> str | None:
    install = ""
    if (folder / "requirements.txt").is_file():
        install = "RUN pip install --no-cache-dir -r requirements.txt\n"
    elif (folder / "pyproject.toml").is_file():
        install = "RUN pip install --no-cache-dir .\n"
    command, extra = None, ""
    if (folder / "manage.py").is_file():
        command = ["sh", "-c", "python manage.py migrate --noinput; exec python manage.py runserver 0.0.0.0:8000"]
    else:
        sources = [path for path in sorted(folder.glob("*.py")) + sorted(folder.glob("*/*.py"))
                   if "test" not in path.name][:300]
        for path in sources:
            text = _read(path)
            module = ".".join(path.relative_to(folder).with_suffix("").parts).removesuffix(".__init__")
            if found := re.search(r"(?m)^(\w+)\s*(?::[^=\n]+)?=\s*(?:\w+\.)?(FastAPI|Starlette|Quart)\(", text):
                extra = "RUN pip install --no-cache-dir uvicorn\n"
                command = ["python", "-m", "uvicorn", f"{module}:{found[1]}", "--host", "0.0.0.0", "--port", "8000"]
            elif re.search(r"(?m)^\w+\s*=\s*(?:\w+\.)?Flask\(|^def (?:create|make)_app\(", text):
                command = ["python", "-m", "flask", "--app", module, "run", "--host", "0.0.0.0", "--port", "8000"]
            elif re.search(r"\b(HTTPServer|make_server|TCPServer)\(", text) and "__main__" in text:
                command = ["python", path.relative_to(folder).as_posix()]
            if command:
                break
    if not command:
        return None
    return (f"FROM {target.PROBE_IMAGE}\nWORKDIR /app\nENV PYTHONUNBUFFERED=1\nCOPY . .\n{install}{extra}"
            "RUN useradd --create-home app && chown -R app /app\nUSER app\nEXPOSE 8000\n"
            f"CMD {json.dumps(command)}\n")


def _node(folder: Path) -> str | None:
    try:
        package = json.loads(_read(folder / "package.json") or "{}")
        scripts = package.get("scripts") or {}
        packages = {**(package.get("dependencies") or {}), **(package.get("devDependencies") or {})}
    except (json.JSONDecodeError, AttributeError, TypeError):
        return None
    if "start" in scripts:
        command = ["npm", "start"]
    elif "vite" in packages and "dev" in scripts:
        command = ["npm", "run", "dev", "--", "--host", "0.0.0.0", "--port", "3000"]
    elif "dev" in scripts:
        command = ["npm", "run", "dev"]
    elif isinstance(package.get("main"), str) and (folder / package["main"]).is_file():
        command = ["node", package["main"]]
    else:
        return None
    install = "npm ci" if (folder / "package-lock.json").is_file() else "npm install"
    build = "RUN npm run build\n" if "build" in scripts and command == ["npm", "start"] else ""
    return (f"FROM {toolspecs.NODE_IMAGE}\nWORKDIR /app\nCOPY . .\nRUN {install}\n{build}ENV HOST=0.0.0.0 PORT=3000\n"
            f"RUN chown -R node /app\nUSER node\nEXPOSE 3000\nCMD {json.dumps(command)}\n")


def _static(folder: Path) -> str | None:
    if not (folder / "index.html").is_file():
        return None
    return (f"FROM {target.PROBE_IMAGE}\nWORKDIR /site\nCOPY . .\nUSER nobody\nEXPOSE 8000\n"
            'CMD ["python", "-m", "http.server", "8000"]\n')


def _backing(manifest: Manifest, synthetic: p.Synthetic) -> list[Backing]:
    password = synthetic.secret(DB_PASSWORD)
    options = [
        Backing("postgres", "postgres:17-alpine", 5432,
                {"POSTGRES_USER": "shrike", "POSTGRES_PASSWORD": password, "POSTGRES_DB": "shrike"},
                f"postgresql://shrike:{password}@shrike-postgres:5432/shrike", r"POSTGRES|PG|DATABASE|DB|SQLALCHEMY"),
        Backing("mysql", "mysql:8.4", 3306,
                {"MYSQL_USER": "shrike", "MYSQL_PASSWORD": password, "MYSQL_DATABASE": "shrike",
                 "MYSQL_RANDOM_ROOT_PASSWORD": "yes"},
                f"mysql://shrike:{password}@shrike-mysql:3306/shrike", r"MYSQL|MARIADB|DATABASE|DB|SQLALCHEMY"),
        Backing("mongo", "mongo:8.0", 27017, {}, "mongodb://shrike-mongo:27017/shrike", r"MONGO(DB)?|DATABASE|DB"),
        Backing("redis", "redis:7-alpine", 6379, {}, "redis://shrike-redis:6379/0", r"REDIS|CELERY|BROKER|CACHE"),
    ]
    stores = " ".join(item.name.lower() for item in manifest.data_stores)
    return [item for item in options if item.kind in stores or (item.kind == "mysql" and "mariadb" in stores)]


def _connect(name: str, backing: list[Backing], synthetic: p.Synthetic) -> str | None:
    """The value of a connection variable such as DATABASE_URL or DB_HOST, if a started database answers it."""
    for store in backing:
        if not re.match(rf"(?i)({store.names})", name):
            continue
        if re.search(r"(?i)(_URL|_URI|_DSN)$", name):
            scheme = synthetic.examples.get(name, "").partition("://")[0]
            # Keep a driver suffix such as postgresql+asyncpg, which the application's library needs.
            return re.sub(r"^\w+", scheme, store.url, count=1) if "+" in scheme else store.url
        user, password = ("shrike", synthetic.secret(DB_PASSWORD)) if store.command_env else (None, None)
        for pattern, value in ((r"HOST(NAME)?$", f"shrike-{store.kind}"), (r"PORT$", str(store.port)),
                               (r"USER(NAME)?$", user), (r"PASS(WORD)?$", password),
                               (r"(NAME|DB|DATABASE)$", "shrike")):
            if value and re.search(pattern, name, re.IGNORECASE):
                return value
    return None


def _start_dockerfile(ctx: StepContext, sandbox: Sandbox, manifest: Manifest, dockerfile: Path, context: Path,
                      synthetic: p.Synthetic, gaps: list[str]) -> Running:
    image = sandbox.name("app")
    names = {item.name for item in manifest.env_vars} | set(synthetic.examples)
    backing = [store for store in _backing(manifest, synthetic)
               if any(_connect(name, [store], synthetic) for name in names)]
    if missing := {item.name for item in manifest.data_stores if p.DATASTORE.search(item.name)
                   and not any(store.kind in item.name.lower() for store in backing)}:
        gaps.append(f"Data stores that were not started: {', '.join(sorted(missing))}")
    values: dict[str, str] = {}
    _in_turn([lambda: _build(ctx, sandbox, image, dockerfile, context),
              *[(lambda i=store.image: sandbox.ensure_image(i)) for store in backing],  # type: ignore[misc]
              lambda: values.update(app_settings.supplied(ctx, names | synthetic.made_up, gaps))])
    p.record_images(ctx, [
        p.UsedImage("app", image, dockerfile.name == GENERATED, True, p.base_images(_read(dockerfile))),
        *[p.UsedImage(store.kind, store.image, by_shrike=True) for store in backing]])

    config = _image_config(sandbox, image)
    preset = dict(item.partition("=")[::2] for item in config.get("Env") or [])
    environment: dict[str, str] = {}
    for name in sorted(names):
        value = _connect(name, backing, synthetic)
        if value is None and name in preset and not synthetic.is_secret(name):
            continue
        if value is None and name.upper() in {"HOST", "BIND", "BIND_HOST", "LISTEN_HOST"}:
            value = "0.0.0.0"
        value = synthetic.lookup(name) if value is None else value
        if value:
            environment[name] = value
    environment |= values
    connected = {name for name in names if _connect(name, backing, synthetic)}
    synthetic.made_up -= {DB_PASSWORD, *connected, *values}
    synthetic.withheld -= set(values)
    ports = _exposed(config)
    chosen = preset.get("PORT") or environment.get("PORT") or (str(ports[0]) if ports else "8000")
    if "PORT" not in preset:
        environment["PORT"] = chosen
    synthetic.withheld -= {"PORT", *preset}

    sandbox.ensure_network()
    images = {}
    for store in backing:  # databases first, and ready before the application starts
        images[sandbox.name(store.kind)] = store.image
        outcome = sandbox.run(store.kind, store.image, [], f"Start {store.kind}", network="app", detach=True,
                              env=store.command_env, alias=f"shrike-{store.kind}", cap_add=p.CAPS)
        if outcome.exit_code:
            raise p.NotRunnable(f"{store.kind} did not start: {redact(tail(outcome.stderr_path, 400)).strip()}")
    if backing:
        found = target.run_probe(ctx, "environment", "wait-stores", "wait", {
            "seconds": 90, "tcp": [[f"shrike-{store.kind}", store.port] for store in backing]},
            "Wait for the databases")
        if isinstance(found, StepResult) or found["pending"]:
            raise p.NotRunnable("Databases did not become ready: " + _diagnose(ctx, sandbox))
    outcome = sandbox.run("app", image, [], "Start the application", network="app", detach=True, env=environment,
                          alias="shrike-app", cap_add=p.CAPS)
    if outcome.exit_code:
        raise p.NotRunnable(f"The container did not start: {redact(tail(outcome.stderr_path, 600)).strip()}")
    images[sandbox.name("app")] = image
    wanted = [int(chosen)] if chosen.isdigit() else []
    urls = [f"http://shrike-app:{port}" for port in dict.fromkeys([*wanted, *ports, *COMMON_PORTS])]
    return Running(_containers(sandbox), urls, dict.fromkeys(urls, sandbox.name("app")), images,
                   [sandbox.name("app")])


# --- readiness -----------------------------------------------------------------------------------


def _containers(sandbox: Sandbox) -> list[str]:
    outcome = sandbox.docker(["ps", "--all", "--filter", f"name={sandbox.network}-", "--format", "{{.Names}}"],
                             "List this scan's containers")
    names = Path(outcome.stdout_path).read_text(encoding="utf-8").split()
    return sorted(name for name in names if name.startswith(f"{sandbox.network}-"))


def _exited(sandbox: Sandbox, container: str) -> str | None:
    outcome = sandbox.docker(["inspect", "--format", "{{.State.Status}} {{.State.ExitCode}} {{.State.OOMKilled}}",
                              container], "Check that the container is running")
    status, _, rest = Path(outcome.stdout_path).read_text(encoding="utf-8").strip().partition(" ")
    if status not in {"exited", "dead", "restarting"}:
        return None
    code, _, killed = rest.partition(" ")
    return "ran out of memory" if killed == "true" else f"stopped with exit code {code}"


def _wait(ctx: StepContext, sandbox: Sandbox, running: Running, manifest: Manifest) -> dict[str, Any] | StepResult:
    health = [item.path for item in manifest.endpoints
              if item.method == "GET" and re.search(r"(?i)health|ready|live|status|ping", item.path)][:5]
    pages = [item.path for item in manifest.endpoints
             if item.method == "GET" and item.path.startswith("/") and not set(item.path) & set("{<:[(*")]
    for _ in range(READY_SECONDS // SLICE_SECONDS):
        found = target.run_probe(ctx, "environment", "wait-app", "wait",
                            {"seconds": SLICE_SECONDS, "urls": running.urls, "health": health, "pages": pages, "settle": 10},
                            "Wait until the application answers", timeout_s=180)
        if isinstance(found, StepResult):
            return found
        if found["ready"]:
            ready: dict[str, Any] = found["ready"]
            return ready
        for name in running.essential:
            if state := _exited(sandbox, name):
                raise p.NotRunnable(f"The application {state}. {_diagnose(ctx, sandbox)}")
    ports = ", ".join(dict.fromkeys(url.rsplit(":", 1)[1] for url in running.urls))
    raise p.NotRunnable(f"The application is running but did not answer HTTP within {READY_SECONDS} s on ports {ports}. "
                        f"It may listen on 127.0.0.1 only. {_diagnose(ctx, sandbox)}")


MISSING = (
    (r"KeyError: '([A-Z][A-Z0-9_]+)'", "environment variable {} is missing"),
    (r"\b([A-Z][A-Z0-9_]{3,})\b[^\n]{0,30}\b(?:is required|is not set|not set|must be set|is missing|required)",
     "environment variable {} is missing"),
    (r"No module named '([\w.]+)'", "Python module {} is not installed in the image"),
    (r"Cannot find module '([^']+)'", "Node module {} is not installed in the image"),
    (r"(?:could not translate host name|getaddrinfo ENOTFOUND|Name or service not known:?) \"?([\w.-]+)",
     "it needs the host {}, which is not reachable from the sandbox"),
)


def _diagnose(ctx: StepContext, sandbox: Sandbox) -> str:
    """Name the missing thing if the logs say so, otherwise quote their last lines."""
    last = ""
    for name in _containers(sandbox):
        if not _exited(sandbox, name) and last:
            continue
        text = _log(sandbox, name)
        for pattern, message in MISSING:
            if match := re.search(pattern, text):
                return f"{name.removeprefix(sandbox.network + '-')}: {message.format(match[1])}. "
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        last = " | ".join(lines[-4:])[:600] or last
    return f"Last log lines: {last}. " if last else "The containers logged nothing. "


def _log(sandbox: Sandbox, container: str, lines: int = 200) -> str:
    """The end of a container's log, masked. Docker's raw output on disk is masked as well: it may hold real settings."""
    outcome = sandbox.docker(["logs", "--tail", str(lines), container], "Collect container logs")
    texts = []
    for path in map(Path, (outcome.stdout_path, outcome.stderr_path)):
        with path.open("rb") as stream:
            stream.seek(max(0, path.stat().st_size - LOG_BYTES))
            texts.append(redact(stream.read().decode("utf-8", "replace")))
        path.write_text(texts[-1], encoding="utf-8")
    return "".join(text[-20_000:] for text in texts)


def _logs(ctx: StepContext, sandbox: Sandbox) -> list[str]:
    paths = []
    for name in _containers(sandbox):
        suffix = name.removeprefix(f"{sandbox.network}-")
        if not suffix.startswith("wait-"):
            evidence = ctx.evidence("container_log", f"Log of {suffix}", f"{suffix}.log", _log(sandbox, name, 500))
            paths.append(str(evidence.artifact))
    return paths
