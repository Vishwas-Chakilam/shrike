"""Central authorization gateway.

Every host process, container and LLM call passes through here. The gateway works out what a request
really does from its arguments, so neither an agent nor a model can talk its way into a softer policy.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import IO, Any
from urllib.parse import urlsplit

import yaml

from shrike.config import Config, resolve
from shrike.contracts import Action, Decision, PolicyDecision, ToolOutcome, ToolRequest
from shrike.packages import ROOTS
from shrike.paths import is_remote, real, tree_digest
from shrike.process import HostProcess
from shrike.redaction import redact
from shrike.store import Store
from shrike.toolspecs import SUBCOMMANDS, TOOL_IMAGES, TOOLS, Arg

MAX_OUTPUT = 200 * 1024 * 1024
MIN_FREE_DISK = 1024 * 1024 * 1024
GRANT_SECONDS = 60
REPLY_CHUNK = 4 * 1024 * 1024
MAX_REPLY = 16 * 1024 * 1024

DEFAULT_POLICY: dict[Action, Decision] = {
    Action.READ_SOURCE: Decision.ALLOW,
    Action.RUN_STATIC_SCANNER: Decision.ALLOW,
    Action.RUN_ISOLATED: Decision.ALLOW,
    Action.MANAGE_SANDBOX: Decision.ALLOW,
    Action.PULL_TOOL_IMAGE: Decision.ALLOW,
    Action.LLM_CALL: Decision.ALLOW,
    Action.PULL_IMAGE: Decision.ASK,
    Action.BUILD_IMAGE: Decision.ASK,
    Action.INSTALL_DEPENDENCIES: Decision.ASK,
    Action.EXTERNAL_TARGET: Decision.ASK,
    Action.DESTRUCTIVE_TEST: Decision.ASK,
    Action.LOAD_TEST: Decision.ASK,
    Action.PROVIDE_CREDENTIALS: Decision.ASK,
    Action.MODIFY_SOURCE: Decision.DENY,
    Action.HOST_COMMAND: Decision.DENY,
}

SCANNING = {Action.RUN_STATIC_SCANNER, Action.READ_SOURCE}
CONTAINERS = {Action.RUN_ISOLATED, Action.MANAGE_SANDBOX, Action.PULL_TOOL_IMAGE}
# Least privilege: an agent can only ever request these actions, whatever the policy says.
AGENT_ACTIONS: dict[str, set[Action]] = {
    "coordinator": {Action.LLM_CALL},
    "discovery": {Action.READ_SOURCE, Action.LLM_CALL},
    "environment": CONTAINERS | {Action.PULL_IMAGE, Action.BUILD_IMAGE, Action.INSTALL_DEPENDENCIES,
                                 Action.PROVIDE_CREDENTIALS},
    "threat_modeling": {Action.READ_SOURCE, Action.LLM_CALL},
    "security": SCANNING | CONTAINERS | {Action.EXTERNAL_TARGET, Action.LLM_CALL, Action.PROVIDE_CREDENTIALS},
    "functional": CONTAINERS | {Action.LLM_CALL, Action.INSTALL_DEPENDENCIES, Action.PULL_IMAGE,
                                Action.PROVIDE_CREDENTIALS},
    "browser": CONTAINERS | {Action.LLM_CALL, Action.EXTERNAL_TARGET, Action.PROVIDE_CREDENTIALS},
    "api": CONTAINERS | {Action.LLM_CALL, Action.EXTERNAL_TARGET, Action.PROVIDE_CREDENTIALS},
    "cli_testing": CONTAINERS | {Action.LLM_CALL, Action.INSTALL_DEPENDENCIES},
    "desktop": CONTAINERS | {Action.BUILD_IMAGE},
    "performance": CONTAINERS | {Action.LOAD_TEST},
    "test_data": {Action.LLM_CALL},
    "requirements": {Action.READ_SOURCE, Action.LLM_CALL},
    "verification": {Action.READ_SOURCE, Action.LLM_CALL},
    "reporting": {Action.READ_SOURCE},
    "integration": CONTAINERS | {Action.PULL_IMAGE},
    "quality": CONTAINERS | {Action.LLM_CALL, Action.READ_SOURCE},
    "standards": {Action.READ_SOURCE},
    "supply": SCANNING,
}

RUN_FLAGS_VALUE = {"--name", "--network", "--network-alias", "--mount", "--workdir", "--env", "--user", "--memory",
                   "--cpus", "--pids-limit", "--tmpfs", "--cap-drop", "--cap-add", "--security-opt", "--label",
                   "--entrypoint", "--pull", "--shm-size", "--hostname", "--log-driver"}
RUN_FLAGS_BOOL = {"--rm", "--detach", "--read-only", "--init", "--interactive"}
# "Internal" removes the route to the internet. "Isolated" (Docker 28 and later) also gives the host no address on the
# network, so on Linux containers cannot reach services listening on the host.
NETWORK_CREATE = ["network", "create", "--internal", "--opt",
                  "com.docker.network.bridge.gateway_mode_ipv4=isolated"]
COMPOSE_REFERENCES = {"provider", "env_file", "label_file"}
SAFE_CAPS = {"CHOWN", "SETUID", "SETGID", "DAC_OVERRIDE", "FOWNER", "NET_BIND_SERVICE"}
COMPOSE_SERVICE_KEYS = {"image", "command", "entrypoint", "environment", "networks", "depends_on", "healthcheck",
                        "volumes", "working_dir", "user", "labels", "mem_limit", "cpus", "pids_limit", "cap_drop",
                        "cap_add", "security_opt", "tmpfs", "read_only", "init", "pull_policy",
                        "restart", "shm_size", "expose", "hostname", "logging"}


def _limit(name: str, value: str) -> None:
    """Docker reads zero, a negative number or nothing as unlimited."""
    match = re.fullmatch(r"(\d{1,15}(?:\.\d{1,6})?)[bkmg]?", value.lower())
    if not match or float(match[1]) <= 0:
        raise Denied(f"{name} must be a positive limit")


def _interpolates(value: Any) -> bool:
    if isinstance(value, dict):
        return any(_interpolates(item) for pair in value.items() for item in pair)
    if isinstance(value, list):
        return any(_interpolates(item) for item in value)
    return isinstance(value, str) and "$" in value.replace("$$", "")


class GatewayError(Exception):
    """Base for everything the step runner turns into a non-passing status."""


class Denied(GatewayError):
    """Policy refuses this. The step must finish as BLOCKED."""


class ApprovalRequired(GatewayError):
    """A human must answer. The workflow pauses, then runs the step again from the start."""

    def __init__(self, decision: PolicyDecision, summary: str) -> None:
        super().__init__(summary)
        self.decision = decision
        self.summary = summary


class ToolUnavailable(GatewayError):
    """Program not installed, or Docker is not running."""


class DiskFull(GatewayError):
    """Too little free space to start a tool, or to let one continue."""


class Cancelled(GatewayError):
    pass


class Dialogue:
    """Feeds JSON-RPC messages to a process, waiting for each reply, then closes its input."""

    def __init__(self, process: subprocess.Popen[bytes], output: Path, messages: list[dict[str, Any]]) -> None:
        self.stdin: IO[bytes] | None = process.stdin
        self.output = output
        self.messages = list(messages)
        self.waiting_for: Any = None
        self.writer: threading.Thread | None = None
        self.offset = 0
        self.partial = b""

    def _answered(self) -> bool:
        """Look only at output that has arrived since the last call, and only at a limited amount of it."""
        with self.output.open("rb") as stream:
            stream.seek(self.offset)
            new = stream.read(REPLY_CHUNK)
        self.offset += len(new)
        *lines, self.partial = (self.partial + new).split(b"\n")
        if len(self.partial) > MAX_REPLY:
            self.partial = b""
        for line in lines:
            if not line.lstrip().startswith(b"{"):
                continue
            try:
                reply = json.loads(line)
            except (ValueError, RecursionError):
                continue
            if isinstance(reply, dict) and reply.get("id") == self.waiting_for and "method" not in reply:
                return True
        return False

    def advance(self) -> None:
        """Never blocks: a process that does not read its input must not hold up the timeout and kill switch."""
        if self.stdin is None or (self.writer and self.writer.is_alive()):
            return
        if self.waiting_for is not None and not self._answered():
            return
        self.waiting_for = None
        batch = b""
        while self.messages and self.waiting_for is None:
            message = self.messages.pop(0)
            batch += json.dumps(message).encode() + b"\n"
            self.waiting_for = message.get("id")
        self.writer = threading.Thread(target=self._write, args=(self.stdin, batch), daemon=True)
        if self.waiting_for is None:
            self.stdin = None
        self.writer.start()

    def _write(self, stdin: IO[bytes], batch: bytes) -> None:
        try:
            stdin.write(batch)
            stdin.flush()
            if self.stdin is None:
                stdin.close()
        except (OSError, ValueError):  # the process stopped reading; its exit code tells the story
            pass


class Gateway:
    def __init__(self, scan_id: str, target: Path, config: Config, store: Store,
                 cancel: threading.Event | None = None) -> None:
        self.scan_id = scan_id
        self.target = real(target)
        self.config = config
        self.store = store
        self.cancel = cancel or threading.Event()
        self.run_dir = real(store.run_dir(scan_id))
        self.network = f"shrike-{scan_id}"
        self._grants: dict[str, tuple[str, float]] = {}
        self._lock = threading.Lock()
        self._sequence = 0

    # --- classification ------------------------------------------------------------------------

    def _inside(self, value: str, *roots: Path) -> bool:
        path = Path(value)
        if not path.is_absolute():
            return False
        # A home folder on a file server is fine; any other network path must be refused before it is touched.
        if is_remote(value) and not any(is_remote(str(root)) and path.is_relative_to(root) for root in roots):
            return False
        resolved = real(path)
        return any(resolved.is_relative_to(root) for root in roots)

    def classify(self, request: ToolRequest) -> Action:
        """Validate arguments and return the action they amount to. Raises Denied."""
        if any("\0" in arg for arg in request.args):
            raise Denied("NUL byte in arguments")
        if request.jsonrpc and (request.tool != "docker" or "--interactive" not in request.args):
            raise Denied("Only an interactive container may receive input")
        if request.tool == "docker":
            if request.env:
                raise Denied("docker requests may not set host variables")
            return self._classify_docker(request.args)
        spec = SUBCOMMANDS.get((request.tool, request.args[0] if request.args else "")) or TOOLS.get(request.tool)
        if spec is None:
            raise Denied(f"Tool {request.tool!r} is not on the allowlist")
        if set(request.env) - set(spec.env):
            raise Denied(f"Environment variables not allowed for {request.tool}")
        command = next((c for c in spec.commands if tuple(request.args[:len(c)]) == c), None)
        if command is None:
            raise Denied(f"Subcommand not allowed for {request.tool}")
        seen = set(command)
        rest = iter(request.args[len(command):])
        for arg in rest:
            if arg.startswith("-"):
                flag, joined, value = arg.partition("=")
                kind = spec.flags.get(flag)
                if kind is None:
                    raise Denied(f"Flag {flag} is not allowed for {request.tool}")
                seen.add(flag)
                if kind is Arg.NONE:
                    if joined:
                        raise Denied(f"Flag {flag} takes no value")
                    continue
                if not joined:
                    value = next(rest, "\0")
                    if value == "\0":
                        raise Denied(f"Flag {flag} needs a value")
                self._check_path(kind, flag, value)
            else:
                self._check_path(spec.positional, "argument", arg)
        if missing := set(spec.required) - seen:
            raise Denied(f"Missing required flags: {', '.join(sorted(missing))}")
        return spec.action

    def _check_path(self, kind: Arg, flag: str, value: str) -> None:
        if kind is Arg.NONE:
            raise Denied("This command takes no arguments besides its flags")
        if kind is Arg.IMAGE:
            if not self._inside(value, self.run_dir) or real(Path(value)).parent != self.run_dir / "images":
                raise Denied(f"{flag} must name a file in this scan's folder for saved images")
            return
        if kind is Arg.POLICY:
            # Not anywhere in the run directory: it also holds copies of the project, with the project's own settings.
            ours = self._inside(value, *ROOTS) or (
                self._inside(value, self.run_dir) and real(Path(value)).parent == self.run_dir / "scanners")
            if value and not ours:
                raise Denied(f"{flag} must name a file that belongs to Shrike")
            return
        roots = {Arg.READ: (self.target, self.run_dir, *ROOTS), Arg.WRITE: (self.run_dir,)}.get(kind)
        if roots and not self._inside(value, *roots):
            raise Denied(f"{flag} path is outside the permitted directories")

    def _classify_docker(self, args: list[str]) -> Action:
        words = args[:2]
        if not args:
            raise Denied("Empty docker command")
        if args == ["version", "--format", "{{.Server.Version}}"]:
            return Action.MANAGE_SANDBOX
        if words[0] == "run":
            return self._classify_run(args[1:])
        if words[0] == "pull" and len(args) == 2 and not args[1].startswith("-"):
            return Action.PULL_TOOL_IMAGE if args[1] in TOOL_IMAGES else Action.PULL_IMAGE
        if words[0] == "build":
            return self._classify_build(args[1:])
        if words[0] in {"rm", "logs", "inspect", "stop", "restart", "stats", "wait"}:
            allowed = {"--force", "--volumes", "--tail", "--timestamps", "--no-stream", "--format", "--time"}
            names = self._operands(args[1:], allowed, {"--tail", "--format", "--time"})
            self._own(names)
            return Action.MANAGE_SANDBOX
        if words[0] == "image" and args[1:2] == ["inspect"]:
            self._operands(args[2:], {"--format"}, {"--format"})
            return Action.MANAGE_SANDBOX
        if words == ["image", "save"]:
            return self._classify_save(args[2:])
        if words == ["image", "rm"]:
            self._own(self._operands(args[2:], {"--force"}, set()))
            return Action.MANAGE_SANDBOX
        if words[0] == "ps":
            self._operands(args[1:], {"--all", "--filter", "--format", "--quiet"}, {"--filter", "--format"})
            return Action.MANAGE_SANDBOX
        if words == ["network", "create"]:
            if args != [*NETWORK_CREATE, self.network]:
                raise Denied("Sandbox networks must be internal, isolated and scan-scoped")
            return Action.MANAGE_SANDBOX
        if words in (["network", "rm"], ["network", "inspect"], ["volume", "rm"]):
            self._own(args[2:])
            return Action.MANAGE_SANDBOX
        if words[0] == "compose":
            return self._classify_compose(args[1:])
        raise Denied(f"docker {' '.join(words)} is not allowed")

    def _classify_save(self, args: list[str]) -> Action:
        """Copying an image out of Docker is limited to images this scan built or runs: others may be private."""
        if len(args) != 3 or args[0] != "--output":
            raise Denied("docker image save needs exactly --output FILE IMAGE")
        self._check_path(Arg.IMAGE, "--output", args[1])
        if args[2].startswith("-") or not (args[2].startswith(f"{self.network}-") or args[2] in self._images_in_use()):
            raise Denied("Only images that belong to this scan may be saved")
        return Action.MANAGE_SANDBOX

    def _images_in_use(self) -> set[str]:
        """What env.provision recorded before it started the application."""
        try:
            record = json.loads((self.run_dir / "provision" / "used.json").read_text(encoding="utf-8"))
            return {str(item["image"]) for item in record}
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            return set()

    def _operands(self, args: list[str], allowed: set[str], valued: set[str]) -> list[str]:
        operands, rest = [], iter(args)
        for arg in rest:
            flag = arg.partition("=")[0]
            if not arg.startswith("-"):
                operands.append(arg)
            elif flag not in allowed:
                raise Denied(f"docker flag {flag} is not allowed")
            elif flag in valued and "=" not in arg:
                next(rest, None)
        return operands

    def _own(self, names: list[str]) -> None:
        if not names or any(not (n == self.network or n.startswith(f"{self.network}-")) for n in names):
            raise Denied("Shrike may only touch resources created by this scan")

    def _classify_run(self, args: list[str]) -> Action:
        flags: dict[str, list[str]] = {}
        rest = iter(args)
        image = None
        for arg in rest:
            if not arg.startswith("-"):
                image = arg
                break
            flag, joined, value = arg.partition("=")
            if flag in RUN_FLAGS_BOOL and not joined:
                flags.setdefault(flag, []).append("")
            elif flag in RUN_FLAGS_VALUE:
                flags.setdefault(flag, []).append(value if joined else next(rest, ""))
            else:
                raise Denied(f"docker run flag {flag} is not allowed")
        if image is None:
            raise Denied("docker run needs an image")
        self._own(flags.get("--name", []))
        if flags.get("--cap-drop") != ["ALL"]:
            raise Denied("Containers must drop all capabilities")
        if set(flags.get("--cap-add", [])) - SAFE_CAPS:
            raise Denied("Capability is not allowed")
        if flags.get("--security-opt") != ["no-new-privileges"]:
            raise Denied("Containers must set no-new-privileges")
        for needed in ("--memory", "--pids-limit", "--cpus"):
            if len(flags.get(needed, [])) != 1:
                raise Denied(f"Containers must set {needed} exactly once")
            _limit(needed, flags[needed][0])
        if flags.get("--log-driver") != ["local"]:  # it rotates; the usual default keeps everything a container prints
            raise Denied("Containers must use the size-limited log driver")
        if flags.get("--pull") != ["never"]:
            raise Denied("Images must be pulled by a separate request")
        for mount in flags.get("--mount", []):
            self._check_mount(mount)
        for item in flags.get("--env", []):
            if "=" not in item:
                raise Denied("--env must carry an explicit value, never a host variable")
        network = flags.get("--network", [])
        if network in (["none"], [self.network]):
            return Action.RUN_ISOLATED
        if network == ["bridge"]:
            # The purpose of internet access is stated by a label and shown to the person approving it.
            return Action.EXTERNAL_TARGET if "shrike.egress=target" in flags.get("--label", []) \
                else Action.INSTALL_DEPENDENCIES
        raise Denied("Container network must be none, the scan's internal network, or approved bridge")

    def _check_mount(self, mount: str) -> None:
        # Docker reads this value as one line of CSV, so quotes and line breaks would change what it means.
        if any(char == '"' or not char.isprintable() for char in mount):
            raise Denied("Mounts may not contain quotes or control characters")
        parts = [part.partition("=") for part in mount.split(",")]
        keys = [part[0] for part in parts]
        fields = {part[0]: part[2] for part in parts}
        if len(keys) != len(set(keys)) or set(keys) - {"type", "source", "target", "readonly"}:
            raise Denied("Mount options are not allowed")
        if fields.get("type") == "volume":
            self._own([fields.get("source", "")])
            return
        if fields.get("type") != "bind" or not fields.get("target"):
            raise Denied("Only bind mounts and scan volumes are allowed")
        readonly = "readonly" in fields and fields["readonly"] in {"", "true"}
        source = fields.get("source", "")
        if self._inside(source, self.run_dir) or (readonly and self._inside(source, self.target, *ROOTS)):
            return
        raise Denied("Mounts must be the run directory, or read-only project source")

    def _classify_build(self, args: list[str]) -> Action:
        self._build_inputs(args)
        return Action.BUILD_IMAGE

    def _build_inputs(self, args: list[str]) -> tuple[Path, Path]:
        """Validate `docker build` arguments and return the context and the Dockerfile."""
        flags: dict[str, list[str]] = {"--tag": [], "--file": [], "--label": [], "--progress": [], "--build-arg": []}
        context, rest = [], iter(args)
        for arg in rest:
            flag, joined, value = arg.partition("=")
            if not arg.startswith("-"):
                context.append(arg)
            elif flag not in flags:
                raise Denied(f"docker build flag {flag} is not allowed")
            else:
                flags[flag].append(value if joined else next(rest, ""))
        if len(context) != 1 or not self._inside(context[0], self.target, self.run_dir):
            raise Denied("Build context must be the project or the run directory")
        if len(flags["--tag"]) != 1 or len(flags["--file"]) > 1:
            raise Denied("A build needs exactly one --tag and at most one --file")
        self._own([flags["--tag"][0].partition(":")[0]])
        # Cache mounts are otherwise shared with the user's other builds, which a hostile build could then poison.
        if any(value != f"BUILDKIT_CACHE_MOUNT_NS={self.network}" for value in flags["--build-arg"]):
            raise Denied("The only build argument allowed is this scan's cache namespace")
        dockerfile = flags["--file"][0] if flags["--file"] else str(Path(context[0]) / "Dockerfile")
        if not self._inside(dockerfile, self.target, self.run_dir):
            raise Denied("Dockerfile must be in the project or the run directory")
        return Path(context[0]), Path(dockerfile)

    def _digest(self, request: ToolRequest) -> str:
        """What an approval is bound to. For a build that is the command and every file that goes into it."""
        if request.tool != "docker" or request.args[:1] != ["build"]:
            return request.digest
        context, dockerfile = self._build_inputs(request.args[1:])
        try:
            parts = [request.digest, tree_digest(context), hashlib.sha256(dockerfile.read_bytes()).hexdigest()]
        except OSError as error:
            raise Denied(f"The build input cannot be read: {type(error).__name__}") from error
        return hashlib.sha256("\0".join(parts).encode()).hexdigest()

    def _classify_compose(self, args: list[str]) -> Action:
        """Compose only ever reads files that Shrike wrote: a prepared copy for `config`, a sanitized one otherwise."""
        if len(args) < 5 or args[0] != "-f" or args[2] != "-p":
            raise Denied("compose needs -f FILE -p NAME")
        file, command = args[1], args[4:]
        self._own([args[3]])
        if not self._inside(file, self.run_dir):
            raise Denied("compose may only read a file Shrike prepared")
        if command == ["config", "--format", "json", "--no-interpolate"]:
            self._check_compose_references(Path(file))
            return Action.MANAGE_SANDBOX
        if command == ["down", "--volumes", "--remove-orphans"]:
            self._check_compose_file(Path(file))
            return Action.MANAGE_SANDBOX
        if command == ["up", "--detach", "--pull", "never", "--no-build"]:
            self._check_compose_file(Path(file))
            return Action.RUN_ISOLATED
        raise Denied("compose command is not allowed")

    def _check_compose_references(self, path: Path) -> None:
        """Reading a compose file can already open other files, download others and start programs."""
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
            services = (data.get("services") or {}).values()
            if "include" in data or any(
                    COMPOSE_REFERENCES & set(service or {}) or "file" in ((service or {}).get("extends") or {})
                    for service in services):
                raise Denied("compose file refers to other files or programs")
        except (OSError, yaml.YAMLError, TypeError, AttributeError, ValueError, RecursionError) as error:
            raise Denied(f"compose file is not valid: {type(error).__name__}") from error

    def _check_compose_file(self, path: Path) -> None:
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
            if _interpolates(data):
                raise Denied("compose file reads variables of the host")
            if set(data) - {"services", "networks", "volumes", "name"}:
                raise Denied("compose file has sections that are not allowed")
            networks = data["networks"]
            if networks != {"default": {"name": self.network, "external": True}}:
                raise Denied("compose services must use the scan's internal network")
            for volume in (data.get("volumes") or {}).values():
                if volume:
                    raise Denied("compose volumes may not set options")
            for name, service in data["services"].items():
                if extra := set(service) - COMPOSE_SERVICE_KEYS:
                    raise Denied(f"compose service {name} sets {', '.join(sorted(extra))}")
                if service.get("cap_drop") != ["ALL"] or set(service.get("cap_add") or []) - SAFE_CAPS:
                    raise Denied(f"compose service {name} has unsafe capabilities")
                if service.get("security_opt") != ["no-new-privileges"]:
                    raise Denied(f"compose service {name} must set no-new-privileges")
                if service.get("logging") != {"driver": "local"}:
                    raise Denied(f"compose service {name} must use the size-limited log driver")
                for limit in ("mem_limit", "pids_limit", "cpus"):
                    _limit(f"compose service {name}: {limit}", str(service.get(limit, "")))
                environment = service.get("environment") or {}
                unset = [key for key, value in environment.items() if value is None] \
                    if isinstance(environment, dict) else [item for item in environment if "=" not in str(item)]
                if unset:
                    raise Denied(f"compose service {name} reads variables of the host")
                if set(service.get("networks") or ["default"]) != {"default"}:
                    raise Denied(f"compose service {name} uses another network")
                for mount in service.get("volumes") or []:
                    if not isinstance(mount, dict) or set(mount) - {"type", "source", "target", "read_only"}:
                        raise Denied(f"compose service {name} has an unsupported mount")
                    if mount.get("type") == "volume":
                        continue
                    if mount.get("type") != "bind" or not (
                        self._inside(str(mount.get("source")), self.run_dir)
                        or (mount.get("read_only") is True and self._inside(str(mount.get("source")), self.target))
                    ):
                        raise Denied(f"compose service {name} mounts a path that is not allowed")
        except Denied:
            raise
        except (OSError, yaml.YAMLError, KeyError, TypeError, AttributeError, ValueError, RecursionError) as error:
            raise Denied(f"compose file is not valid: {type(error).__name__}") from error

    # --- decisions -----------------------------------------------------------------------------

    def _audit(self, agent: str, event: str, detail: dict[str, Any]) -> None:
        self.store.audit(self.scan_id, agent, event, detail)

    def stopped(self) -> bool:
        return self.cancel.is_set() or (self.store.root / "KILL").exists() or (self.run_dir / "CANCEL").exists()

    def _decide(self, agent: str, action: Action, digest: str) -> PolicyDecision:
        policy = DEFAULT_POLICY.get(action, Decision.DENY)
        reason = f"{action.value} is {policy.value} by default policy"
        if action not in AGENT_ACTIONS.get(agent, set()):
            policy, reason = Decision.DENY, f"Agent {agent!r} has no permission for {action.value}"
        elif policy is Decision.ASK:
            answer = self.store.approval(self.scan_id, digest)
            if action in self.config.security.pre_approved:
                policy, reason = Decision.ALLOW, f"{action.value} was pre-approved in the user's configuration"
            elif answer == "approved":
                policy, reason = Decision.ALLOW, "Approved by the user"
            elif answer == "denied":
                policy, reason = Decision.DENY, "Denied by the user"
        return PolicyDecision(decision=policy, action=action, reason=reason, request_digest=digest)

    def _enforce(self, agent: str, action: Action, digest: str, summary: str) -> str:
        """Return a short-lived, single-use grant bound to this exact request."""
        if self.stopped():
            raise Cancelled("Scan was cancelled")
        decision = self._decide(agent, action, digest)
        self._audit(agent, f"policy.{decision.decision.value}",
                    {"action": action.value, "reason": decision.reason, "digest": digest, "summary": summary})
        if decision.decision is Decision.DENY:
            raise Denied(decision.reason)
        if decision.decision is Decision.ASK:
            self.store.request_approval(self.scan_id, digest, action.value, agent, summary)
            raise ApprovalRequired(decision, summary)
        token = secrets.token_hex(16)
        with self._lock:
            self._grants[token] = (digest, time.monotonic() + GRANT_SECONDS)
        return token

    def _redeem(self, token: str, digest: str) -> None:
        with self._lock:
            granted, expires = self._grants.pop(token, ("", 0.0))
        if granted != digest or time.monotonic() > expires:
            raise Denied("Authorization grant is missing, expired or for another request")

    def confirm(self, agent: str, action: Action, summary: str) -> None:
        """Ask permission for something not visible in a command line, such as a load test's size."""
        digest = hashlib.sha256(f"{agent}\0{action.value}\0{summary}".encode()).hexdigest()
        self._redeem(self._enforce(agent, action, digest, summary), digest)

    def authorize_llm(self, agent: str, url: str) -> None:
        """Permit a request only to the endpoint the user configured."""
        configured = urlsplit(resolve(self.config.llm.base_url) or "")
        wanted = urlsplit(url)
        same = (wanted.scheme, wanted.hostname, wanted.port) == (
            configured.scheme, configured.hostname, configured.port)
        local = wanted.hostname in {"localhost", "127.0.0.1", "::1"}
        if not wanted.hostname or not same or wanted.scheme not in {"http", "https"}:
            raise Denied("LLM endpoint does not match the configured one")
        if wanted.scheme == "http" and not local:
            self._audit(agent, "llm.plaintext", {"host": wanted.hostname})
        self.confirm(agent, Action.LLM_CALL, f"LLM request to {wanted.hostname}")

    # --- execution -----------------------------------------------------------------------------

    def _search_path(self) -> list[str]:
        """PATH without the project and relative entries, so a program planted there is never picked up."""
        return [entry for entry in os.environ.get("PATH", "").split(os.pathsep)
                if entry and Path(entry).is_absolute() and not real(Path(entry)).is_relative_to(self.target)]

    def _executable(self, name: str) -> str:
        for entry in self._search_path():
            suffixes = (".exe",) if sys.platform == "win32" else ("",)
            for suffix in suffixes:
                candidate = Path(entry) / f"{name}{suffix}"
                if candidate.is_file() and os.access(candidate, os.X_OK):
                    return str(candidate)
        raise ToolUnavailable(f"{name} is not installed")

    def _environment(self, extra: dict[str, str]) -> dict[str, str]:
        keep = {"PATH", "PATHEXT", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "TEMP", "TMP", "TMPDIR", "HOME",
                "USERPROFILE", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "PROGRAMFILES", "LANG", "LC_ALL",
                "SSL_CERT_FILE", "SSL_CERT_DIR", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "DOCKER_HOST",
                "DOCKER_CONTEXT", "XDG_RUNTIME_DIR", "XDG_CACHE_HOME"}
        kept = {k: v for k, v in os.environ.items() if k.upper() in keep and k.upper() != "PATH"}
        # Tools start helpers of their own, such as Docker's credential programs, through this PATH.
        return kept | {"PATH": os.pathsep.join(self._search_path())} | extra

    def _check_disk(self, agent: str) -> None:
        free = shutil.disk_usage(self.store.root).free
        if free < MIN_FREE_DISK:
            self._audit(agent, "disk.full", {"free_bytes": free})
            raise DiskFull(f"Only {free // 1024**2} MiB are free on the disk that holds {self.store.root}, "
                           f"and at least {MIN_FREE_DISK // 1024**2} MiB are needed")

    def run(self, request: ToolRequest) -> ToolOutcome:
        """Authorize and execute. Raises Denied, ApprovalRequired, ToolUnavailable, DiskFull or Cancelled."""
        try:
            action = self.classify(request)
            digest = self._digest(request)
        except Denied as error:
            self._audit(request.agent, "policy.deny",
                        {"tool": request.tool, "args": request.args, "reason": str(error)})
            raise
        summary = redact(f"{request.purpose} — {request.tool} {subprocess.list2cmdline(request.args)}")
        token = self._enforce(request.agent, action, digest, summary)
        executable = self._executable(request.tool)
        self._check_disk(request.agent)
        with self._lock:
            self._sequence += 1
            stem = f"{request.agent}-{request.tool}-{request.digest[:10]}-{self._sequence}"
        logs = self.run_dir / "logs"
        logs.mkdir(parents=True, exist_ok=True)
        workspace = self.run_dir / "cwd"  # neutral: tools must not find the project's own config files
        workspace.mkdir(exist_ok=True)
        out_path, err_path = logs / f"{stem}.out", logs / f"{stem}.err"
        self._redeem(token, digest)
        started = time.monotonic()
        timed_out = truncated = cancelled = False
        with out_path.open("wb") as out, err_path.open("wb") as err:
            process = HostProcess([executable, *request.args], stdout=out, stderr=err, cwd=workspace,
                                  stdin=subprocess.PIPE if request.jsonrpc else subprocess.DEVNULL,
                                  env=self._environment(request.env))
            dialogue = Dialogue(process.popen, out_path, request.jsonrpc)
            try:
                while process.poll() is None:
                    dialogue.advance()
                    time.sleep(0.1)
                    cancelled = self.stopped()
                    timed_out = time.monotonic() - started > request.timeout_s
                    truncated = out_path.stat().st_size + err_path.stat().st_size > MAX_OUTPUT
                    if cancelled or timed_out or truncated:
                        process.stop()
                        break
                    self._check_disk(request.agent)  # `close` below stops the tool
            finally:
                process.close()
        exit_code = process.poll()
        outcome = ToolOutcome(exit_code=-1 if exit_code is None else exit_code,
                              stdout_path=str(out_path), stderr_path=str(err_path),
                              duration_s=round(time.monotonic() - started, 3),
                              timed_out=timed_out, truncated=truncated)
        self._audit(request.agent, "tool.finished",
                    {"tool": request.tool, "digest": request.digest, "cancelled": cancelled}
                    | outcome.model_dump(include={"exit_code", "duration_s", "timed_out", "truncated"}))
        if cancelled:
            raise Cancelled("Scan was cancelled")
        return outcome

    def available(self, tool: str) -> bool:
        try:
            self._executable(tool)
        except ToolUnavailable:
            return False
        return True


def which(name: str) -> str | None:
    """For `shrike doctor` only."""
    return shutil.which(name)
