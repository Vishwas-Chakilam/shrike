"""Containers for untrusted code. A thin builder; the gateway independently checks everything it builds."""

from __future__ import annotations

import subprocess
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from shrike.contracts import ToolOutcome, ToolRequest
from shrike.gateway import NETWORK_CREATE, Gateway, GatewayError, ToolUnavailable

MIN_DOCKER = 28


class SandboxError(GatewayError):
    pass


def tail(path: str, limit: int = 4000) -> str:
    data = Path(path).read_bytes()[-limit:]
    return data.decode("utf-8", "replace")


class Sandbox:
    def __init__(self, gateway: Gateway, agent: str) -> None:
        self.gateway = gateway
        self.agent = agent
        self.network = gateway.network

    def docker(self, args: Sequence[str], purpose: str, timeout_s: int = 120,
               jsonrpc: Sequence[dict[str, Any]] = ()) -> ToolOutcome:
        return self.gateway.run(ToolRequest(agent=self.agent, tool="docker", args=list(args), purpose=purpose,
                                            timeout_s=timeout_s, jsonrpc=list(jsonrpc)))

    def check(self) -> str:
        """Return Docker's version. Older versions could ignore the network isolation Shrike asks for, silently."""
        outcome = self.docker(["version", "--format", "{{.Server.Version}}"], "Check that Docker is running", 30)
        if outcome.exit_code:
            raise ToolUnavailable("Docker is not running")
        version = tail(outcome.stdout_path, 100).strip()
        major = version.partition(".")[0]
        if not major.isdigit() or int(major) < MIN_DOCKER:
            raise ToolUnavailable(f"Docker {MIN_DOCKER} or later is needed, but this is {version or 'unknown'}")
        return version

    def name(self, suffix: str) -> str:
        return f"{self.network}-{suffix}"

    def ensure_network(self) -> None:
        if self.docker(["network", "inspect", self.network], "Look for the sandbox network").exit_code:
            self.check()  # here, so that no caller can end up on a network that is not really isolated
            outcome = self.docker([*NETWORK_CREATE, self.network], "Create the sandbox network")
            if outcome.exit_code:
                raise SandboxError(f"Could not create network: {tail(outcome.stderr_path)}")

    def ensure_image(self, image: str) -> None:
        if self.docker(["image", "inspect", "--format", "{{.Id}}", image], f"Look for image {image}").exit_code:
            outcome = self.docker(["pull", image], f"Pull image {image}", 1800)
            if outcome.exit_code:
                raise SandboxError(f"Could not pull {image}: {tail(outcome.stderr_path)}")

    def build(self, tag: str, context: Path, purpose: str, *, dockerfile: Path | None = None,
              labels: Sequence[str] = (), timeout_s: int = 1800) -> ToolOutcome:
        """Build an image in this scan's own cache namespace. Needs approval, which covers every file in `context`."""
        args = ["build", "--tag", tag, "--build-arg", f"BUILDKIT_CACHE_MOUNT_NS={self.network}", "--label", "shrike=1"]
        for label in labels:
            args += ["--label", label]
        if dockerfile:
            args += ["--file", str(dockerfile)]
        return self.docker([*args, str(context)], purpose, timeout_s)

    def run(self, suffix: str, image: str, command: Sequence[str], purpose: str, *, network: str = "none",
            mounts: Sequence[tuple[Path, str, bool]] = (), env: dict[str, str] | None = None,
            workdir: str | None = None, timeout_s: int = 600, detach: bool = False, entrypoint: str | None = None,
            alias: str | None = None, user: str | None = None, read_only: bool = False, cap_add: Sequence[str] = (),
            memory: str | None = None, shm_size: str | None = None, labels: Sequence[str] = (),
            jsonrpc: Sequence[dict[str, Any]] = ()) -> ToolOutcome:
        """Run one container. `network` is none, app (internal, reaches the app only) or bridge (needs approval).

        `mounts` are (host path, container path, readonly). Any earlier container of the same name is removed
        first, so retries are idempotent. The image must exist: call ensure_image.
        """
        limits = self.gateway.config.sandbox
        name = self.name(suffix)
        args = ["run", "--name", name, "--pull", "never", "--init", "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges", "--memory", memory or limits.memory,
                "--cpus", str(limits.cpus), "--pids-limit", str(limits.pids), "--label", "shrike=1",
                "--log-driver", "local",
                "--network", self.network if network == "app" else network]
        args.append("--detach" if detach else "--rm")
        if jsonrpc:
            args.append("--interactive")
        for cap in cap_add:
            args += ["--cap-add", cap]
        for label in labels:
            args += ["--label", label]
        for source, destination, readonly in mounts:
            if any(char in ',"' or not char.isprintable() for char in str(source)):
                raise SandboxError("Paths containing commas, quotes or control characters cannot be mounted")
            args += ["--mount", f"type=bind,source={source},target={destination}" + (",readonly" if readonly else "")]
        for key, value in sorted((env or {}).items()):
            args += ["--env", f"{key}={value}"]
        for flag, setting in (("--workdir", workdir), ("--entrypoint", entrypoint), ("--user", user),
                            ("--network-alias", alias), ("--shm-size", shm_size)):
            if setting:
                args += [flag, setting]
        if read_only:
            args += ["--read-only", "--tmpfs", "/tmp"]
        self.docker(["rm", "--force", "--volumes", name], f"Remove any earlier {name}")
        try:
            outcome = self.docker([*args, image, *command], purpose, timeout_s, jsonrpc)
        except BaseException:  # whatever went wrong, the container must not keep running
            self._discard(name)
            raise
        if outcome.timed_out or outcome.truncated:
            self._discard(name)
        return outcome

    def _discard(self, name: str) -> None:
        """Killing the docker client does not stop the container, so remove it even after cancellation."""
        cleanup(self.gateway, [name])

    def logs(self, suffix: str, lines: int = 200) -> str:
        outcome = self.docker(["logs", "--tail", str(lines), self.name(suffix)], "Collect container logs")
        return tail(outcome.stdout_path, 20000) + tail(outcome.stderr_path, 20000)


def _direct(gateway: Gateway, *args: str) -> str:
    """Run a fixed cleanup command. It skips the gateway, which refuses everything once a scan is cancelled."""
    done = subprocess.run([gateway._executable("docker"), *args], capture_output=True, text=True, encoding="utf-8",
                          errors="replace", env=gateway._environment({}), timeout=120, check=False,
                          stdin=subprocess.DEVNULL)
    return done.stdout


def built_images(gateway: Gateway) -> list[str]:
    """Images made for this scan that still exist."""
    prefix = f"{gateway.network}-"
    listed = _direct(gateway, "images", "--filter", f"reference={prefix}*", "--format", "{{.Repository}}:{{.Tag}}")
    return [name for name in listed.split() if name.startswith(prefix)]


def cleanup(gateway: Gateway, names: Sequence[str] | None = None) -> list[str]:
    """Remove this scan's containers, network, volumes and images, or only the named containers."""
    prefix = f"{gateway.network}-"
    if names is None:
        names = _direct(gateway, "ps", "--all", "--filter", f"name={gateway.network}", "--format",
                        "{{.Names}}").split()
        everything = True
    else:
        everything = False
    found = [name for name in names if name.startswith(prefix)]
    if found:
        _direct(gateway, "rm", "--force", "--volumes", *found)
    if everything:
        _direct(gateway, "network", "rm", gateway.network)
        volumes = _direct(gateway, "volume", "ls", "--filter", f"name={gateway.network}", "--format", "{{.Name}}")
        if owned := [name for name in volumes.split() if name.startswith(prefix)]:
            _direct(gateway, "volume", "rm", *owned)
        if images := built_images(gateway):
            _direct(gateway, "image", "rm", "--force", *images)
    gateway.store.audit(gateway.scan_id, "environment", "sandbox.cleanup", {"containers": found})
    return found
