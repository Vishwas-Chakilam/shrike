"""The application under test: where it is, how to reach it from a container, and how to sign in to it.

Shared by every feature that tests a running application.
"""

from __future__ import annotations

import json
import math
import os
import re
import stat
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from shrike import toolspecs
from shrike.config import ConfigError, TestAccount, resolve
from shrike.context import StepContext
from shrike.contracts import Action, CaseStatus, StepResult, StepStatus, TestCase, ToolOutcome
from shrike.gateway import Denied
from shrike.packages import CORE
from shrike.paths import discard, is_remote, real
from shrike.redaction import redact
from shrike.sandbox import Sandbox, tail
from shrike.sidecar.probe import disguises, mask

PROBE_IMAGE = toolspecs.PYTHON_IMAGE
MAX_NODES = 200_000


def slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "service"


# --- synthetic settings --------------------------------------------------------------------------


def _plain(value: Any, budget: list[int], depth: int = 0) -> Any:
    """Plain JSON values only. YAML aliases can make a small file enormous, so nodes are counted while copying."""
    budget[0] -= 1
    if budget[0] < 0 or depth > 60:
        raise ValueError("the description is too large or too deeply nested")
    if isinstance(value, dict):
        return {str(key)[:300]: _plain(item, budget, depth + 1) for key, item in value.items()}
    if isinstance(value, list):
        return [_plain(item, budget, depth + 1) for item in value]
    if isinstance(value, float) and not math.isfinite(value):
        return None
    return value if value is None or isinstance(value, (str, int, float, bool)) else str(value)


def plain(value: Any) -> Any:
    """A document of the project, such as an API description, as plain JSON of a bounded size."""
    return _plain(value, [MAX_NODES])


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
    with _hand_over(ctx, agent, name, target, [account]) as login:
        yield login


@contextmanager
def accounts_for(ctx: StepContext, agent: str, name: str, target: Target) -> Iterator[Login | None]:
    """Like account_for, but the sidecar receives a list with every configured account."""
    if not ctx.config.accounts:
        yield None
        return
    with _hand_over(ctx, agent, name, target, ctx.config.accounts, together=True) as login:
        yield login


@contextmanager
def _hand_over(ctx: StepContext, agent: str, name: str, target: Target, accounts: Sequence[TestAccount],
               together: bool = False) -> Iterator[Login]:
    named = " and ".join(repr(account.username) for account in accounts)
    plural = "s" if len(accounts) > 1 else ""
    denied = ""
    try:
        ctx.gateway.confirm(agent, Action.PROVIDE_CREDENTIALS,
                            f"Sign in to {target.shown_url} as test account{plural} {named}")
    except Denied as error:  # the rest of the step is still worth running, and says that it was not signed in
        denied = str(error)
    if denied:
        yield Login(problem=f"the test account{plural} may not be used: {denied}")
        return
    ready: list[dict[str, Any]] = []
    secrets: list[str] = []
    for account in accounts:
        password, reason = None, f"{account.password} has no value"
        try:
            password = resolve(account.password)
        except ConfigError as error:
            reason = str(error)
        if not password:
            yield Login(problem=f"the password of test account {account.username!r} is not available: {reason}")
            return
        ready.append(account.model_dump() | {"password": password})
        secrets += disguises(password) + disguises(f"{account.username}:{password}")
    parent = real(ctx.run_dir) / "login"
    folder = parent / name
    file = folder / "account.json"
    try:
        parent.mkdir(exist_ok=True)
        parent.chmod(0o700)  # keeps other users of this machine out; the container sees only the open folder in it
        discard(folder)
        folder.mkdir()
        folder.chmod(0o777)
        file.write_text(json.dumps(ready if together else ready[0]), encoding="utf-8")
        yield Login(folder, "", sorted(secrets, key=len, reverse=True))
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
