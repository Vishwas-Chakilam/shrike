"""Configuration.

A `shrike.yaml` that lives inside the scanned project is untrusted input: whoever wrote the project
could use it to loosen policy or point the LLM key at their own server. Only its project, scan and
report sections are honoured. LLM, Temporal, sandbox and security settings come from the user's own
config (`$SHRIKE_HOME/shrike.yaml`) or a file passed explicitly with --config.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Literal, Self
from urllib.parse import urlsplit

import httpx
import yaml
from pydantic import Field, model_validator

from shrike.contracts import Action, Model
from shrike.redaction import register_secret

PROJECT_SECTIONS = {"project", "scan", "report"}
MAX_CONFIG = 64 * 1024
ENV_REF = re.compile(r"^\$\{([A-Za-z_][A-Za-z0-9_]*)\}$")


BAO_REF = re.compile(r"^openbao:([A-Za-z0-9_/-]+)#([A-Za-z0-9_-]+)$")


class ConfigError(ValueError):
    pass


def home() -> Path:
    return Path(os.environ.get("SHRIKE_HOME") or Path.home() / ".shrike").resolve()


class ProjectConfig(Model):
    name: str = ""


class LLMConfig(Model):
    provider: Literal["openai-compatible"] = "openai-compatible"
    base_url: str = "${LLM_BASE_URL}"
    api_key: str = Field("${LLM_API_KEY}", description="A ${ENV_VAR} or openbao: reference, never a literal key")
    model: str = "${LLM_MODEL}"
    temperature: float = 0.1
    max_cost_usd: float | None = Field(None, ge=0, description="Hard limit for one scan, which needs both prices. Left out: "
                                       "5 dollars if the prices are known, otherwise only max_tokens_total limits a scan")
    max_tokens_total: int = Field(500_000, ge=0)
    input_price_per_million: float | None = None
    output_price_per_million: float | None = None
    context_window: int = 128_000
    requests_per_minute: int = 60
    timeout_s: int = 120
    allow_plaintext: bool = Field(False, description="Permit http:// to a host other than this computer")


class TemporalConfig(Model):
    address: str = "localhost:7233"
    namespace: str = "default"
    task_queue: str = "shrike"
    auto_start: bool = True


class ScanConfig(Model):
    mode: Literal["quick", "standard", "deep"] = "standard"
    interactive: bool = True
    security: bool = True
    functional: bool = True
    ui: bool = True
    nonfunctional: bool = True
    only: list[str] = Field([], description="Specific scan: step names or prefixes such as sast or sca.osv")
    types: list[str] = Field([], description="Specific scan: kinds of check such as sast. See `shrike types`")
    stop_after: Literal["discover", "static", "plan", "provision", "dynamic"] | None = Field(
        None, description="Last phase to run. Cleanup, verification and the report always follow")
    offline: bool = Field(False, description="No scanner, model or telemetry may contact another computer")


class SandboxConfig(Model):
    provider: Literal["docker"] = "docker"
    memory: str = "1g"
    cpus: float = 2.0
    pids: int = 512
    max_load_requests: int = Field(500, description="Upper bound for any load test")
    max_load_concurrency: int = 20


class SecurityConfig(Model):
    pre_approved: list[Action] = Field([], description="Actions the user authorizes in advance, e.g. for CI")


class ReportConfig(Model):
    formats: list[Literal["pdf", "json", "html", "sarif", "csv"]] = ["pdf", "json", "html", "sarif"]
    include_evidence: bool = True


class ObservabilityConfig(Model):
    otlp_endpoint: str = Field("", description="OTLP/HTTP base URL, e.g. http://localhost:4318. Empty disables export")
    authorization: str = Field("", description="Reference to the full Authorization header value")


class TestAccount(Model):
    """A login for the application under test. Never use a real person's or a production account."""

    __test__ = False
    username: str
    password: str = Field(description="A ${ENV_VAR} or openbao: reference, never a literal password")
    login_path: str = "/login"
    username_field: str = "username"
    password_field: str = "password"
    success_text: str = Field("", description="Text shown only after a successful login")
    name: str = Field("", max_length=60, description="What reports call this account")
    role: str = Field("", max_length=60, description="Accounts with different roles may see different things")


class MCPCall(Model):
    tool: str
    arguments: dict[str, Any] = {}


class MCPServer(Model):
    """An MCP server the user trusts enough to run, still isolated: a container without network access."""

    image: str
    command: list[str] = []
    mount_source: bool = Field(False, description="Give it the project, read-only, at /src")
    calls: list[MCPCall] = Field(description="The only calls Shrike will make")
    timeout_s: int = Field(120, ge=1, le=1800)


class Config(Model):
    project: ProjectConfig = ProjectConfig()
    llm: LLMConfig = LLMConfig()
    temporal: TemporalConfig = TemporalConfig()
    scan: ScanConfig = ScanConfig()
    sandbox: SandboxConfig = SandboxConfig()
    security: SecurityConfig = SecurityConfig()
    report: ReportConfig = ReportConfig()
    observability: ObservabilityConfig = ObservabilityConfig()
    mcp: dict[str, MCPServer] = {}
    test_account: TestAccount | None = None
    test_accounts: list[TestAccount] = Field([], description="At most two, with test_account. The second one shows "
                                             "whether one user can read what belongs to another")

    @model_validator(mode="after")
    def _accounts(self) -> Self:
        if self.test_account is None and self.test_accounts:
            self.test_account = self.test_accounts[0]
        names = [item.username.strip().casefold() for item in self.accounts]
        if len(names) > 2:
            raise ValueError("At most two test accounts can be used, counting test_account")
        if len(set(names)) < len(names):
            raise ValueError("The two test accounts need different user names")
        return self

    @property
    def accounts(self) -> list[TestAccount]:
        """Every test account, the main one first."""
        main = [self.test_account] if self.test_account else []
        return main + [item for item in self.test_accounts if item != self.test_account]


def resolve(value: str) -> str | None:
    """Expand a reference at the moment of use, so secrets are never stored.

    `${NAME}` reads the environment. `openbao:secret/data/shrike#llm_key` reads OpenBao or Vault.
    """
    if match := ENV_REF.match(value):
        return os.environ.get(match.group(1)) or None
    if match := BAO_REF.match(value):
        secret = _read_openbao(match.group(1), match.group(2))
        register_secret(secret)  # it is in no environment variable, so masking would not know it otherwise
        return secret
    return value or None


def is_reference(value: str) -> bool:
    return bool(ENV_REF.match(value) or BAO_REF.match(value))


def _read_openbao(path: str, field: str) -> str:
    address, token = os.environ.get("BAO_ADDR", ""), os.environ.get("BAO_TOKEN", "")
    parts = urlsplit(address)
    if not token or not parts.hostname:
        raise ConfigError("OpenBao references need BAO_ADDR and BAO_TOKEN")
    if parts.scheme != "https" and parts.hostname not in {"localhost", "127.0.0.1", "::1"}:
        raise ConfigError("BAO_ADDR must use https unless it is local")
    try:
        response = httpx.get(f"{address.rstrip('/')}/v1/{path}", headers={"X-Vault-Token": token}, timeout=10)
        response.raise_for_status()
        data = response.json()["data"]
        data = data["data"] if isinstance(data.get("data"), dict) else data  # KV v2 nests the values
        return str(data[field])
    except (httpx.HTTPError, ValueError, KeyError, TypeError) as error:
        # The error text could contain response content, so only its type is reported.
        raise ConfigError(f"Could not read {path}#{field} from OpenBao: {type(error).__name__}") from None


def _read(path: Path) -> dict[str, Any]:
    try:
        if path.stat().st_size > MAX_CONFIG:
            raise ConfigError(f"{path} is larger than {MAX_CONFIG // 1024} KiB")
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except ConfigError:
        raise
    except (OSError, ValueError, yaml.YAMLError, RecursionError) as error:
        raise ConfigError(f"Cannot read {path}: {str(error)[:500] or type(error).__name__}") from error
    if not isinstance(data, dict):
        raise ConfigError(f"{path} must contain a mapping")
    return data


def _merge(base: dict[str, Any], extra: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, value in extra.items():
        both = isinstance(value, dict) and isinstance(merged.get(key), dict)
        merged[key] = _merge(merged[key], value) if both else value
    return merged


def _project_scan(own: Any, project: Any, warnings: list[str]) -> dict[str, Any]:
    """A project may narrow its scan, never quietly, and may not undo a restriction the user chose."""
    if project is None:
        return {}
    if not isinstance(project, dict):
        raise ConfigError("scan in the project's shrike.yaml must be a mapping")
    own = own if isinstance(own, dict) else {}
    accepted = {}
    for key, value in project.items():
        if key == "interactive" or (key == "offline" and own.get("offline") and value is not True):
            warnings.append(f"Ignored scan.{key} in the project's shrike.yaml: only you can change it")
        elif value != own.get(key, ScanConfig.model_fields[key].get_default(call_default_factory=True)
                              if key in ScanConfig.model_fields else None):
            accepted[key] = value
            warnings.append(f"The project's shrike.yaml changes this scan: {key} = {str(value)[:80]}")
    return accepted


def _unordered(value: Any) -> Any:
    return sorted(map(str, value)) if isinstance(value, list) else value


def _project_report(own: Any, project: Any, warnings: list[str]) -> dict[str, Any]:
    """A project may ask for less evidence in reports, never for more than the user allows."""
    if project is None:
        return {}
    if not isinstance(project, dict):
        raise ConfigError("report in the project's shrike.yaml must be a mapping")
    own = own if isinstance(own, dict) else {}
    accepted = dict(project)
    if own.get("include_evidence", True) is not True and accepted.get("include_evidence", False) is not False:
        del accepted["include_evidence"]
        warnings.append("Ignored report.include_evidence in the project's shrike.yaml: only you can turn evidence on again")
    warnings += [f"The project's shrike.yaml changes the report: {key} = {str(value)[:80]}"
                 for key, value in accepted.items() if _unordered(value) != _unordered(own.get(key, ReportConfig.model_fields[key].get_default()
                                                                                   if key in ReportConfig.model_fields else None))]
    return accepted


def load(target: Path | None = None, explicit: Path | None = None) -> tuple[Config, list[str]]:
    """Return the effective config and warnings about ignored project settings."""
    warnings: list[str] = []
    data: dict[str, Any] = {}
    user_file = home() / "shrike.yaml"
    if user_file.is_file():
        data = _merge(data, _read(user_file))
    project_file = target / "shrike.yaml" if target else None
    if project_file and project_file.is_file() and not project_file.is_symlink():
        project = _read(project_file)
        ignored = sorted(str(key) for key in set(project) - PROJECT_SECTIONS)
        if ignored:
            warnings.append(f"Ignored untrusted sections in the project's shrike.yaml: {', '.join(ignored)}")
        allowed = {key: value for key, value in project.items() if key in PROJECT_SECTIONS}
        allowed["scan"] = _project_scan(data.get("scan"), allowed.get("scan"), warnings)
        allowed["report"] = _project_report(data.get("report"), allowed.get("report"), warnings)
        data = _merge(data, allowed)
    if explicit:
        data = _merge(data, _read(explicit))
    try:
        config = Config.model_validate(data)
    except ValueError as error:
        raise ConfigError(str(error)) from error
    for name, value in (("llm.api_key", config.llm.api_key),
                        ("observability.authorization", config.observability.authorization),
                        *(("test_account.password", item.password) for item in config.accounts)):
        if value and not is_reference(value):
            raise ConfigError(f"{name} must be a reference such as ${{LLM_API_KEY}} or openbao:path#field")
    return config, warnings
