"""Typed contracts shared by every Shrike module. Agents exchange these, never free text."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return ["info", "low", "medium", "high", "critical"].index(self.value)


class Confidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class FindingStatus(StrEnum):
    VERIFIED = "verified"
    UNVERIFIED = "unverified"
    FALSE_POSITIVE = "false_positive"


class FindingKind(StrEnum):
    SECURITY = "security"
    FUNCTIONAL = "functional"
    NONFUNCTIONAL = "nonfunctional"


class StepStatus(StrEnum):
    """Only PASSED means "ran to completion and found nothing wrong"."""

    PASSED = "passed"
    FAILED = "failed"            # ran to completion and found problems
    COMPLETED = "completed"      # informational step finished (discovery, threat model, ...)
    ERROR = "error"              # tool crashed, timed out or returned unusable output
    BLOCKED = "blocked"          # needs approval, credentials or configuration it did not get
    SKIPPED = "skipped"          # deliberately not run (mode, scope, plan)
    UNSUPPORTED = "unsupported"  # Shrike cannot assess this target/platform


class Evidence(Model):
    kind: str = Field(description="scanner_output, source, stack_trace, http, screenshot, test_result, "
                                  "container_log, reproduction, measurement, llm_reasoning")
    summary: str
    artifact: str | None = Field(None, description="Path relative to the scan's run directory")
    sha256: str | None = None


class Finding(Model):
    finding_id: str = ""  # assigned by the store: SHRIKE-001 ...
    fingerprint: str = Field(description="Stable across runs. Use fingerprint_of()")
    kind: FindingKind = FindingKind.SECURITY
    category: str = Field(description="SAST, SCA, SECRETS, IAC, DAST, API, UI, FUNCTIONAL, PERFORMANCE, AI, ...")
    title: str
    severity: Severity
    confidence: Confidence = Confidence.MEDIUM
    status: FindingStatus = FindingStatus.UNVERIFIED
    status_reason: str = ""
    scanner: str
    rule_id: str = ""
    file: str | None = Field(None, description="POSIX path relative to the target root")
    line: int | None = None
    url: str | None = None
    cwe: list[str] = []
    owasp: list[str] = []
    cvss: float | None = Field(None, description="Security findings only; never invent one")
    package: str | None = None
    package_version: str | None = None
    fixed_version: str | None = None
    advisory: str | None = None
    impact: str = ""
    recommendation: str = ""
    evidence: list[Evidence] = []


def fingerprint_of(*parts: object) -> str:
    return hashlib.sha256("\0".join(str(part) for part in parts).encode()).hexdigest()


class CaseStatus(StrEnum):
    PASSED = "passed"
    FAILED = "failed"
    PARTIAL = "partial"
    BLOCKED = "blocked"
    SKIPPED = "skipped"


class TestCase(Model):
    __test__ = False
    case_id: str
    title: str
    category: str = Field(description="unit, integration, e2e, api, negative, boundary, ui, performance, cli, ...")
    status: CaseStatus
    detail: str = ""
    duration_ms: float | None = None
    requirement_ids: list[str] = []
    evidence: list[Evidence] = []


class StepResult(Model):
    status: StepStatus
    summary: str
    reason: str = Field("", description="Mandatory when blocked, skipped, unsupported or error")
    findings: list[Finding] = []
    cases: list[TestCase] = []
    coverage_gaps: list[str] = Field([], description="Anything not examined: files too large, suppressions, ...")
    artifacts: list[str] = Field([], description="Paths relative to the run directory")
    metrics: dict[str, Any] = {}


# --- authorization -------------------------------------------------------------------------------


class Action(StrEnum):
    READ_SOURCE = "read_source"
    RUN_STATIC_SCANNER = "run_static_scanner"
    RUN_ISOLATED = "run_isolated"
    MANAGE_SANDBOX = "manage_sandbox"
    LLM_CALL = "llm_call"
    PULL_TOOL_IMAGE = "pull_tool_image"
    PULL_IMAGE = "pull_image"
    BUILD_IMAGE = "build_image"
    INSTALL_DEPENDENCIES = "install_dependencies"
    EXTERNAL_TARGET = "external_target"
    DESTRUCTIVE_TEST = "destructive_test"
    LOAD_TEST = "load_test"
    PROVIDE_CREDENTIALS = "provide_credentials"
    MODIFY_SOURCE = "modify_source"
    HOST_COMMAND = "host_command"


class Decision(StrEnum):
    ALLOW = "allow"
    ASK = "ask"
    DENY = "deny"


class ToolRequest(Model):
    """What an agent wants run. The gateway classifies it from `tool` + `args`; agents cannot pick the policy.

    Requests must be deterministic across retries (no random names or timestamps), because approvals are
    bound to the exact request hash.
    """

    agent: str
    tool: str
    args: list[str]
    purpose: str
    timeout_s: int = 600
    env: dict[str, str] = Field({}, description="Extra variables; names must be allowlisted by the tool spec")
    jsonrpc: list[dict[str, Any]] = Field([], description="Messages for stdin, each sent after the reply to the last")

    @property
    def digest(self) -> str:
        body = self.model_dump(include={"agent", "tool", "args", "env"} | ({"jsonrpc"} if self.jsonrpc else set()))
        return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()


class PolicyDecision(Model):
    decision: Decision
    action: Action
    reason: str
    request_digest: str


class ToolOutcome(Model):
    exit_code: int
    stdout_path: str
    stderr_path: str
    duration_s: float
    timed_out: bool = False
    truncated: bool = False


# --- discovery -----------------------------------------------------------------------------------


class Dependency(Model):
    name: str
    version: str | None = None
    ecosystem: str
    manifest: str
    dev: bool = False


class Endpoint(Model):
    method: str
    path: str
    file: str
    line: int | None = None
    framework: str = ""
    auth_hint: str | None = None


class Located(Model):
    """A named fact with its source location."""

    name: str
    file: str | None = None
    line: int | None = None
    detail: str = ""


class Manifest(Model):
    target: str
    files_total: int = 0
    languages: dict[str, int] = Field({}, description="language -> file count")
    frameworks: list[Located] = []
    app_types: list[str] = Field([], description="web, api, graphql, cli, desktop, service, microservices, ai_agent, library")
    entry_points: list[Located] = []
    package_managers: list[str] = []
    dependencies: list[Dependency] = []
    dockerfiles: list[str] = []
    compose_files: list[str] = []
    env_vars: list[Located] = []
    endpoints: list[Endpoint] = []
    auth: list[Located] = []
    data_stores: list[Located] = []
    integrations: list[Located] = []
    sensitive_data: list[Located] = []
    test_suites: list[Located] = []
    blockers: list[str] = Field([], description="Missing config or anything preventing execution")
    openapi_files: list[str] = []
    architecture_mermaid: str = ""


# --- threat model and requirements ---------------------------------------------------------------


class Threat(Model):
    threat_id: str
    stride: str
    title: str
    asset: str
    boundary: str = ""
    description: str
    mitigations: list[str] = []
    related_findings: list[str] = []
    source: str = Field(description="rule or llm")


class ThreatModel(Model):
    assets: list[str] = []
    trust_boundaries: list[str] = []
    data_flows: list[str] = []
    threats: list[Threat] = []


class Requirement(Model):
    requirement_id: str
    text: str
    kind: str = "functional"
    origin: str = Field(description="supplied (from the BRD) or inferred")
    components: list[str] = Field([], description="Files/endpoints thought to implement it")


class RequirementSet(Model):
    requirements: list[Requirement] = []


class TraceRow(Model):
    requirement_id: str
    text: str
    origin: str
    case_ids: list[str] = []
    result: str = Field(description="passed, failed, partial, blocked, not_tested")
    note: str = ""


class TraceMatrix(Model):
    rows: list[TraceRow] = []


# --- running application -------------------------------------------------------------------------


class AppRuntime(Model):
    """Written by env.provision as artifact `app_runtime`; dynamic steps read it."""

    network: str
    containers: list[str] = []
    base_url: str | None = Field(None, description="Reachable only from containers on `network`, e.g. http://app:8000")
    image: str | None = None
    health_path: str | None = None
    html: bool | None = Field(None, description="Whether any of the pages looked at is HTML. None if nobody looked")


# --- planning ------------------------------------------------------------------------------------


class PlannedStep(Model):
    name: str
    enabled: bool = True
    reason: str = ""


class ScanPlan(Model):
    steps: list[PlannedStep]
    rationale: str = ""
    source: str = Field("deterministic", description="deterministic or llm")


# --- extra report sections -----------------------------------------------------------------------


class ReportSection(Model):
    """A table that any step can add to the report: `ctx.save("sections/<step name>/<file name>", ReportSection(...))`.

    The report shows the sections of steps that ran to completion, sorted by file name. All text may be untrusted.
    """

    title: str
    introduction: str = ""
    columns: list[str] = Field(min_length=1, max_length=8)
    rows: list[list[str]] = []
    note: str = ""

    @model_validator(mode="after")
    def _rectangular(self) -> Self:
        if any(len(row) != len(self.columns) for row in self.rows):
            raise ValueError("Every row needs one cell per column")
        return self
