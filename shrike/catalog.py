"""The fixed list of steps Shrike can run. A plan may select from it but never add to it."""

from __future__ import annotations

from dataclasses import dataclass
from importlib import import_module
from typing import Literal

from shrike.config import ScanConfig
from shrike.context import StepContext
from shrike.contracts import StepResult, StepStatus

Phase = Literal["discover", "static", "plan", "provision", "dynamic", "cleanup", "verify", "report"]
PHASES: tuple[Phase, ...] = ("discover", "static", "plan", "provision", "dynamic", "cleanup", "verify", "report")
ALL = frozenset({"quick", "standard", "deep"})
FULL = frozenset({"standard", "deep"})
DEEP = frozenset({"deep"})


@dataclass(frozen=True)
class StepSpec:
    name: str
    agent: str
    phase: Phase
    module: str
    title: str
    modes: frozenset[str] = ALL
    section: Literal["core", "security", "functional", "ui", "nonfunctional"] = "core"
    timeout_s: int = 1800
    optional: bool = True  # the coordinator may disable optional steps, giving a reason

    def execute(self, ctx: StepContext) -> StepResult:
        try:
            module = import_module(f"shrike.steps.{self.module}")
        except ModuleNotFoundError as error:
            if error.name != f"shrike.steps.{self.module}":
                raise
            return StepResult(status=StepStatus.UNSUPPORTED, summary=f"{self.title} is not available",
                              reason="Not implemented in this version of Shrike")
        return module.run(ctx)


STEPS: tuple[StepSpec, ...] = (
    StepSpec("discover", "discovery", "discover", "discover", "Repository discovery", optional=False),
    StepSpec("sast.builtin", "security", "static", "sast_builtin", "Built-in Python checks", section="security",
             optional=False),
    StepSpec("sast.semgrep", "security", "static", "sast_semgrep", "Semgrep static analysis", section="security",
             optional=False),
    StepSpec("secrets.gitleaks", "security", "static", "secrets_gitleaks", "Secret scanning", section="security",
             optional=False),
    StepSpec("secrets.history", "security", "static", "secrets_history", "Secrets in git history", modes=FULL,
             section="security", optional=False),
    StepSpec("sca.osv", "security", "static", "sca_osv", "Dependency vulnerabilities (OSV)", section="security",
             optional=False),
    StepSpec("sca.trivy", "security", "static", "sca_trivy", "Dependency vulnerabilities (Trivy)",
             section="security", optional=False),
    StepSpec("infra.trivy", "security", "static", "infra_trivy", "Infrastructure and container configuration",
             section="security", optional=False),
    StepSpec("ai.review", "security", "static", "ai_review", "AI and agent security", modes=FULL,
             section="security"),
    StepSpec("threat.model", "threat_modeling", "static", "threat_model", "STRIDE threat model", modes=FULL,
             section="security"),
    StepSpec("brd.extract", "requirements", "static", "brd_extract", "Requirements extraction", modes=FULL),
    StepSpec("ext.mcp", "integration", "static", "ext_mcp", "Configured MCP tools", modes=FULL,
             section="security", optional=False),
    StepSpec("plan", "coordinator", "plan", "plan", "Assessment planning", optional=False),
    StepSpec("env.provision", "environment", "provision", "env_provision", "Isolated environment", modes=FULL,
             timeout_s=3600),
    StepSpec("func.existing", "functional", "dynamic", "func_existing", "Existing test suites", modes=FULL,
             section="functional", timeout_s=3600),
    StepSpec("func.generated", "functional", "dynamic", "func_generated", "Generated functional tests", modes=FULL,
             section="functional", timeout_s=3600),
    StepSpec("api.contract", "api", "dynamic", "api_contract", "API behaviour and contract", modes=FULL,
             section="functional"),
    StepSpec("dast.passive", "security", "dynamic", "dast_passive", "HTTP security configuration", modes=FULL,
             section="security"),
    StepSpec("dast.zap", "security", "dynamic", "dast_zap", "OWASP ZAP baseline", modes=FULL, section="security",
             timeout_s=3600),
    StepSpec("ui.browser", "browser", "dynamic", "ui_browser", "Browser and accessibility checks", modes=FULL,
             section="ui"),
    StepSpec("cli.behaviour", "cli_testing", "dynamic", "cli_behaviour", "CLI behaviour", modes=FULL,
             section="functional"),
    StepSpec("desktop.smoke", "desktop", "dynamic", "desktop_smoke", "Desktop application", modes=FULL,
             section="ui"),
    StepSpec("perf.load", "performance", "dynamic", "perf_load", "Performance and load", modes=DEEP,
             section="nonfunctional"),
    StepSpec("env.cleanup", "environment", "cleanup", "env_cleanup", "Sandbox cleanup", modes=FULL,
             optional=False),
    StepSpec("verify", "verification", "verify", "verify", "Finding verification", optional=False),
    StepSpec("brd.trace", "requirements", "verify", "brd_trace", "Requirements traceability", modes=FULL),
    StepSpec("report", "reporting", "report", "report", "Report generation", optional=False),
)
BY_NAME = {step.name: step for step in STEPS}


def exclusion(step: StepSpec, scan: ScanConfig) -> str | None:
    """Why this step is out of scope for the scan, or None if it should run."""
    if step.section == "core" and not step.optional and step.phase != "cleanup":
        return None
    if scan.only and step.section != "core":
        if not any(step.name == item or step.name.startswith(f"{item}.") for item in scan.only):
            return "Not selected by --only"
        return None
    if step.section != "core" and not getattr(scan, step.section):
        return f"scan.{step.section} is disabled"
    if step.section == "core" and scan.only:
        dynamic = any(s.phase == "dynamic" and any(s.name == i or s.name.startswith(f"{i}.") for i in scan.only)
                      for s in STEPS)
        if step.agent == "environment":
            return None if dynamic else "No selected step needs a running application"
    if scan.mode not in step.modes:
        return f"Not part of {scan.mode} mode"
    return None
