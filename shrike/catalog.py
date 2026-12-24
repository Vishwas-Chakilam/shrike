"""Every step Shrike can run. A plan may select from it but never add to it."""

from __future__ import annotations

from shrike.config import ScanConfig
from shrike.contracts import Manifest, StepResult, StepStatus
from shrike.gateway import AGENT_ACTIONS
from shrike.packages import FEATURES, Feature
from shrike.spec import (
    DEEP,
    FEATURE_PHASES,
    FULL,
    PHASES,
    TYPES,
    Phase,
    StepSpec,
    served,
    without_server,
    without_type,
)

__all__ = ["BY_NAME", "PHASES", "STEPS", "Phase", "StepSpec", "exclusion"]


def _no_api(manifest: Manifest, target_url: bool) -> str | None:
    found = target_url or manifest.endpoints or manifest.openapi_files or {"api", "graphql"} & set(manifest.app_types)
    return None if found else "No API endpoint or API description was found"


def _no_tests(manifest: Manifest, _: bool) -> str | None:
    return None if manifest.test_suites else "No test suite was found"


def _nothing_to_exercise(manifest: Manifest, target_url: bool) -> str | None:
    found = served(manifest, target_url) or {"cli", "library"} & set(manifest.app_types)
    return None if found else "Nothing that generated tests could exercise was found"


CORE: tuple[StepSpec, ...] = (
    StepSpec("discover", "discovery", "discover", "shrike.steps.discover", "Repository discovery", optional=False),
    StepSpec("plan", "coordinator", "plan", "shrike.steps.plan", "Assessment planning", optional=False),
    StepSpec("env.cleanup", "environment", "cleanup", "shrike.steps.env_cleanup", "Sandbox cleanup", modes=FULL,
             optional=False),
    StepSpec("verify", "verification", "verify", "shrike.steps.verify", "Finding verification", optional=False),
    StepSpec("report", "reporting", "report", "shrike.steps.report", "Report generation", optional=False),
)
STATIC: tuple[StepSpec, ...] = (
    StepSpec("sast.builtin", "security", "static", "shrike.steps.sast_builtin", "Built-in Python checks", section="security",
             optional=False,
             types=frozenset({"sast"})),
    StepSpec("sast.semgrep", "security", "static", "shrike.steps.sast_semgrep", "Semgrep static analysis", section="security",
             optional=False,
             types=frozenset({"sast"})),
    StepSpec("secrets.gitleaks", "security", "static", "shrike.steps.secrets_gitleaks", "Secret scanning", section="security",
             optional=False,
             types=frozenset({"secrets"})),
    StepSpec("secrets.history", "security", "static", "shrike.steps.secrets_history", "Secrets in git history", modes=FULL,
             section="security", optional=False,
             types=frozenset({"secrets"})),
    StepSpec("sca.osv", "security", "static", "shrike.steps.sca_osv", "Dependency vulnerabilities (OSV)", section="security",
             optional=False,
             types=frozenset({"sca"})),
    StepSpec("sca.trivy", "security", "static", "shrike.steps.sca_trivy", "Dependency vulnerabilities (Trivy)",
             section="security", optional=False,
             types=frozenset({"sca"})),
    StepSpec("infra.trivy", "security", "static", "shrike.steps.infra_trivy", "Infrastructure and container configuration",
             section="security", optional=False,
             types=frozenset({"iac"})),
    StepSpec("ai.review", "security", "static", "shrike.steps.ai_review", "AI and agent security", modes=FULL,
             section="security",
             types=frozenset({"ai", "sast"})),
)
WEB: tuple[StepSpec, ...] = (
    StepSpec("env.provision", "environment", "provision", "shrike.steps.env_provision", "Isolated environment", modes=FULL,
             timeout_s=3600),
    StepSpec("api.contract", "api", "dynamic", "shrike.steps.api_contract", "API behaviour and contract", modes=FULL,
             section="functional",
             needs_app=True, unsuitable=_no_api,
             types=frozenset({"api", "functional"})),
    StepSpec("dast.passive", "security", "dynamic", "shrike.steps.dast_passive", "HTTP security configuration", modes=FULL,
             section="security",
             needs_app=True, unsuitable=without_server,
             types=frozenset({"dast", "web"})),
    StepSpec("dast.zap", "security", "dynamic", "shrike.steps.dast_zap", "OWASP ZAP baseline", modes=FULL, section="security",
             timeout_s=3600,
             needs_app=True, unsuitable=without_server,
             types=frozenset({"dast", "web"})),
    StepSpec("ui.browser", "browser", "dynamic", "shrike.steps.ui_browser", "Browser and accessibility checks", modes=FULL,
             section="ui",
             needs_app=True, unsuitable=without_server,
             types=frozenset({"web", "accessibility", "functional"})),
)
TESTS: tuple[StepSpec, ...] = (
    StepSpec("func.existing", "functional", "dynamic", "shrike.steps.func_existing", "Existing test suites", modes=FULL,
             section="functional", timeout_s=3600,
             unsuitable=_no_tests,
             types=frozenset({"functional"})),
    StepSpec("func.generated", "functional", "dynamic", "shrike.steps.func_generated", "Generated functional tests", modes=FULL,
             section="functional", timeout_s=3600,
             needs_app=True, unsuitable=_nothing_to_exercise,
             types=frozenset({"functional", "api"})),
    StepSpec("cli.behaviour", "cli_testing", "dynamic", "shrike.steps.cli_behaviour", "CLI behaviour", modes=FULL,
             section="functional",
             unsuitable=without_type("cli", "No command-line interface was found"),
             types=frozenset({"cli", "functional"})),
    StepSpec("desktop.smoke", "desktop", "dynamic", "shrike.steps.desktop_smoke", "Desktop application", modes=FULL,
             section="ui",
             unsuitable=without_type("desktop", "No desktop application was found"),
             types=frozenset({"desktop", "functional"})),
    StepSpec("perf.load", "performance", "dynamic", "shrike.steps.perf_load", "Performance and load", modes=DEEP,
             section="nonfunctional",
             needs_app=True, unsuitable=without_server,
             types=frozenset({"performance"})),
)
REQUIREMENTS: tuple[StepSpec, ...] = (
    StepSpec("threat.model", "threat_modeling", "static", "shrike.steps.threat_model", "STRIDE threat model", modes=FULL,
             section="security",
             types=frozenset({"threat-model"})),
    StepSpec("brd.extract", "requirements", "static", "shrike.steps.brd_extract", "Requirements extraction", modes=FULL,
             types=frozenset({"requirements"})),
    StepSpec("brd.trace", "requirements", "verify", "shrike.steps.brd_trace", "Requirements traceability", modes=FULL,
             types=frozenset({"requirements"})),
)
MCP: tuple[StepSpec, ...] = (
    StepSpec("ext.mcp", "integration", "static", "shrike.steps.ext_mcp", "Configured MCP tools", modes=FULL,
             section="security", optional=False),
)


def _steps_of(feature: Feature) -> tuple[StepSpec, ...]:
    module = feature.load()
    if module is None:
        # A missing package must show in the report. Otherwise a scan without its checks would look clean.
        return (StepSpec(feature.distribution, "coordinator", "verify", "", feature.title, optional=False, absent=StepResult(
            status=StepStatus.BLOCKED if feature.required else StepStatus.UNSUPPORTED,
            summary=f"{feature.title}: not installed", reason=f"Install the package {feature.distribution}")),)
    steps: tuple[StepSpec, ...] = module.STEPS
    for step in steps:
        if (step.phase not in FEATURE_PHASES or step.agent not in AGENT_ACTIONS or step.section == "core"
                or not step.types or step.types - set(TYPES) or not step.module.startswith(f"{feature.module}.")):
            raise ValueError(f"Step {step.name} of {feature.distribution} is not declared correctly")
    return steps


_ALL = [*CORE, *STATIC, *WEB, *TESTS, *REQUIREMENTS, *MCP, *(step for item in FEATURES for step in _steps_of(item))]
# Sorting is stable, so within a phase the packages keep the order above.
STEPS = tuple(sorted(_ALL, key=lambda step: PHASES.index(step.phase)))
BY_NAME = {step.name: step for step in STEPS}
if len(BY_NAME) != len(STEPS):
    raise ValueError("Two steps have the same name")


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
