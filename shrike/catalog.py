"""Every step Shrike can run. A plan may select from it but never add to it."""

from __future__ import annotations

from shrike.config import ScanConfig
from shrike.contracts import StepResult, StepStatus
from shrike.gateway import AGENT_ACTIONS
from shrike.packages import FEATURES, Feature
from shrike.spec import FEATURE_PHASES, FULL, PHASES, TYPES, Phase, StepSpec

__all__ = ["BY_NAME", "PHASES", "STEPS", "Phase", "StepSpec", "exclusion", "limits", "phases_left_out"]

CORE: tuple[StepSpec, ...] = (
    StepSpec("discover", "discovery", "discover", "shrike.steps.discover", "Repository discovery", optional=False),
    StepSpec("plan", "coordinator", "plan", "shrike.steps.plan", "Assessment planning", optional=False),
    StepSpec("env.cleanup", "environment", "cleanup", "shrike.steps.env_cleanup", "Sandbox cleanup", modes=FULL,
             optional=False),
    StepSpec("verify", "verification", "verify", "shrike.steps.verify", "Finding verification", optional=False),
    StepSpec("report", "reporting", "report", "shrike.steps.report", "Report generation", optional=False),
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
        if (step.phase not in FEATURE_PHASES or step.agent not in AGENT_ACTIONS
                or (step.section == "core" and not step.optional) or step.types - set(TYPES)
                or not (step.types or step.phase == "provision") or not step.module.startswith(f"{feature.module}.")):
            raise ValueError(f"Step {step.name} of {feature.distribution} is not declared correctly")
    return steps


_ALL = [*CORE, *(step for item in FEATURES for step in _steps_of(item))]
# Sorting is stable, so within a phase the packages keep the order above.
STEPS = tuple(sorted(_ALL, key=lambda step: PHASES.index(step.phase)))
BY_NAME = {step.name: step for step in STEPS}
if len(BY_NAME) != len(STEPS):
    raise ValueError("Two steps have the same name")


def exclusion(step: StepSpec, scan: ScanConfig) -> str | None:
    """Why this step is out of scope for the scan, or None if it should run."""
    if scan.stop_after and PHASES.index(scan.stop_after) < PHASES.index(step.phase) < PHASES.index("cleanup"):
        return f"The scan stops after the {scan.stop_after} phase"
    if step.section == "core" and not step.optional and step.phase != "cleanup":
        return None

    def unselected(item: StepSpec) -> str | None:
        if scan.types and not item.types & set(scan.types):
            return "Not selected by --type"
        if scan.only and item.section != "core" and not any(
                item.name == name or item.name.startswith(f"{name}.") for name in scan.only):
            return "Not selected by --only"
        return None

    if scan.only or scan.types:
        if step.section == "core" and step.phase in {"provision", "cleanup"}:
            chosen = [item for item in STEPS if item.section != "core" and not unselected(item)]
            if step.phase == "provision":
                return None if any(item.needs_app for item in chosen) else "No selected step needs a running application"
            # Quick mode starts no containers, so only the steps it leaves out may have something to clean up.
            return None if any("quick" not in item.modes for item in chosen) else "No selected step starts a container"
        if reason := unselected(step):
            return reason
        if scan.types or step.section != "core":
            return None  # asking for a step by name or type overrides the mode and the sections
    if step.section != "core" and not getattr(scan, step.section):
        return f"scan.{step.section} is disabled"
    if scan.mode not in step.modes:
        return f"Not part of {scan.mode} mode"
    return None


def phases_left_out(scan: ScanConfig) -> list[str]:
    """Phases that would have had work to do if the scan had not been told to stop early."""
    whole = scan.model_copy(update={"stop_after": None})
    phases = list(dict.fromkeys(spec.phase for spec in STEPS
                                if exclusion(spec, scan) and not exclusion(spec, whole)))
    return [] if phases == ["plan"] else [str(phase) for phase in phases]  # a plan alone checks nothing


def limits(scan: ScanConfig) -> list[str]:
    """How the user narrowed this scan. Empty means it covers all that its mode offers."""
    lines = []
    if scan.types:
        lines.append(f"Only these scan types: {', '.join(scan.types)}")
    if scan.only:
        lines.append(f"Only these checks: {', '.join(scan.only)}")
    if phases := phases_left_out(scan):
        lines.append(f"Stops after the {scan.stop_after} phase. Phases not run: {', '.join(phases)}")
    return lines
