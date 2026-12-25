"""How a step describes itself. Feature packages build their `STEPS` from this and need nothing else from the catalog."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from importlib import import_module
from typing import Literal

from shrike.context import StepContext
from shrike.contracts import Manifest, StepResult

Phase = Literal["discover", "static", "plan", "provision", "dynamic", "cleanup", "verify", "report"]
PHASES: tuple[Phase, ...] = ("discover", "static", "plan", "provision", "dynamic", "cleanup", "verify", "report")
FEATURE_PHASES = {"static", "provision", "dynamic", "verify"}  # the others belong to the core
# What a person can ask for with `--type`. A step may belong to several.
TYPES = {
    "sast": "Static analysis of source code", "secrets": "Leaked credentials", "sca": "Known flaws in dependencies",
    "licenses": "Bill of materials and licences of dependencies",
    "container": "Known flaws in the application's container images",
    "iac": "Infrastructure and container configuration", "ai": "Security of AI and agent code",
    "threat-model": "Threats by design", "dast": "Security of the running application", "api": "API behaviour",
    "web": "Pages in a browser", "accessibility": "Use by people with disabilities",
    "functional": "Whether features work", "cli": "Command-line programs", "desktop": "Desktop programs",
    "performance": "Speed under load", "fuzz": "Unexpected input", "regression": "What changed since the last scan",
    "requirements": "Business requirements", "compliance": "Coverage of testing standards",
    "mcp": "MCP tools from your own configuration",
}
ALL = frozenset({"quick", "standard", "deep"})
FULL = frozenset({"standard", "deep"})
DEEP = frozenset({"deep"})


@dataclass(frozen=True)
class StepSpec:
    name: str
    agent: str
    phase: Phase
    module: str  # full dotted name, imported only when the step runs. It has `run(ctx: StepContext) -> StepResult`
    title: str
    modes: frozenset[str] = ALL
    section: Literal["core", "security", "functional", "ui", "nonfunctional"] = "core"
    timeout_s: int = 1800
    optional: bool = True  # the coordinator may disable optional steps, giving a reason
    types: frozenset[str] = frozenset()  # keys of TYPES
    needs_app: bool = False  # only useful with a running application, so env.provision must run first
    alone: bool = False  # disturbs the application, so it runs by itself after the other steps of its phase
    unsuitable: Callable[[Manifest, bool], str | None] | None = None
    """Given what discovery found and whether there is a target URL: why this step has nothing to do, or None."""
    absent: StepResult | None = None  # set when the package this step stands for is not installed

    def execute(self, ctx: StepContext) -> StepResult:
        if self.absent:
            return self.absent
        result: StepResult = import_module(self.module).run(ctx)
        return result


def served(manifest: Manifest, target_url: bool) -> bool:
    """Whether there is something that answers HTTP requests."""
    return bool(target_url or manifest.dockerfiles or manifest.compose_files or manifest.endpoints or manifest.openapi_files
                or {"web", "api", "graphql", "microservices", "service"} & set(manifest.app_types))


def without_server(manifest: Manifest, target_url: bool) -> str | None:
    return None if served(manifest, target_url) \
        else "No web application, API or container was found, and no target URL was given"


def without_type(kind: str, message: str) -> Callable[[Manifest, bool], str | None]:
    return lambda manifest, _: None if kind in manifest.app_types else message
