"""The feature packages Shrike knows, and where they are installed.

A package adds steps by exporting `STEPS` (see spec.py), and commands by exporting `COMMANDS`, a mapping from a command
name to "module:typer_app". What its agents may do is decided in gateway.py, not by the package. Only packages listed here
are ever imported: a scanned project cannot add one.
"""

from __future__ import annotations

from dataclasses import dataclass
from importlib import import_module
from importlib.util import find_spec
from pathlib import Path
from types import ModuleType


@dataclass(frozen=True)
class Feature:
    module: str
    title: str
    required: bool = False  # without it, a scan in its scope is incomplete

    @property
    def distribution(self) -> str:
        return self.module.replace("_", "-")

    def load(self) -> ModuleType | None:
        """The package, or None if it is not installed. A package that is installed but broken raises."""
        try:
            return import_module(self.module)
        except ModuleNotFoundError as error:
            if error.name != self.module:
                raise
            return None


FEATURES = (
    Feature("shrike_static", "Static analysis", required=True),
    Feature("shrike_web", "Running application", required=True),
    Feature("shrike_tests", "Functional tests"),
    Feature("shrike_requirements", "Requirements and threat model"),
    Feature("shrike_mcp", "Your own MCP tools"),
    Feature("shrike_quality", "Fuzzing and regression"),
    Feature("shrike_standards", "Coverage of testing standards"),
    Feature("shrike_assist", "Skills and AI assistants"),
    Feature("shrike_dashboard", "Local dashboard"),
    Feature("shrike_supply", "Bill of materials and licences"),
    Feature("shrike_ci", "Build pipelines and pull requests"),
)
CORE = Path(__file__).resolve().parent


def _folder(module: str) -> Path | None:
    spec = find_spec(module)
    return Path(spec.origin).resolve().parent if spec and spec.origin else None


# Folders whose files are part of Shrike, so tools may read them and containers may mount them read-only.
ROOTS: tuple[Path, ...] = (CORE, *(folder for feature in FEATURES if (folder := _folder(feature.module))))
