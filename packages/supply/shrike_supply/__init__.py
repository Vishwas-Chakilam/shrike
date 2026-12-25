"""Bill of materials and licences of a project's dependencies."""

from shrike.spec import StepSpec

STEPS: tuple[StepSpec, ...] = (
    StepSpec("supply.sbom", "supply", "static", "shrike_supply.sbom", "Bill of materials", section="security",
             timeout_s=900, types=frozenset({"sca", "licenses"})),
    StepSpec("supply.licenses", "supply", "static", "shrike_supply.licenses", "Licences of dependencies",
             section="security", timeout_s=900, types=frozenset({"licenses"})),
)
COMMANDS = {"sbom": "shrike_supply.command:app"}
