"""Which parts of public testing standards a scan covered."""

from shrike.spec import StepSpec

STEPS: tuple[StepSpec, ...] = (
    StepSpec("standards.coverage", "standards", "verify", "shrike_standards.coverage", "Coverage of testing standards",
             section="security", optional=False, timeout_s=300, types=frozenset({"compliance"})),
)
COMMANDS = {"standards": "shrike_standards.command:app"}
