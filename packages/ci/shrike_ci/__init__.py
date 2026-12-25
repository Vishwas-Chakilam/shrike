"""Run Shrike in a build pipeline and summarise results for a pull request."""

from shrike.spec import StepSpec

STEPS: tuple[StepSpec, ...] = ()
COMMANDS = {"ci": "shrike_ci.command:app"}
