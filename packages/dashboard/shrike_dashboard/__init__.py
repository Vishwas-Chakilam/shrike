"""A local web page to watch scans and read results."""

from shrike.spec import StepSpec

STEPS: tuple[StepSpec, ...] = ()
COMMANDS = {"dashboard": "shrike_dashboard.command:app"}
