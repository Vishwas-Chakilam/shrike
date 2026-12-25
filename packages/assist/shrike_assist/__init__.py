"""Skills for Shrike's agents, and access for AI coding assistants."""

from shrike.spec import StepSpec

STEPS: tuple[StepSpec, ...] = ()
COMMANDS = {"skills": "shrike_assist.skill_commands:app", "assistant": "shrike_assist.assistant_commands:app"}
