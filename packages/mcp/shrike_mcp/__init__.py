"""Your own MCP tools."""

from shrike.spec import FULL, StepSpec

STEPS: tuple[StepSpec, ...] = (
    StepSpec("ext.mcp", "integration", "static", "shrike_mcp.ext_mcp", "Configured MCP tools", modes=FULL,
             section="security", types=frozenset({"mcp"}), optional=False),
)
