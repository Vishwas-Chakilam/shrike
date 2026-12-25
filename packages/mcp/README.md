# shrike-mcp

Calls tools on MCP servers that you list in your own configuration, and stores each answer as evidence.

| Step | What it does |
| --- | --- |
| `ext.mcp` | Starts each configured server in a container without network access and makes exactly the calls you wrote down |

No agent or model can choose a tool or change an argument, and a scanned project cannot add a server. An answer never creates a finding, because Shrike does not know what it means. The settings are described under `mcp` in `examples/user-config.yaml`.

```bash
uv run pytest packages/mcp
uv run shrike scan PROJECT --only ext.mcp
```
