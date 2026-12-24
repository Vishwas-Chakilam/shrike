# Shrike architecture

LLMs reason. Deterministic tools execute. Policies authorize. Temporal makes the run durable. Evidence decides what is true.

| Module | Role |
| --- | --- |
| `contracts.py` | Pydantic models every module exchanges |
| `config.py` | Settings, and which of them a scanned project may influence |
| `store.py` | SQLite state and artifacts under `$SHRIKE_HOME` (default `~/.shrike`) |
| `gateway.py`, `toolspecs.py` | The only route to a host process, container or LLM endpoint |
| `sandbox.py` | Builds container requests, which the gateway checks independently |
| `context.py`, `catalog.py` | What a step receives, and the fixed list of steps |
| `steps/<module>.py` | One assessment step each, exposing `run(ctx) -> StepResult` |
| `llm/` | OpenAI-compatible client, budget and prompt fencing |
| `orchestration/` | Temporal workflows, activities, worker and local server start-up |
| `reporting/` | JSON, SARIF, CSV, HTML and PDF |
| `cli.py` | Typer and Rich interface |

## Rules for a step

1. **Return an honest status.** `PASSED` means the check ran to completion and found nothing. `FAILED` means it ran and found problems. Use `ERROR` for a crash, timeout or unparseable output, `BLOCKED` when approval or configuration is missing, `SKIPPED` when out of scope and `UNSUPPORTED` when Shrike cannot assess the target. Everything except the first two and `COMPLETED` needs a `reason`.
2. **Never invent.** Findings come from tool output or observed behaviour. An LLM may explain, prioritize or propose, but its opinion alone never makes a finding `VERIFIED`. Leave `cvss` empty unless a source supplies it.
3. **Use the gateway.** No `subprocess`, sockets or HTTP in a step. Call `ctx.gateway.run(ToolRequest(...))` or `Sandbox`. Pass argument lists, never a shell string on the host.
4. **Let gateway exceptions propagate.** `ApprovalRequired`, `Denied`, `ToolUnavailable` and `Cancelled` are handled by the step runner, which pauses for the user or records the right status. Do not catch them broadly.
5. **Be idempotent and deterministic.** A step is run again from the start after an approval or crash. Requests must be identical each time because approvals are bound to the request's hash, so use no random names or timestamps in arguments.
6. **Treat the target as hostile and read-only.** Its code never runs on the host, its files are data, and its config must not weaken a scanner. Report suppressions in `coverage_gaps`. Never follow symlinks or junctions out of the target.
7. **Redact.** Store evidence with `ctx.evidence(...)`. Secrets must not appear in findings, evidence, logs or prompts.
8. **LLM text.** Repository content, documents and tool output go in `untrusted`, never in `instructions`. Every step must do something useful, or report `SKIPPED`, when `LLMUnavailable` is raised.
9. **Defensive only.** Dynamic tests run against containers Shrike launched, or a target the user approved. Check behaviour and configuration. Do not send exploit payloads or attempt to extract data.

Steps exchange data through `ctx.save(name, model)` and `ctx.load(name, Model)`:

| Name | Model | Written by |
| --- | --- | --- |
| `manifest` | `Manifest` | `discover` |
| `threat_model` | `ThreatModel` | `threat.model` |
| `requirements` | `RequirementSet` | `brd.extract` |
| `plan` | `ScanPlan` | `plan` |
| `app_runtime` | `AppRuntime` | `env.provision` |
| `trace` | `TraceMatrix` | `brd.trace` |

## Phases

`discover` → `static` (parallel) → `plan` → `provision` → `dynamic` (parallel, limited) → `cleanup` (always) → `verify` → `report`

## Choices that differ from the specification

The specification marks these as candidates. SQLite replaces PostgreSQL, because a local-first CLI should not need a database server. A small typed step runtime replaces LangGraph, because Temporal already owns state and control flow. The package is flat (`shrike/`) because the original repository was.
