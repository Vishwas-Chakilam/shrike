# Shrike architecture

LLMs reason. Deterministic tools execute. Policies authorize. Temporal makes the run durable. Evidence decides what is true.

Shrike is a small core and a set of feature packages. The core decides what may happen and keeps the record. A package decides what to check.

```text
            shrike scan
                 |
   orchestration (Temporal)  --- catalog: the steps of all installed packages, in phase order
                 |
      one step at a time  ------ feature package: static, web, tests, requirements, ...
                 |
   gateway: allow / ask / deny - the only way to a program, a container or a model
                 |
   store: results, evidence, audit --> reporting: PDF, HTML, JSON, SARIF, CSV
```

## Core (`shrike/`)

| Module | Role |
| --- | --- |
| `contracts.py` | Pydantic models every module exchanges |
| `spec.py` | What a step is: its phase, scan types, modes and when it does not apply |
| `packages.py`, `catalog.py` | The feature packages Shrike knows, and the checked list of all their steps |
| `config.py` | Settings, and which of them a scanned project may influence |
| `store.py` | SQLite state and artifacts under `$SHRIKE_HOME` (default `~/.shrike`) |
| `gateway.py`, `toolspecs.py` | The only route to a host process, container or LLM endpoint |
| `sandbox.py`, `target.py` | Build container requests, which the gateway checks independently, and reach the running application |
| `context.py` | What a step receives |
| `steps/` | The steps every scan needs: discovery, planning, cleanup, verification and the report |
| `llm/`, `skills.py` | OpenAI-compatible client, budget, prompt fencing and extra guidance for the model |
| `orchestration/` | Temporal workflows, activities, worker, local server start-up and the command line |
| `reporting/` | JSON, SARIF, CSV, HTML and PDF |
| `testing.py` | Pytest fixtures for the tests of every package |

## Feature packages (`packages/`)

Each folder is a Python package of its own, with its own `pyproject.toml`, README and tests. It may import `shrike`, but never another feature package. A test enforces this.

A package exports up to two things from its `__init__.py`:

```python
STEPS = (StepSpec(name="quality.regression", agent="quality", phase="verify", module="shrike_quality.regression", ...),)
COMMANDS = {"compare": "shrike_quality.command:app"}   # adds `shrike compare`
```

`module` is imported only when the step runs, and has one function: `run(ctx: StepContext) -> StepResult`.

### Work on one package

```bash
uv sync --extra dev --extra all                       # once: installs everything in editable mode
uv run pytest packages/quality                        # only this package's tests
uv run shrike scan PROJECT --only quality.regression  # only its step, plus the steps it depends on
uv build --package shrike-quality --wheel             # only its wheel
```

### Add a package

1. Copy the layout of a small one, such as `packages/quality`.
2. Add one `Feature(...)` line to `shrike/packages.py`, and the name to `all` and `[tool.uv.sources]` in the root `pyproject.toml`.
3. If its agent is new, give it the fewest possible actions in `AGENT_ACTIONS` in `shrike/gateway.py`. Permissions are never set by a package, so a package cannot give itself more.
4. If it runs a new program or container image, describe the allowed arguments in `shrike/toolspecs.py`.

Shrike imports only the packages listed in `packages.py`, so a scanned project cannot add one. If a package is not installed, its place in the report says so. Without `static` or `web`, a scan that needs them is incomplete. All packages carry the same version and require exactly that version of the core.

## Rules for a step

1. **Return an honest status.** `PASSED` means the check ran to completion and found nothing. `FAILED` means it ran and found problems. Use `ERROR` for a crash, timeout or unparseable output, `BLOCKED` when approval or configuration is missing, `SKIPPED` when out of scope and `UNSUPPORTED` when Shrike cannot assess the target. Everything except the first two and `COMPLETED` needs a `reason`.
2. **Never invent.** Findings come from tool output or observed behaviour. An LLM may explain, prioritize or propose, but its opinion alone never makes a finding `VERIFIED`. Leave `cvss` empty unless a source supplies it.
3. **Use the gateway.** No `subprocess`, sockets or HTTP in a step. Call `ctx.gateway.run(ToolRequest(...))` or `Sandbox`. Pass argument lists, never a shell string on the host.
4. **Let gateway exceptions propagate.** `ApprovalRequired`, `Denied`, `ToolUnavailable` and `Cancelled` are handled by the step runner, which pauses for the user or records the right status. Do not catch them broadly.
5. **Be idempotent and deterministic.** A step is run again from the start after an approval or crash. Requests must be identical each time because approvals are bound to the request's hash, so use no random names or timestamps in arguments.
6. **Treat the target as hostile and read-only.** Its code never runs on the host, its files are data, and its config must not weaken a scanner. Report suppressions in `coverage_gaps`. Never follow symlinks or junctions out of the target.
7. **Redact.** Store evidence with `ctx.evidence(...)`. Secrets must not appear in findings, evidence, logs or prompts.
8. **LLM text.** Skills (`skills.py`) are added to the trusted instructions, so they come only from Shrike's packages and `$SHRIKE_HOME/skills`, never from the project. Repository content, documents and tool output go in `untrusted`, never in `instructions`. Every step must do something useful, or report `SKIPPED`, when `LLMUnavailable` is raised.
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
| `sections/<step>/<file>` | `ReportSection` | Any step that wants a table of its own in the report |

## Phases

`discover` → `static` (parallel) → `plan` → `provision` → `dynamic` (parallel, limited) → `cleanup` (always) → `verify` → `report`

Steps of the same phase do not depend on each other. `shrike phases` lists them, and `shrike types` lists the kinds of testing.

## Choices that differ from the specification

The specification marks these as candidates. SQLite replaces PostgreSQL, because a local-first CLI should not need a database server. A small typed step runtime replaces LangGraph, because Temporal already owns state and control flow. The core is flat (`shrike/`) because the original repository was. Features are separate packages so that each can be developed, tested and built alone.
