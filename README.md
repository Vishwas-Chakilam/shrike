# Shrike

Shrike assesses the security and quality of your own software projects from the command line. It reads the project, runs security scanners and, when you allow it, starts the application in isolated containers to test how it behaves. It then writes a report that separates verified findings from unverified ones and lists everything that was not checked.

Shrike is a defensive tool. It does not exploit vulnerabilities and it does not change your source code. Use it only on software you own or have permission to test.

Shrike is proprietary software. See [LICENSE](LICENSE), and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for the components it uses.

## Install

You need Python 3.12 or later on Windows or Linux, plus these programs on your `PATH`:

| Program | Needed for |
| --- | --- |
| [Temporal CLI](https://docs.temporal.io/cli#install) | Every scan. Shrike starts a private local server when none is running |
| [Semgrep](https://semgrep.dev/docs/getting-started/), [Gitleaks](https://github.com/gitleaks/gitleaks), [Trivy](https://trivy.dev) and [OSV-Scanner](https://google.github.io/osv-scanner/) | The checks of the same name. Without one, its checks are blocked and the scan is incomplete |
| [Docker](https://docs.docker.com/get-started/get-docker/) | Standard and deep scans, to run the application and its tests. Version 28 or later, because older versions may not isolate the network fully |

Your release contains a wheel, `requirements.txt` and `SHA256SUMS`. Check the files (`sha256sum --check SHA256SUMS` on Linux), then install them into a virtual environment:

```bash
python -m pip install --require-hashes -r requirements.txt
python -m pip install --no-deps shrike-*.whl
```

PowerShell does not expand `*` here, so type the wheel's full name.

## Quick start

```bash
shrike init
shrike doctor
shrike scan path/to/project --mode quick
```

`doctor` lists anything that is missing. The scan ends by printing where the reports are. Start with `report.html` or `report.pdf`.

## Scan modes

| Mode | What it does |
| --- | --- |
| `quick` | Repository discovery, static analysis, secrets, dependencies and infrastructure configuration. Runs no project code |
| `standard` (default) | Adds a threat model, AI security review, requirements, the project's own tests, generated tests, HTTP and API checks, OWASP ZAP baseline, and browser, CLI and desktop checks |
| `deep` | Adds performance and load tests |

Useful options:

```bash
shrike scan . --only sast --only sca.osv       # just these checks
shrike scan . --brd requirements.pdf           # test against requirements (PDF, DOCX, Markdown or text)
shrike scan . --target-url https://staging.example.com   # also test a running application
shrike scan . --offline                        # no scanner may use the network
shrike scan . --format html --output ./out     # choose formats and copy the reports
```

Other commands: `status`, `findings`, `history`, `audit`, `report`, `resume`, `cancel` and `delete`. Each has `--help`. Ctrl+C pauses a scan, and `shrike resume` continues it without repeating finished steps. `shrike cancel --all` is a kill switch: it stops every scan and refuses new ones until `shrike cancel --clear`.

## Approvals

Shrike asks before it does any of these:

| Action | Name for `--approve` |
| --- | --- |
| Download the project's dependencies | `install_dependencies` |
| Build a container image for the project or its desktop test, which runs build commands with internet access | `build_image` |
| Pull a container image that is not one of Shrike's own | `pull_image` |
| Contact the `--target-url` application | `external_target` |
| Run a load test | `load_test` |

Each answer covers one exact request. You can answer at the prompt, or from another terminal:

```bash
shrike questions
shrike answer approve QUESTION_ID --note "Agreed with the team"
```

With `--non-interactive`, or when the `CI` variable is set, Shrike never waits. Anything that needs approval is reported as **blocked** and the scan as incomplete. Approve specific actions in advance with `--approve install_dependencies`. Changing source code and running arbitrary host commands are always refused.

[examples/github-actions.yml](examples/github-actions.yml) shows a pull request check.

## Configuration

Settings are read in this order, and later ones win:

1. Your own file, `$SHRIKE_HOME/shrike.yaml`, created by `shrike init`.
2. `shrike.yaml` in the scanned project. **Shrike does not fully trust this file**, because whoever wrote the project wrote it. Only `project`, `scan` and `report` are read. Everything else is ignored with a warning.
3. A file you pass with `--config`.
4. Command line options.

A project's file can still narrow a scan, for example with `scan.ui: false` or a different mode. Shrike prints a warning for each scan setting it changes, and the report lists every step this turns off. It cannot change `scan.interactive`, or turn off `scan.offline` if you turned it on.

See [examples/user-config.yaml](examples/user-config.yaml) and [examples/project-shrike.yaml](examples/project-shrike.yaml).

### Secrets

Configuration files hold references, never keys:

- `${NAME}` reads an environment variable.
- `openbao:secret/data/shrike#llm_key` reads one field from OpenBao or Vault. Set `BAO_ADDR` and `BAO_TOKEN`. The address must use HTTPS unless it is local.

### Language model (optional)

Shrike works without a model. Steps that depend on one are then simplified or skipped, and the report says so. To use an OpenAI-compatible provider, set `LLM_BASE_URL`, `LLM_API_KEY` and `LLM_MODEL`, then:

```bash
shrike config llm --input-price 1.0 --output-price 4.0 --max-cost 5
shrike config llm test
```

Prices are in US dollars per million tokens. Without them, unless the provider reports its own cost, the cost is shown as unknown and `--max-cost` cannot stop a scan. The `llm.max_tokens_total` limit still applies.

### Traces (optional)

Set `observability.otlp_endpoint` to an OTLP/HTTP address, such as `http://localhost:4318`, to send each finished scan to Grafana Tempo, Jaeger, Langfuse or another OpenTelemetry receiver. `observability.authorization` is a reference to the full `Authorization` header value. If the export fails, Shrike prints a warning and the scan result does not change.

### MCP servers (optional)

Standard and deep scans can call tools on MCP servers that you list under `mcp`. For each server you set the container image, the command, and the exact calls with their arguments. No agent or model can choose or change them. The server runs in a container without network access. With `mount_source: true` it can read the whole project, including any `.env` files.

Shrike stores each answer as evidence but does not interpret it, so an MCP tool never creates a finding.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | The scan is complete and nothing reached `--fail-on` (default `high`) |
| 1 | The scan failed or is incomplete. Findings may exist too, so read the report |
| 2 | A finding reached `--fail-on`, or the command line was wrong |
| 130 | Cancelled or interrupted |

False positives do not count towards `--fail-on`. Unverified findings do. Steps that are skipped or unsupported do not make a scan incomplete. The report names them, with the reason.

## Reports

`pdf`, `html`, `json` and `sarif` are written by default, and `csv` on request. The HTML report is one file with no scripts and no external requests. In SARIF, `security-severity` is the CVSS score when a tool supplied one. Otherwise it is a fixed number for the severity (critical 9.5, high 8.0, medium 5.5, low 2.0) and `severitySource` says `shrike-severity-mapping`.

Secrets are masked by pattern, which can miss some, and text inside screenshots is not masked. Check a report before you share it.

## Where data is kept

Scan data is stored in `$SHRIKE_HOME`, by default `~/.shrike`: Shrike's database, Temporal's database and log, and one folder per scan under `runs/` with evidence, raw tool logs and reports. Raw logs can contain sensitive data from your project. Docker images and the scanners' own caches are kept where those programs put them.

Shrike does not delete old scans by itself. `shrike delete SCAN_ID` deletes one, and `shrike delete --older-than 30` deletes every ended scan that started more than 30 days ago. Both ask first, unless you add `--yes`. One audit entry with the scan id stays behind, and so do Temporal's database and log. The local Temporal server keeps running after a scan so that paused scans can continue. To remove everything, stop that server first (its process id is in `$SHRIKE_HOME/temporal.pid`), then delete the folder.

## What leaves your computer

Shrike has no telemetry of its own. This is what it, and the programs it runs for you, send during a scan. Docker and the Temporal CLI are separate programs that may also contact their makers, for example to check for updates.

| Destination | What is sent | When |
| --- | --- | --- |
| OSV (`osv.dev`) | Names and versions of your dependencies | Dependency checks, unless `--offline` |
| Trivy's database registry | A download request | Dependency and infrastructure checks, unless `--offline` |
| Container registries | Image names | When an image is missing |
| Package registries, and whatever a project's build contacts | Package names, and anything the build itself sends | After you approve an install or a build |
| Your language model provider | Parts of your source code, documents and tool output, with known secret patterns masked | Only if you configure one. `--offline` does not turn this off |
| Your `--target-url` | Test requests | After you approve it |
| Your OpenTelemetry receiver | Step names, statuses, timings, finding counts, token counts and cost | Only if you configure one |
| Your OpenBao or Vault server | Requests for the secrets you reference | Only if you use such a reference |

## Known limitations

- No automated tool finds every problem. An empty report does not prove that software is secure or correct.
- Static analysis uses Shrike's bundled Semgrep rules for Python, JavaScript, TypeScript, Java and Go. Other languages get secret, dependency and infrastructure checks only.
- Dependency checks need a lockfile or pinned versions to be accurate.
- Existing test suites run for Python (pytest, unittest) and Node.js. Other runners, including Django's `manage.py test`, are reported as unsupported.
- Dynamic checks need a running application. Shrike uses the project's Compose file or Dockerfile, or generates a Dockerfile for common Python, Node.js and static projects. If the application cannot start, or needs real credentials, use `--target-url`.
- Python desktop programs are opened on a virtual screen. Electron applications are only read, to check their security settings. Other desktop frameworks are reported as unsupported.
- Performance numbers come from a limited container on your computer and do not predict production performance.
- Mobile applications are out of scope. macOS has not been tested.
- The PDF details at most 500 findings per group and shortens long text. The JSON report has all findings.

## Security

[SECURITY.md](SECURITY.md) describes how Shrike protects your computer, what it does not protect against, and how to report a problem.
