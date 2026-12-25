# Using Shrike

The reference for people who run Shrike. For a first look, start with the [README](../README.md).

- [Install](#install)
- [Scan modes](#scan-modes)
- [Test accounts and access rules](#test-accounts-and-access-rules)
- [Approvals](#approvals)
- [Configuration](#configuration)
- [Bill of materials and licences](#bill-of-materials-and-licences)
- [Use it from a coding assistant](#use-it-from-a-coding-assistant)
- [Exit codes](#exit-codes)
- [Reports](#reports)
- [Where data is kept](#where-data-is-kept)
- [What leaves your computer](#what-leaves-your-computer)
- [Known limitations](#known-limitations)

## Install

You need Python 3.12 or later on Windows or Linux, plus these programs on your `PATH`:

| Program | Needed for |
| --- | --- |
| [Temporal CLI](https://docs.temporal.io/cli#install) | Every scan. Shrike starts a private local server when none is running |
| [Semgrep](https://semgrep.dev/docs/getting-started/), [Gitleaks](https://github.com/gitleaks/gitleaks), [Trivy](https://trivy.dev) and [OSV-Scanner](https://google.github.io/osv-scanner/) | The checks of the same name. Without one, its checks are blocked and the scan is incomplete |
| [Docker](https://docs.docker.com/get-started/get-docker/) | Standard and deep scans, to run the application and its tests. Version 28 or later, because older versions may not isolate the network fully |

On Linux with an x86-64 processor, `sh scripts/install_scanners.sh` installs all of them except Docker, with fixed versions and checksums.

### From the source

With [uv](https://docs.astral.sh/uv/), in a clone of the repository:

```bash
uv sync --extra all
uv run shrike doctor
```

Put `uv run` before every `shrike` command, or activate `.venv`.

### From a release

Your release contains one wheel per package, `requirements.txt` and `SHA256SUMS`. Check the files (`sha256sum --check SHA256SUMS` on Linux). Then, in the folder that holds them, install everything into a virtual environment:

```bash
python -m pip install --require-hashes -r requirements.txt
python -m pip install --no-index --find-links . "shrike[all]"
```

`--no-index` matters. Shrike is not published anywhere, so any package with this name on a public index is not this one.

## Scan modes

| Mode | What it does |
| --- | --- |
| `quick` | Repository discovery, static analysis, secrets, dependencies and infrastructure configuration. Runs no project code |
| `standard` (default) | Adds a threat model, AI security review, requirements, the project's own tests, generated tests, HTTP and API checks, OWASP ZAP baseline, and browser, CLI and desktop checks |
| `deep` | Adds performance and load tests, and unusual input to the API |

Useful options:

```bash
shrike scan . --only sast --only sca.osv       # just these checks
shrike scan . --brd requirements.pdf           # test against requirements (PDF, DOCX, Markdown or text)
shrike scan . --target-url https://staging.example.com   # also test a running application
shrike scan . --offline                        # scanners, models and telemetry stay on this computer
shrike scan . --format html --output ./out     # choose formats and copy the reports
```

Run one kind of check with `--type`, for example `shrike scan . --type sast --type sca`. `shrike types` lists the types, their steps and whether they need Docker. To go phase by phase, use `--stop-after static`. Shrike still cleans up, verifies and reports. `shrike phases` explains the order.

`shrike dashboard` opens a private web page on your own computer with your scans, their live progress, findings with evidence and advice, and everything that was not checked. It only reads. Where you need to act, it shows the command to run. It listens on 127.0.0.1 only and needs the secret link that the command prints.

Other commands: `status`, `findings`, `history`, `audit`, `report`, `resume`, `cancel` and `delete`. Each has `--help`. Ctrl+C pauses a scan, and `shrike resume` continues it without repeating finished steps. `shrike cancel --all` is a kill switch: it stops every scan and refuses new ones until `shrike cancel --clear`.

## Test accounts and access rules

Set `test_account` in your own configuration and Shrike also tests the pages behind the login. Give it two with `test_accounts` and it checks your access rules: which endpoints answer signed out, as account A and as account B, and whether B is refused a record that A has just created. It uses only those two accounts and its own records, inside the sandbox, and asks you before it signs in. Without two accounts the report says what was not tested. Passwords are given as references, see [Secrets](#secrets).

Shrike also follows whole journeys: it signs in and out, and creates, reads, changes and deletes a record through the application's own API. It works these journeys out from the OpenAPI description. They write data, so they run only in the sandbox and never against `--target-url`.

### Settings of your application

Shrike makes up passwords and keys that the application asks for, and lists them in the report. If the application needs a real value, or creates its first login from one, set it in your terminal with `SHRIKE_APP_` in front of its name, and use the same value for the test account:

```bash
export SHRIKE_APP_ADMIN_PASSWORD="a-test-value"     # PowerShell: $env:SHRIKE_APP_ADMIN_PASSWORD = "a-test-value"
```

If the application does not start and its log names a missing setting, Shrike asks you for it by name. Stop the scan with Ctrl+C, set the variable, run `shrike resume SCAN_ID` and approve.

Shrike asks before it hands these values over, and masks them in logs and reports, except values under 6 characters and plain words such as `production`. Only the application's containers get them, and those have no internet access. Use test values, never production ones.

## Approvals

Shrike asks before it does any of these:

| Action | Name for `--approve` |
| --- | --- |
| Download the project's dependencies | `install_dependencies` |
| Build a container image for the project or its desktop test, which runs build commands with internet access | `build_image` |
| Pull a container image that is not one of Shrike's own | `pull_image` |
| Contact the `--target-url` application | `external_target` |
| Run a load test | `load_test` |
| Sign in with your test accounts, or give the application your `SHRIKE_APP_` settings | `provide_credentials` |

Each answer covers one exact request. You can answer at the prompt, or from another terminal:

```bash
shrike questions
shrike answer approve QUESTION_ID --note "Agreed with the team"
```

With `--non-interactive`, or when the `CI` variable is set, Shrike never waits. Anything that needs approval is reported as **blocked** and the scan as incomplete. Approve specific actions in advance with `--approve install_dependencies`. Changing source code and running arbitrary host commands are always refused.

### Build pipelines

`shrike ci init` writes a pull request pipeline for GitHub, GitLab or Azure. You fill in where your Shrike release is, because Shrike is on no package index, and you provide a Linux runner with the scanners. `shrike ci summary` writes a short Markdown result that names what was not tested, and `shrike ci gate` judges a finished scan again, for example only by findings that an earlier scan of the same project did not have, or with `--require func.existing` for checks that must have given a result.

## Configuration

Settings are read in this order, and later ones win:

1. Your own file, `$SHRIKE_HOME/shrike.yaml`, created by `shrike init`.
2. `shrike.yaml` in the scanned project. **Shrike does not fully trust this file**, because whoever wrote the project wrote it. Only `project`, `scan` and `report` are read. Everything else is ignored with a warning.
3. A file you pass with `--config`.
4. Command line options.

A project's file can still narrow a scan, for example with `scan.ui: false` or a different mode. Shrike prints a warning for each scan setting it changes, and the report lists every step this turns off. It cannot change `scan.interactive`, or turn off `scan.offline` if you turned it on.

See [examples/user-config.yaml](../examples/user-config.yaml) and [examples/project-shrike.yaml](../examples/project-shrike.yaml).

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

Prices are in US dollars per million tokens. `--max-cost` is a hard limit, so it needs both prices: without them no request is sent. Use 0 for a model on your own computer. If you set neither prices nor a limit, the cost is shown as unknown and only `llm.max_tokens_total` limits a scan. If a scan crashes during a request, that request keeps counting at its highest possible cost, because the provider may have billed it.

### Traces (optional)

Set `observability.otlp_endpoint` to an OTLP/HTTP address, such as `http://localhost:4318`, to send each finished scan to Grafana Tempo, Jaeger, Langfuse or another OpenTelemetry receiver. `observability.authorization` is a reference to the full `Authorization` header value. If the export fails, Shrike prints a warning and the scan result does not change.

### MCP servers (optional)

Standard and deep scans can call tools on MCP servers that you list under `mcp`. For each server you set the container image, the command, and the exact calls with their arguments. No agent or model can choose or change them. The server runs in a container without network access. With `mount_source: true` it can read the whole project, including any `.env` files.

Shrike stores each answer as evidence but does not interpret it, so an MCP tool never creates a finding.

### Skills

Shrike's agents use short, reviewable notes called skills, such as `flask-review`, when they ask a language model. `shrike skills` lists them and adds your own. A skill is advice and can never grant a permission or decide a finding.

## Bill of materials and licences

`shrike scan PATH --type licenses` makes a CycloneDX bill of materials and compares the licences of your dependencies with a policy you can change. `shrike sbom --output bom.cdx.json` exports the list of a finished scan. Unknown licences and files it could not read are named, never counted as fine. This is information, not legal advice.

## Use it from a coding assistant

`shrike assistant install --for claude-code` (or `cursor`, `agents-md`) shows what it would add to a project so that your coding assistant can start scans, read findings and compare after a fix. Add `--write` to do it. The assistant can only scan folders you name there, and it cannot approve anything through Shrike's server. An assistant that can also run commands on your computer can run `shrike` itself, which Shrike cannot prevent.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | The scan is complete and nothing reached `--fail-on` (default `high`) |
| 1 | The scan failed or is incomplete. Findings may exist too, so read the report |
| 2 | A finding reached `--fail-on`, or the command line was wrong |
| 3 | What ran is clean, but it was not a full scan: `--stop-after` left phases out, or a type you asked for had nothing to check |
| 130 | Cancelled or interrupted |

False positives do not count towards `--fail-on`. Unverified findings do. Steps that are skipped or unsupported do not make a scan incomplete. The report names them, with the reason.

## Reports

Deep scans also send unusual but harmless input to your API, based on its OpenAPI description, and report server errors, hangs and answers that contradict the description, each with a small request that reproduces it.

Every scan is compared with the previous completed scan of the same folder. A finding counts as fixed only if its check ran properly again. `shrike compare` prints the same comparison, and in a build pipeline its exit code 2 means a new finding reached `--fail-on`.

Every report shows which parts of well-known testing standards the scan covered: OWASP Top 10, API Security Top 10, LLM Top 10, WSTG, ASVS and the CWE Top 25, plus the usual kinds of testing. Each item is marked as issues found, checked, partly checked, not checked or needing a person, with what is missing. `shrike standards [SCAN_ID]` prints the same tables for a past scan. This is an estimate and not an audit.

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
| Your language model provider | Parts of your source code, documents and tool output, with known secret patterns masked | Only if you configure one. With `--offline`, only a model on this computer is used |
| Your `--target-url` | Test requests | After you approve it |
| Your OpenTelemetry receiver | Step names, statuses, timings, finding counts, token counts and cost | Only if you configure one. With `--offline`, only a receiver on this computer |
| Your OpenBao or Vault server | Requests for the secrets you reference | Only if you use such a reference |

## Known limitations

- No automated tool finds every problem. An empty report does not prove that software is secure or correct.
- Static analysis uses Shrike's bundled Semgrep rules for Python, JavaScript, TypeScript, Java and Go. Other languages get secret, dependency and infrastructure checks only.
- Dependency checks need a lockfile or pinned versions to be accurate.
- Existing test suites run for pytest, unittest, Django, node:test, Jest, Vitest, Mocha, Playwright, Go, Cargo, Maven, Gradle, .NET, RSpec and Minitest. Any other `npm test` gives an exit code only. Cypress, Playwright component tests, PHPUnit, Ruby test-unit and Android tests are not supported.
- Playwright suites run in Chromium only, with Shrike's version of Playwright, and only when the scan started the application. Django tests that need PostgreSQL or MySQL are blocked.
- Code coverage is measured for Python and Node.js suites that have a coverage tool. It is shown as a number and never decides whether a test passes.
- Command-line checks cover Python and Node.js programs. For Go, Rust, Java and .NET, only the project's own tests run.
- Whether data survives a restart of the application is not tested.
- Known flaws of system packages in container images that have no update yet are one finding of low severity, whatever their own rating is. The finding names the packages and ratings.
- Findings in container images stay unverified, because no second tool confirms them.
- Dynamic checks need a running application. Shrike uses the project's Compose file or Dockerfile, or generates a Dockerfile for common Python, Node.js and static projects. If the application cannot start, or needs real credentials, use `--target-url`.
- Python desktop programs are opened on a virtual screen. Electron applications are only read, to check their security settings. Other desktop frameworks are reported as unsupported.
- Performance numbers come from a limited container on your computer and do not predict production performance.
- Mobile applications are out of scope. macOS has not been tested.
- The PDF details at most 500 findings per group and shortens long text. The JSON report has all findings.
