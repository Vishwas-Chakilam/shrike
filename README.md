<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/banner-dark.svg">
  <img src="docs/media/banner-light.svg" alt="Shrike. Tests your own software before someone else does." width="760">
</picture>

[![CI](https://github.com/Vishwas-Chakilam/shrike/actions/workflows/ci.yml/badge.svg)](https://github.com/Vishwas-Chakilam/shrike/actions/workflows/ci.yml)
[![MIT licence](https://img.shields.io/badge/licence-MIT-2EA44F)](LICENSE)
![Python 3.12 or later](https://img.shields.io/badge/python-3.12%2B-3776AB)
![Windows and Linux](https://img.shields.io/badge/runs%20on-Windows%20%7C%20Linux-555)
![Beta](https://img.shields.io/badge/status-beta-E8A33D)

**Open source security and quality testing for your own projects. One command, on your own computer, and an honest answer about what it could not check.**

[Quick start](#quick-start) · [A real result](#a-real-result) · [What it tests](#what-it-tests) · [How it works](#how-it-works) · [Usage guide](docs/usage.md) · [Roadmap](docs/roadmap.md)

</div>

![A quick scan of the sample web shop in the terminal, from reading the code to the finished report](docs/media/terminal.gif)

## Why Shrike

A scanner reads your code. A test suite runs your application. A review asks whether both were enough. Shrike does all three in one command, and puts the answers in one report.

- **One tool instead of ten.** It runs code, secret, dependency, licence and container scanners, starts your application in a sandbox, and tests its API, pages, access rules and speed. You get one report without duplicates.
- **Evidence, not guesses.** A finding is called *verified* only when something was observed or two independent tools agree. Everything else is marked for a person to review.
- **Honest gaps.** A check that was skipped, blocked or crashed is never shown as passed. Every report starts with what was not checked.
- **Safe by design.** It never changes your source code. Your application runs in containers without internet access, and every risky action needs your approval.
- **Free to use, change and build on.** Shrike is open source under the MIT licence, also for commercial work. No account, no telemetry, no paid tier.
- **Works without an AI model, better with one.** Any OpenAI-compatible provider can help with planning, test ideas and explanations. It can never approve an action or decide that something is safe.

## Quick start

You need Python 3.12 and, for tests of the running application, [Docker](https://docs.docker.com/get-started/get-docker/). [Install](docs/usage.md#install) lists the scanners.

```bash
git clone https://github.com/Vishwas-Chakilam/shrike.git
cd shrike
uv sync --extra all          # uv: https://docs.astral.sh/uv/
uv run shrike doctor         # says what is missing, and how to get it
```

Then point it at a project:

```bash
uv run shrike scan path/to/project --mode quick    # reads the code only, about a minute
uv run shrike scan path/to/project                 # also starts the application and tests it
uv run shrike dashboard                            # look at the results in your browser
```

No project at hand? `tests/fixtures/webshop` is a small shop with planted mistakes.

## A real result

`tests/fixtures/webshop` has mistakes planted on purpose. One deep scan verified 25 problems in it, without an AI model. Each part of Shrike found something that the others cannot see:

| Found by | For example | Severity |
| --- | --- | --- |
| Reading the code | `shop/api.py:31` builds a system command from request data. Two tools agree | critical |
| Checking dependencies | PyYAML 5.3.1 is pinned, and has a published flaw | critical |
| Asking the running API | `/api/customers` answers without signing in, although its description requires it | high |
| Sending unusual input | `POST /api/orders` fails with a server error for deeply nested JSON | medium |
| Running the project's own tests | An order of exactly 50 does not ship free | medium |
| Putting it under load | Answers are 116 times slower with 20 requests at a time | medium |
| Opening the pages | Form fields on `/contact` have no label for screen readers | medium |

Every finding comes with its evidence, such as the request and the answer, and with advice on how to fix it.

## See the results

![The dashboard: overview, list of findings, one finding with evidence and fix, and the page with everything that was not checked](docs/media/dashboard.gif)

`shrike dashboard` is a private page on your own computer. It only reads. The same results are written as PDF, HTML, JSON, SARIF and CSV.

| Report | Coverage of testing standards |
| --- | --- |
| ![First page of a report, with severity counts and what was not checked](docs/media/report.png) | ![Table that shows which parts of the OWASP Top 10 were checked, partly checked or not checked](docs/media/standards.png) |

[Watch a scan, its report and the dashboard (video, 56 seconds)](docs/media/demo.mp4)

## What it tests

| Kind | What Shrike does | `--type` |
| --- | --- | --- |
| **Code** (SAST) | Semgrep with Shrike's own rules, built-in Python checks, review of AI and agent code | `sast` `ai` |
| **Secrets** | Leaked keys in the files and in the whole git history | `secrets` |
| **Dependencies** (SCA) | Known flaws through OSV and Trivy, a CycloneDX bill of materials, licences against your policy | `sca` `licenses` |
| **Containers and infrastructure** | Dockerfile, Compose, Kubernetes and Terraform settings, known flaws in the built image | `iac` `container` |
| **Running application** (DAST) | HTTP security settings, sessions, OWASP ZAP baseline | `dast` |
| **API** | Behaviour against its OpenAPI description, wrong and unusual input, GraphQL | `api` `fuzz` |
| **Access rules** | With two test accounts: can one user read what belongs to another? | `api` `web` |
| **Web pages** | Forms, links, errors, small screens and accessibility in a real browser | `web` `accessibility` |
| **Features** | Your existing test suites, generated tests, whole journeys, command-line and desktop programs | `functional` `cli` `desktop` |
| **Speed** | Load, stepped load and endurance, in deep scans | `performance` |
| **Design** | STRIDE threat model, and requirements from your document traced to tests | `threat-model` `requirements` |
| **Change** | What is new, fixed or still open since the last scan | `regression` |

Every report also shows how far this covers the OWASP Top 10, API Top 10, LLM Top 10, WSTG, ASVS and the CWE Top 25.

```bash
shrike scan . --type sast --type secrets     # only these kinds
shrike scan . --stop-after static            # phase by phase
shrike scan . --mode deep                    # everything, with load tests
shrike scan . --brd requirements.pdf         # test against your requirements
```

| Mode | Runs |
| --- | --- |
| `quick` | Everything that only reads the project |
| `standard` | Also starts the application and tests it. This is the default |
| `deep` | Also load tests and unusual input to the API |

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/architecture-dark.svg">
  <img src="docs/media/architecture-light.svg" alt="Agents request actions, the gateway allows, asks or denies them, tools run in containers, and evidence decides what the report says">
</picture>

1. **Discover** the languages, frameworks, endpoints and tests of the project.
2. **Scan** the code, history, dependencies and configuration.
3. **Plan** which further checks make sense.
4. **Start** a copy of the application in a sandbox, and **test** it.
5. **Verify** each finding, compare with the last scan, and **report**.

An agent cannot run anything itself. It asks the gateway, which checks the exact request against a fixed policy: allow, ask you, or deny. Scans run on [Temporal](https://temporal.io), so a crash or a closed terminal loses nothing: `shrike resume` goes on where it stopped.

<details>
<summary><b>What Shrike may do on its own, and what it asks you first</b></summary>

| Without asking | Only with your approval | Never |
| --- | --- | --- |
| Read the project | Download its dependencies | Change your source code |
| Run scanners | Build its container image | Run a command that is not on its list |
| Run tests in containers without internet access | Contact a `--target-url` | Mount your files with write access into a container |
| Write its report | Sign in with a test account, or run a load test | Let a model approve an action |

Approve in advance for unattended runs, for example `--approve build_image`. Otherwise the check is reported as blocked.
</details>

<details>
<summary><b>Is it for me? Questions people ask</b></summary>

**Do I need an API key?** No. Every check runs without a model, some of them in a simpler form. With one, Shrike also reviews findings and proposes more tests.

**Does my code leave my computer?** Not by itself. With `--offline`, scanners, models and telemetry stay on this computer. Without it, vulnerability databases see package names, and a remote model that you configured sees parts of your code.

**Is it a penetration test?** No. Shrike tests your own software the way a careful engineer would, and does not exploit what it finds. A specialist can go deeper.

**Can I use it as the only gate before a release?** Not yet. Use it next to your review, and read the page that lists what was not checked. The [roadmap](docs/roadmap.md) says what is missing.
</details>

## Fits into your work

```yaml
# One step of the pipeline that `shrike ci init` writes for you
- run: shrike scan . --mode quick --fail-on high --non-interactive
```

| | |
| --- | --- |
| **Pull requests** | `shrike ci init` writes a pipeline for GitHub, GitLab or Azure. `shrike ci summary` and `shrike ci gate` report and decide |
| **Coding assistants** | `shrike assistant install --for claude-code` (or `cursor`, `agents-md`) lets your assistant start scans and read findings. It cannot approve anything |
| **Your team's knowledge** | `shrike skills` adds short notes that guide a configured model, such as how your framework is meant to be used |
| **Before and after a fix** | `shrike compare` shows what is new, fixed and still open |

## Made of packages

Every feature is a package with its own code, tests and README. You can work on one without touching the others. [docs/architecture.md](docs/architecture.md) shows how to add your own.

| Package | Contents |
| --- | --- |
| [static](packages/static) | Code, secrets, dependencies, infrastructure, container images |
| [supply](packages/supply) | Bill of materials and licences |
| [web](packages/web) | Sandbox, API, access rules, HTTP security, browser |
| [tests](packages/tests) | Existing and generated tests, journeys, CLI, desktop, load |
| [quality](packages/quality) | Unusual input, comparison with earlier scans |
| [requirements](packages/requirements) | Requirements, traceability, threat model |
| [standards](packages/standards) | Coverage of testing standards |
| [dashboard](packages/dashboard) | The local web page |
| [ci](packages/ci) | Build pipelines |
| [assist](packages/assist) | Skills, and the server for coding assistants |
| [mcp](packages/mcp) | Your own MCP tools |

## Good to know

- Use Shrike only on software you own or may test. It is a defensive tool: it does not exploit what it finds.
- It has no telemetry. [What leaves your computer](docs/usage.md#what-leaves-your-computer) lists every connection.
- It is a beta for supervised use. No tool finds everything, and an empty report does not prove that software is secure. Read the [known limitations](docs/usage.md#known-limitations).
- [SECURITY.md](SECURITY.md) explains how Shrike protects your computer, where that protection ends, and how to report a problem.

## Contributing and licence

Contributions are welcome: a false alarm you report, a missed problem, a rule for your language, or a whole new package. [CONTRIBUTING.md](CONTRIBUTING.md) gets you from a clone to a tested change. [CHANGELOG.md](CHANGELOG.md) lists what is new.

Shrike is released under the [MIT licence](LICENSE). See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for the components it uses, which have their own licences.
