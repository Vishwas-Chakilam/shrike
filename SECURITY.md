# Security

## Reporting a vulnerability

Report problems in Shrike privately. If you can open the Shrike repository on GitHub, go to its **Security** tab and choose **Report a vulnerability**. If you do not have access or do not see that option, contact the person who supplied Shrike to you.

Please include the Shrike version (`shrike --version`), what you did, what happened, and the impact. Do not include real secrets or customer data. Do not open an ordinary issue for a vulnerability.

## What Shrike defends against

Shrike reads and runs software that may be hostile. It assumes that these can be controlled by an attacker:

- every file in the scanned project, including its `shrike.yaml`, Dockerfile, Compose file and scanner settings
- requirements documents
- the running application, its responses and its container images
- everything a tool, an MCP server or a language model returns
- a coding assistant that uses Shrike's own server

It protects your computer, your credentials, your source code and the honesty of the report.

It trusts your user account, `$SHRIKE_HOME`, files you pass with `--config`, the programs on your `PATH`, Docker, the Temporal server, and the scanners and images it uses.

## How requests are controlled

An agent cannot run anything itself. It hands a structured request to the gateway (`shrike/gateway.py`), which works out from the actual arguments what the request would do. The gateway then applies a fixed policy: allow, ask or deny. Language model output is parsed as data against a schema and never reaches a command line without this check.

## Parts that others may talk to

- **Feature packages** are part of Shrike and run with the same rights as its core. Only the packages listed in `shrike/packages.py` are loaded, and what their agents may do is set in the gateway, not in the package. A scanned project cannot add one. Install wheels only from your own release, because Shrike is on no public index.
- **The dashboard** (`shrike dashboard`) only reads. It listens on 127.0.0.1, checks the `Host` header, and needs the secret link that the command prints. The link signs in one browser and is then worthless. Browsers send the resulting cookie to every port of 127.0.0.1, so another web server on this computer that you open in the same browser could read it. Stop the dashboard when you do not need it.
- **The assistant server** (`shrike assistant serve`) works over standard input and output, without a network port. It scans only the folders named when it is started. It cannot approve, cancel or configure anything, and it ignores actions you approved in advance for your own scans. An assistant that can also run commands on your computer can run `shrike` itself, which Shrike cannot prevent.
- **Skills** are advice added to a language model's instructions. They come from Shrike's packages and `$SHRIKE_HOME/skills`, never from the scanned project, and cannot grant an action or decide a finding. Read a skill before you add it.

## Security requirements

"Partly" means that something real is missing, as described.

| ID | Requirement | Status | How it is met, and what is missing |
| --- | --- | --- | --- |
| SEC-01 | Central authorization gateway | Partly | Scanners, containers and model calls need its permission. Some of Shrike's own fixed operations do not pass through it: starting the Temporal server, removing containers, exporting traces and reading secrets from OpenBao |
| SEC-02 | Least-privilege agent permissions | Met | Each agent has a fixed list of actions. Policy and approvals cannot extend it |
| SEC-03 | Deny-by-default tool access | Met | Unknown tools, subcommands, flags and actions are refused |
| SEC-04 | Isolated agent execution | Partly | Project code runs only in containers. Shrike's own agents and the host scanners run as ordinary processes under your account |
| SEC-05 | No unrestricted host shell | Met | The gateway starts only allowlisted programs, with argument lists and never through a shell |
| SEC-06 | Filesystem restrictions | Partly | Paths in requests must be inside the project, the scan's folder or Shrike itself, and writes only inside the scan's folder. Containers get read-only source. The operating system does not confine the host scanners |
| SEC-07 | Network egress restrictions | Partly | Containers have no network, or an internal one that reaches only the application. Approved installs, builds and target tests have full internet access. Host scanners are limited by their options, not by a firewall |
| SEC-08 | Prompt injection defenses | Partly | Untrusted text is fenced and labelled as data. A model can still be misled, so its output has no authority: it cannot verify or dismiss a finding, or authorize an action |
| SEC-09 | Short-lived authorization tokens | Met | Each grant works once, for one exact request, for 60 seconds. Grants exist only in memory inside Shrike's process |
| SEC-10 | Centralized secrets management | Partly | Configuration accepts only references to environment variables or OpenBao/Vault. Shrike does not store, rotate or revoke secrets |
| SEC-11 | Human approval for risky operations | Met | See the approvals table in [docs/usage.md](docs/usage.md#approvals). Without a person to ask, the action is blocked |
| SEC-12 | Tool and target allowlists | Partly | Tools and Shrike's own images are allowlisted, and those images are pinned by digest. A target is approved per request rather than kept on a list. Images that a project's tests need, such as `golang`, are named by tag, and downloading one needs approval |
| SEC-13 | Argument validation | Met | Every flag, path, mount, container option and Compose key is checked against an allowlist |
| SEC-14 | Sensitive data redaction | Partly | Evidence, reports, audit entries and prompts are masked by pattern, which can miss some secrets. Raw tool logs are masked when the scan writes its report, so they are readable while a scan runs, and after a crash until it is resumed. Secrets found in git history are named by commit and file, never quoted. Text inside screenshots is not masked |
| SEC-15 | Audit logging | Partly | Decisions, tool runs and answers are recorded (`shrike audit`). The log is an ordinary database that your account can change |
| SEC-16 | Emergency kill switch | Met | `shrike cancel --all` stops running tools and blocks new scans |
| SEC-17 | No direct agent-to-MCP execution | Met | Only calls written in your own configuration are made, through the gateway, in a container without network |
| SEC-18 | Resource limits | Partly | Containers have memory, CPU and process limits. Tools have time and output limits, and models have token and cost limits. Container logs rotate, and tools stop when less than 1 GiB is free on the disk that holds `$SHRIKE_HOME`. Host scanners have no memory or CPU limit, and a single container has no disk limit |
| SEC-19 | Malicious repository instructions | Partly | The project's settings cannot loosen policy, choose the model endpoint or add MCP servers, and its scanner ignore files are not used. It can narrow the scan's scope, with a warning at the start and in the report's coverage table |
| SEC-20 | Authorization independent of the model | Met | The policy is code, and no model output changes it |

## Known risks

- **Docker is powerful.** Anyone who can use Docker can usually control the computer. A container escape would defeat the isolation, so keep Docker updated and scan untrusted projects on a separate machine.
- **Approving a build or install runs third-party code with internet access** in a container. The build receives a copy of the project without the key files Shrike recognizes, and with made-up values in `.env` files.
- **Test accounts are used against Shrike's own copy of the application**, or against a target you approved. Shrike asks first, creates its own records only in its copy, and never guesses a password. Use accounts made for testing, never a real person's.
- **The project's own tests and CLI run on a full, read-only view of the project**, including real `.env` files, but in containers without network access.
- **A configured model provider receives parts of your source code.** Masking happens first, but use a provider you trust with your code.
- **The local Temporal server has no login.** It listens only on this computer, but other users of the same computer can reach it.
- **`$SHRIKE_HOME` is as private as your home folder.** Evidence and raw logs are not encrypted.
- **Reports can describe unfixed weaknesses.** Share them with care.
