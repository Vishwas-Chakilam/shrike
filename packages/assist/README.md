# shrike-assist

Two things: notes that make Shrike's own agents better at their work, and a way for AI coding assistants to use Shrike.

## Skills

A skill is a short Markdown file. When a step asks a language model something, the skills that fit the agent and the project
are added to its instructions. Without a configured model they are not used. This package brings 18: test design, APIs, web
pages, sign-in and access control, accessibility, performance, dependencies, infrastructure, AI features, and Django, Flask,
FastAPI, Express, Next.js, Spring Boot, Rails, Laravel and ASP.NET Core.

```bash
shrike skills list
shrike skills show flask-review
shrike skills add our-rules.md      # checks it, shows it, asks, and copies it to $SHRIKE_HOME/skills
shrike skills remove our-rules
```

```markdown
---
name: our-rules
description: How our team handles orders
agents: [verification, threat_modeling]
frameworks: [Flask]
---
- Every order belongs to one shop. A lookup without the shop's id is a defect.
```

| Setting | Meaning |
| --- | --- |
| `name` | Lower-case words joined by hyphens, the same as the file name |
| `description` | Up to 300 characters, shown in the list |
| `agents` | Who gets it. Today `verification`, `threat_modeling`, `functional`, `security`, `requirements` and `coordinator` ask a model |
| `frameworks`, `languages`, `app_types` | Optional. One match per setting is enough, and every setting given must match |

Rules that protect you:

- A skill is text in a prompt. It cannot give an agent a permission, change policy, approve anything or set a finding's status.
- Skills come from Shrike's packages and from `$SHRIKE_HOME/skills`, never from the scanned project. If that folder lies
  inside the scanned project, it is not used. To use a skill from a repository, read it and add it yourself.
- A file may have 6 KiB. One model call gets at most 12 KiB of skills and at most a tenth of its room. What does not fit is left out whole.
- Links, unknown settings, hidden characters and files that seem to hold a key are refused, with the reason.
- `shrike audit` shows, under `llm.skills`, which skills a scan used (with their SHA-256), left out or refused.

Skills are sent to your model provider, like the rest of the prompt.

## AI coding assistants

```bash
shrike assistant install --for claude-code --project path/to/project           # only shows the files
shrike assistant install --for claude-code --project path/to/project --write   # shows each file and asks
```

| `--for` | Files |
| --- | --- |
| `claude-code` | `.claude/skills/shrike/SKILL.md` and `.mcp.json` |
| `cursor` | `.cursor/rules/shrike.mdc` and `.cursor/mcp.json` |
| `agents-md` | A marked section in `AGENTS.md` |

Your other servers and text are kept, and links are not written through. A person has to confirm at a terminal. The server
entry holds paths of your computer, so keep it out of version control.

The assistant then starts `shrike assistant serve FOLDER...`, a Model Context Protocol server over standard input and output.
It supports protocol 2026-07-28 and the older 2025-11-25 and 2025-06-18.

| Tool | Does |
| --- | --- |
| `shrike_scan` | Starts a scan of a folder you named, one at a time |
| `shrike_status` | Progress, and what was not checked and why |
| `shrike_findings`, `shrike_finding` | The list, and one finding with evidence and advice |
| `shrike_compare` | What changed between two scans. A finding whose check did not run fully is "not confirmed", never "gone" |

What the server does not allow:

- There is no tool to approve, cancel, configure or read files. It scans exactly the folders on its command line and shows only
  scans of those folders.
- Its scans never ask, and ignore actions you approved in advance in your configuration. Whatever needs approval is blocked,
  and the assistant is told to ask you to run `shrike scan` yourself.
- If the project's `shrike.yaml` narrows a scan, every answer says so.
- Text from the project is masked, shortened and marked as data. A model can still be misled by it, so review what your
  assistant changes.

An assistant that can run commands on your computer can also run `shrike` itself, or edit your files. This server cannot
prevent that. Use the assistant's own permission settings for it.

When the assistant closes the server, a running scan pauses. Continue it with `shrike resume`. Each scan may spend up to
`llm.max_cost_usd`; `shrike assistant serve --max-cost 1 FOLDER` lowers that.
