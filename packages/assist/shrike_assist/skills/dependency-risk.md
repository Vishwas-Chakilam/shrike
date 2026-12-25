---
name: dependency-risk
description: Explaining vulnerable dependencies and choosing an update
agents: [verification]
---
- Say how the package gets in: declared directly, or brought by another one. For the second kind, updating the parent is often
  the real fix.
- Recommend the smallest fixed version given in the finding, and mention when it crosses a major version. Never invent a
  version, an advisory number or a score.
- Separate what is known from what is likely. Whether the vulnerable function is reached is usually not visible in a manifest,
  so say that it was not checked.
- Development-only packages still run on developers' computers and in the build, but do not face users.
- If no fix exists, the options are to avoid the affected feature, limit the input that reaches it, or replace the package.
- A lockfile must change together with the manifest. Otherwise the old version is installed again.
