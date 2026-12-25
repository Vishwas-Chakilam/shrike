# Sample projects for the end-to-end tests

| Project | Purpose |
| --- | --- |
| `webshop` | Realistic web shop with deliberate weaknesses, a failing test and one unimplemented requirement |
| `cleanapp` | Well-written equivalent. Anything of low severity or above that is reported here is a false positive |
| `notes-cli` | Command that shows a traceback when its input is not a number |
| `taskboard` | Task list behind a login without known faults, to test journeys of several requests |
| `hostile` | Tries to switch off the scanners, loosen the policy, redirect the LLM and escape the sandbox |

Never install or run these outside a container. `tests/test_e2e.py` copies them to a temporary directory and adds
what must not be committed: secrets, links, odd file names, and huge or malformed files.

`<project>.expected.json` lists what a scan has to find. Every key of an entry must match:

- `category`, `cwe`: any of the listed values
- `file`: path in the project. `near`: text whose line must be within three lines of the finding
- `text`: regular expression for the title, rule, URL, package and advisory together
- `scans`: the scan modes that can find it. Without it, every mode can

`must` entries count towards recall. `allowed` entries are true but not essential. `must_not` entries are known
traps. Everything else is listed as unexpected, and for `cleanapp` it fails the test.
