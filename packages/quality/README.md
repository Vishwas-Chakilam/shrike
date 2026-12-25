# shrike-quality

Two checks for Shrike, and one command.

| Step | Runs in | What it does |
| --- | --- | --- |
| `quality.robustness` | `deep` scans, or any mode with `--type fuzz` or `--type api` | Sends unusual but harmless input to your API and reports what breaks |
| `quality.regression` | every scan | Compares the scan with the previous completed scan of the same folder |

## Robustness

The step reads the project's OpenAPI description, or the one the running application serves, and derives inputs from it:
boundary numbers and dates, empty and very long values, unusual characters, wrong types, missing and extra fields, deeply
nested JSON, and random combinations. The seed is fixed, so the same description always gives the same inputs.

It reports server errors, connections closed without an answer, requests that hang, invalid JSON, and answers that contradict
the description. A failure must happen again before it becomes a finding. The step then looks for a smaller input that still
fails, and stores that request and its response as evidence, with known secret patterns masked.

Limits:

- It tests only the copy of the application that Shrike starts in its sandbox, never `--target-url`.
- It sends no attack payloads. It skips DELETE and every operation whose path, `operationId` or summary suggests that it
  removes data, logs out or has effects outside the API. The report lists what was skipped.
- It sends at most 3,000 requests, 25 a second, for 8 minutes. Every operation gets a fair share of both, and the report names
  the operations that were cut short.
- It does not sign in, so operations behind a login are reported as not tested.
- Only path and query parameters and JSON bodies are varied. Required headers are sent with their example value.
- If the application stops answering, the step ends with an error that names the last request.
- A failure for a kind of input that `api.contract` also tests becomes a failed test case here, not a second finding.

## Regression

The step lists findings that are new, fixed and still open, and tests that passed last time and fail now. It never adds findings
of its own, and it is skipped when there is no earlier completed scan.

A finding counts as fixed only if the step that found it ran properly this time. Otherwise it is listed as not checked again.
In the same way, a finding is new only if its step ran properly last time. Differences in mode and scope are named. If the target
URL changed, results from the running application are not compared, because they describe two different applications.

## `shrike compare`

```bash
shrike compare                       # the latest scan and the completed one before it
shrike compare OLD NEW               # two scans, by id or unique prefix
shrike compare --fail-on medium --json
```

| Exit code | Meaning |
| --- | --- |
| 0 | No new finding reached `--fail-on` (default `high`) |
| 1 | The scans could not be compared, or a check that worked in OLD broke in NEW and may hide new problems |
| 2 | A new finding reached `--fail-on`, or the command line was wrong |

Findings that were already there do not fail a build. Without an earlier completed scan there is nothing to compare, so the first
run in CI exits with 1.
