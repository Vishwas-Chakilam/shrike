# shrike-ci

Runs Shrike in a build pipeline and summarises the result for a pull request.

## Write a pipeline

```bash
shrike ci init --provider github     # or gitlab, azure
```

This prints the file and asks before it writes `.github/workflows/shrike.yml`, `.gitlab-ci.yml` or `azure-pipelines.yml` in the current folder or in `--project`. `--yes` skips the question. An existing file is kept unless you add `--force`, which replaces all of it.

The pipeline does not work until you do two things:

1. **Fill in `SHRIKE_WHEELS`**, a directory on the runner with a Shrike release: its wheels, `requirements.txt` and `SHA256SUMS`. Shrike is private and on no package index, so `pip install shrike` would fetch nothing, or something that is not Shrike. The pipeline checks the checksums and installs these files only.
2. **Provide a Linux runner** of your own with Python 3.12, the Temporal CLI and the scanners that `shrike doctor` lists. Hosted runners do not have them. Run one job at a time on each machine, because jobs would share the local Temporal server.

Do not run your own runners for pull requests from people you do not trust. Anyone who can change the pipeline file in a pull request can run commands on the runner.

The pipelines get read access to the code only, contain no secrets and do not leave the checkout token in `.git/config` (on GitLab this needs a recent runner). A pull request cannot switch checks off in its own `shrike.yaml`. To leave checks out, change the `scan:` line in the pipeline.

`--mode quick` (default) runs no project code. `--mode standard` needs Docker and stays incomplete, so the job fails, until you add the two `--approve` options that a comment in the file explains.

On Azure Repos, also add the pipeline as a build validation policy, because the `pr` setting is ignored there.

## Summarise a scan

```bash
shrike ci summary                                     # print the latest scan's summary
shrike ci summary SCAN_ID --output summary.md
shrike ci summary --output "$GITHUB_STEP_SUMMARY"     # added to the job's page
```

The Markdown has the result, the number of findings per severity, the 20 worst findings and what was not tested. Text from the project cannot form links, HTML, mentions or issue references. The size stays below GitHub's limit for a comment. Shrike does not post it: that would need a token with write access.

The command ends with 0 when the summary was written, whatever the scan found.

## Judge a scan again

`shrike scan --fail-on high` already ends with the right exit code, and the pipelines use that. `shrike ci gate` judges a scan that has ended by other rules:

```bash
shrike ci gate SCAN_ID --fail-on medium
shrike ci gate SCAN_ID --new-only --baseline EARLIER_SCAN_ID
shrike ci gate SCAN_ID --allow-incomplete
shrike ci gate SCAN_ID --require sast --require func.existing
```

The baseline must be an earlier scan of the same folder and the same `--target-url`. If the project has moved, add `--moved`.
`--require` names checks that must have given a result, by step (`shrike phases` lists them). A skipped or unsupported check
then fails the gate.

| Code | Meaning |
| --- | --- |
| 0 | Passed |
| 1 | The scan is incomplete, failed or has not ended |
| 2 | A finding reached `--fail-on`, or the command line was wrong |
| 3 | Nothing was found, but the scan was narrowed |
| 130 | The scan was cancelled |

`--allow-incomplete` turns codes 1 and 3 into 0 or 2, depending on the findings. It never lets a scan pass that was cancelled, failed, has not ended or checked nothing.

With `--new-only`, a finding is known only if the baseline had it at `--fail-on` or above and not as a false positive. A finding that the baseline missed because its check did not run counts as new. `shrike compare` is less strict about this and explains more. Both scans must be in the same `$SHRIKE_HOME`. The generated pipelines use a new one for each job, so they cannot use `--new-only` as they are.
