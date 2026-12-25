"""`shrike ci`. Shrike's command line imports this file while it is still loading, so do not import that from here."""

from __future__ import annotations

import os
import sys
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer

from shrike.contracts import Severity
from shrike.orchestration.display import markup, safe, say
from shrike.orchestration.runner import LIMITED, is_finished
from shrike.paths import is_remote, same_folder
from shrike.store import Store
from shrike_ci import gate as gates
from shrike_ci import pipeline

app = typer.Typer(help="Run Shrike in a build pipeline.", no_args_is_help=True, rich_markup_mode=None)
SHOWN = 20
UNREADABLE = "The scan could not be read. Another version of Shrike may have written it"


class Provider(StrEnum):
    GITHUB = "github"
    GITLAB = "gitlab"
    AZURE = "azure"


class PipelineMode(StrEnum):
    QUICK = "quick"
    STANDARD = "standard"


ScanId = Annotated[str | None, typer.Argument(metavar="[SCAN_ID]", help="Scan id or unique prefix. Default: latest")]


def _fail(message: str) -> typer.Exit:
    say(f"[red]Error:[/red] {markup(message)}", error=True)
    return typer.Exit(1)


def _pick(store: Store, prefix: str | None, option: str = "SCAN_ID") -> str:
    scans = [row["scan_id"] for row in store.scans()]
    if prefix is None:
        if not scans:
            raise _fail("No scans yet. Start one with: shrike scan PATH")
        return str(scans[0])
    matches = [scan_id for scan_id in scans if prefix and scan_id.startswith(prefix.lower())]
    if len(matches) != 1:
        raise typer.BadParameter("More than one scan matches, use more characters" if matches else "No scan has that id",
                                 param_hint=option)
    return str(matches[0])


@app.command()
def init(
    provider: Annotated[Provider, typer.Option(help="Where the pipeline runs")] = Provider.GITHUB,
    project: Annotated[Path, typer.Option(help="Root folder of the repository")] = Path("."),
    mode: Annotated[PipelineMode, typer.Option(help="How deep each scan goes. Quick runs no project code")]
        = PipelineMode.QUICK,
    yes: Annotated[bool, typer.Option("--yes", help="Do not ask. Needed when there is no terminal")] = False,
    force: Annotated[bool, typer.Option("--force", help="Replace the whole file if there is one")] = False,
) -> None:
    """Write a pipeline file that runs Shrike on pull requests. Shows it and asks first."""
    if is_remote(str(project)) or not project.is_dir() or pipeline.is_link(project):
        raise typer.BadParameter("must be a local directory, not a link or share", param_hint="--project")
    content = pipeline.text(provider.value, mode.value)
    print(content)  # the file itself, so it can also be piped or copied
    try:
        path = pipeline.check_place(project.resolve(), provider.value, force)
    except FileExistsError as error:
        raise _fail(f"{error}. Nothing was written. Copy what you need from the text above into it, or replace "
                    "the whole file with --force") from None
    except OSError as error:
        raise _fail(f"{error}. Nothing was written") from None
    if not yes:
        if not sys.stdin.isatty():
            raise _fail("Nothing was written. Add --yes to write the file without being asked")
        if not typer.confirm(f"{'Replace' if path.exists() else 'Write'} {safe(path)}?"):
            say("Nothing was written.")
            return
    try:
        pipeline.write(path, content, force)
    except OSError as error:
        raise _fail(f"The file could not be written: {error}") from None
    say(f"Wrote {markup(path)}")
    say("It cannot run yet. Fill in SHRIKE_WHEELS, a directory with a Shrike release, because Shrike is on no package "
        "index. Then check the runner that the file asks for. The comments at the top explain both.")
    if provider is Provider.AZURE:
        say("For Azure Repos, also add the pipeline as a build validation policy. Otherwise pull requests do not start it.")
    if mode is PipelineMode.STANDARD:
        say("A standard scan stays incomplete, and the job fails, until you approve its builds. See the comment above "
            "the scan command.")


@app.command()
def summary(
    scan_id: ScanId = None,
    output: Annotated[Path | None, typer.Option(help="File to write. Default: print it. The file that "
                                                "GITHUB_STEP_SUMMARY names is added to")] = None,
    force: Annotated[bool, typer.Option("--force", help="Replace the file if it has content")] = False,
) -> None:
    """Write a short Markdown summary for a pull request. The exit code says only whether that worked."""
    from shrike_ci.summary import markdown  # loads the report code, which every other command would wait for

    store = Store()
    chosen = _pick(store, scan_id)
    try:
        content = markdown(store, chosen)
    except ValueError:
        raise _fail(UNREADABLE) from None
    if output is None:
        print(content)
        return
    step_file = os.environ.get("GITHUB_STEP_SUMMARY")
    add = bool(step_file) and output.absolute() == Path(step_file or "").absolute()
    if is_remote(str(output)) or pipeline.is_link(output) or (output.exists() and not output.is_file()):
        raise typer.BadParameter("must be a local file, not a link, share or directory", param_hint="--output")
    if output.exists() and output.stat().st_size and not add and not force:
        raise _fail(f"{output} already has content. Replace it with --force")
    try:
        with output.open("a" if add else "w", encoding="utf-8", newline="\n") as stream:
            stream.write(content)
    except OSError as error:
        raise _fail(f"The summary could not be written: {error}") from None
    say(f"Wrote the summary of scan {chosen} to {markup(output)}")


def _check_baseline(store: Store, old: str, new: str, moved: bool) -> None:
    """Two projects can share a finding, such as a flaw in the same library. Neither may excuse the other."""
    order = [row["scan_id"] for row in store.scans()]  # newest first, also within one second
    if not is_finished(store, old) or order.index(old) < order.index(new):
        raise typer.BadParameter("must be an earlier scan that has ended", param_hint="--baseline")
    before, after = store.scan(old), store.scan(new)
    if not moved and not same_folder(before["target"], after["target"]):
        raise typer.BadParameter(f"is a scan of another folder, {before['target']}. If it is the same project, add --moved",
                                 param_hint="--baseline")
    if before["options"].get("target_url") != after["options"].get("target_url"):
        raise typer.BadParameter("tested another application, because its --target-url differs", param_hint="--baseline")


@app.command()
def gate(
    scan_id: ScanId = None,
    fail_on: Annotated[Severity, typer.Option(help="Exit with 2 for findings of at least this severity")]
        = Severity.HIGH,
    new_only: Annotated[bool, typer.Option("--new-only", help="Let findings pass that the --baseline scan had too")]
        = False,
    baseline: Annotated[str | None, typer.Option(metavar="SCAN_ID", help="Earlier scan for --new-only")] = None,
    allow_incomplete: Annotated[bool, typer.Option("--allow-incomplete", help="Let a scan pass although some checks "
                                                   "did not run")] = False,
    require: Annotated[list[str] | None, typer.Option(metavar="STEP", help="A check that must have given a result, such as "
                                                      "func.existing or sca. Can be repeated")] = None,
    moved: Annotated[bool, typer.Option("--moved", help="The --baseline scan is of this project, in another folder")] = False,
) -> None:
    """Judge a scan that has already ended, with exit codes for pipelines.

    Right after a scan you do not need this: `shrike scan --fail-on` ends with the same codes. Use it to judge a scan
    again by other rules.

    Exit codes: 0 passed. 1 the scan is incomplete, failed or has not ended. 2 a finding reached --fail-on, or the
    command line was wrong. 3 nothing was found, but the scan was narrowed. 130 cancelled.
    """
    store = Store()
    chosen = _pick(store, scan_id)
    if new_only != (baseline is not None):
        raise typer.BadParameter("--new-only and --baseline only work together", param_hint="--new-only")
    old = _pick(store, baseline, "--baseline") if baseline is not None else None
    if old == chosen:
        raise typer.BadParameter("is the scan to judge itself, so nothing would be new", param_hint="--baseline")
    if old:
        _check_baseline(store, old, chosen, moved)
    try:
        verdict = gates.judge(store, chosen, fail_on, old, allow_incomplete, require or [])
    except gates.UnknownStep as error:
        raise typer.BadParameter(str(error), param_hint="--require") from None
    except ValueError:
        raise _fail(UNREADABLE) from None
    for item in verdict.blocking[:SHOWN]:
        place = f"{item.file}:{item.line}" if item.file and item.line else item.file or item.url or item.package or ""
        say(markup(f"  {item.finding_id}  {item.severity.value}  {item.title}  {place}"))
    if len(verdict.blocking) > SHOWN:
        say(f"  and {len(verdict.blocking) - SHOWN} more. See: shrike findings {chosen}")
    for line in verdict.missing:
        say(f"  Not checked: {markup(line)}")
    new = "new " if new_only else ""
    say(f"Scan {chosen}: {len(verdict.blocking)} {new}findings of severity {fail_on.value} or above."
        + (f" Not counted, because scan {old} had them too: {verdict.known}." if old else ""))
    say({0: "Passed, but not everything was checked. See above." if verdict.missing else "Passed.",
         1: "Not passed: the scan is incomplete, failed or has not ended.", 2: "Not passed.",
         LIMITED: "Not a full pass, because the scan was narrowed.", 130: "Not passed: the scan was cancelled."}[verdict.code])
    raise typer.Exit(verdict.code)
