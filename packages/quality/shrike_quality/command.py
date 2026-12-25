"""`shrike compare`. Shrike's command line imports this file while it is still loading, so do not import that from here."""

from __future__ import annotations

import json
from typing import Annotated

import typer

from shrike.contracts import Severity
from shrike.orchestration.display import markup, say
from shrike.paths import same_folder
from shrike.store import Store
from shrike_quality.comparison import ENDED, Comparison, as_text, compare, previous

app = typer.Typer(rich_markup_mode=None)


def _fail(message: str) -> typer.Exit:
    say(f"[red]Error:[/red] {markup(message)}", error=True)
    return typer.Exit(1)


def _pick(store: Store, prefix: str, option: str) -> str:
    matches = [row["scan_id"] for row in store.scans() if prefix and row["scan_id"].startswith(prefix.lower())]
    if len(matches) != 1:
        raise typer.BadParameter("More than one scan matches, use more characters" if matches else "No scan has that id",
                                 param_hint=option)
    return str(matches[0])


def choose(store: Store, old: str | None, new: str | None) -> tuple[str, str]:
    """Fill in what the user left out: the last scan, and the completed one of the same folder before it."""
    first = _pick(store, old, "OLD") if old else None
    if new:
        second = _pick(store, new, "NEW")
    else:
        folder = store.scan(first)["target"] if first else None
        second = next((row["scan_id"] for row in store.scans() if row["status"] in {"completed", "incomplete"}
                       and (folder is None or same_folder(row["target"], folder))), "")
        if not second:
            raise _fail("No scan has run to its end yet. Start one with: shrike scan PATH")
    first = first or previous(store, second)
    if first is None:
        raise _fail(f"There is nothing to compare scan {second} with: no earlier scan of the same folder completed")
    if first == second:
        raise _fail(f"There is no other scan to compare {first} with")
    for scan_id in (first, second):
        if store.scan(scan_id)["status"] not in ENDED:
            raise _fail(f"Scan {scan_id} has not ended yet")
    return first, second


def exit_code(result: Comparison, fail_on: Severity) -> int:
    if any(item.severity.rank >= fail_on.rank for item in result.new_findings):
        return 2
    return 1 if not result.compared or any(gap.lost for gap in result.not_compared) else 0


@app.callback(invoke_without_command=True, subcommand_metavar="", context_settings={"allow_interspersed_args": True})
def main(
    old: Annotated[str | None, typer.Argument(metavar="OLD", help="Scan id or unique prefix. Default: the completed "
                                              "scan of the same folder before NEW")] = None,
    new: Annotated[str | None, typer.Argument(metavar="NEW", help="Scan id or unique prefix. Default: the latest scan "
                                              "that ran to its end")] = None,
    fail_on: Annotated[Severity, typer.Option(help="Exit with 2 for new findings of at least this severity")]
        = Severity.HIGH,
    as_json: Annotated[bool, typer.Option("--json", help="Print JSON")] = False,
) -> None:
    """Show what is new, fixed and still open between two scans.

    Exit codes: 0 no new finding reached --fail-on. 1 the scans could not be compared, or a check that worked in OLD
    broke in NEW. 2 a new finding reached --fail-on.
    """
    store = Store()
    result = compare(store, *choose(store, old, new))
    code = exit_code(result, fail_on)
    if as_json:
        print(json.dumps(result.model_dump(mode="json") | {"fail_on": fail_on.value, "exit_code": code}, indent=2))
        raise typer.Exit(code)
    say(markup_lines(as_text(result)))
    lost = [gap.step for gap in result.not_compared if gap.lost]
    if code == 2:
        say(f"At least one new finding is {fail_on.value} or above.")
    elif not result.compared:
        say("No check ran properly in both scans, so nothing was compared.")
    elif lost:
        say(f"New problems may be hidden, because these checks no longer ran properly: {markup(', '.join(lost))}")
    raise typer.Exit(code)


def markup_lines(text: str) -> str:
    return "\n".join(markup(line) for line in text.split("\n"))
