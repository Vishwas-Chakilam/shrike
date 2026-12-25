"""`shrike standards [SCAN_ID]`"""

from __future__ import annotations

from typing import Annotated

import typer

# Without this setting, options after SCAN_ID would be taken for the name of a subcommand.
app = typer.Typer(rich_markup_mode=None, context_settings={"allow_interspersed_args": True}, subcommand_metavar="")


@app.callback(invoke_without_command=True)
def show(
    scan_id: Annotated[str | None, typer.Argument(metavar="[SCAN_ID]",
                                                  help="Scan id or unique prefix. Default: latest")] = None,
    as_json: Annotated[bool, typer.Option("--json", help="Print JSON")] = False,
) -> None:
    """Show which parts of public testing standards a scan covered, and which not."""
    # Imported late: `commands` loads this module while it is still being imported itself.
    from shrike.orchestration import commands
    from shrike.orchestration.display import markup, say, show_table
    from shrike.store import Store
    from shrike_standards.matrix import NOTE, assess

    store = Store()
    chosen = commands._pick(store, scan_id)
    assessment = assess(store, chosen)
    if as_json:
        commands._print_json(assessment.model_dump(mode="json"))
        return
    say(f"Scan {chosen}: {assessment.scan_status}, {assessment.mode} mode")
    if not commands.is_finished(store, chosen):
        say("[yellow]Warning:[/yellow] This scan has not ended, so more may still be checked.", error=True)
    for item in assessment.standards:
        say(f"\n{markup(f'{item.title} {item.version}'.strip())}. {markup(item.about)}")
        show_table(["item", "result", "based on", "what is missing"], [
            [f"{row.id}: {row.title}", row.result.value, row.basis, row.missing] for row in item.items])
    say(f"\n{NOTE}")
