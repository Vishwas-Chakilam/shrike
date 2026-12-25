"""`shrike sbom [SCAN_ID] --output FILE`"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Annotated

import typer

# Without this setting, options after SCAN_ID would be taken for the name of a subcommand.
app = typer.Typer(rich_markup_mode=None, context_settings={"allow_interspersed_args": True}, subcommand_metavar="")


def _write(output: Path, data: bytes, force: bool) -> None:
    from shrike.discovery.files import is_link
    from shrike.paths import is_remote

    if is_remote(str(output)):
        raise typer.BadParameter("must be a local file, not a network path", param_hint="--output")
    if is_link(output) or output.is_dir():
        raise typer.BadParameter("must be a file, not a folder or a link", param_hint="--output")
    if output.exists() and not force:
        raise typer.BadParameter("exists already. Choose another name, or add --force to replace it", param_hint="--output")
    if not output.parent.is_dir():
        raise typer.BadParameter("is in a folder that does not exist", param_hint="--output")
    temporary = output.with_name(f"{output.name}.{os.getpid()}.tmp")
    try:
        with temporary.open("xb") as stream:
            stream.write(data)
        temporary.replace(output)
    finally:
        temporary.unlink(missing_ok=True)


@app.callback(invoke_without_command=True)
def export(
    scan_id: Annotated[str | None, typer.Argument(metavar="[SCAN_ID]",
                                                  help="Scan id or unique prefix. Default: latest")] = None,
    output: Annotated[Path | None, typer.Option("--output", help="File to write. Default: print it")] = None,
    force: Annotated[bool, typer.Option("--force", help="Replace the file if it exists")] = False,
) -> None:
    """Export the bill of materials of a finished scan as CycloneDX JSON."""
    # Imported late: `commands` loads this module while it is still being imported itself.
    from shrike.discovery.files import read_regular
    from shrike.orchestration import commands
    from shrike.orchestration.display import markup, say
    from shrike.paths import real
    from shrike.store import Store
    from shrike_supply.sbom import ARTIFACT, STEP
    from shrike_supply.trivy import MAX_REPORT

    store = Store()
    chosen = commands._pick(store, scan_id)
    if not commands.is_finished(store, chosen):
        raise commands._fail(f"Scan {chosen} has not finished. See: shrike status {chosen}")
    row = commands.step_rows(store, chosen).get(STEP)
    result = row["result"] if row else None
    if result is None or ARTIFACT not in result.artifacts:
        why = f"{row['status']}. {result.reason}" if row and result else "that step was not part of it"
        raise commands._fail(f"Scan {chosen} has no bill of materials: {why}\n"
                             "Make one with: shrike scan PATH --only supply.sbom")
    base = real(store.run_dir(chosen))
    try:
        if real(base / ARTIFACT) != base / ARTIFACT:
            raise OSError("it is a link")
        data = read_regular(base / ARTIFACT, 2 * MAX_REPORT)
    except (OSError, ValueError) as error:
        raise commands._fail(f"The bill of materials of scan {chosen} cannot be read: {error}") from None
    if output is None:
        sys.stdout.write(data.decode("utf-8"))
    else:
        try:
            _write(output, data, force)
        except OSError as error:
            raise commands._fail(f"Could not write {output}: {error.strerror or type(error).__name__}") from None
        say(f"Wrote the bill of materials to {markup(output)}. Components: {result.metrics['components']}")
    if result.coverage_gaps:
        say("[yellow]Warning:[/yellow] This list is not complete:", error=True)
        for gap in result.coverage_gaps:
            say(f"  {markup(gap)}", error=True)
