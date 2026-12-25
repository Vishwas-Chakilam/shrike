"""`shrike dashboard`. Imported on every `shrike` call, so it loads the server only when it starts one."""

from __future__ import annotations

import webbrowser
from typing import Annotated

import typer

app = typer.Typer(rich_markup_mode=None)


@app.callback(invoke_without_command=True)
def dashboard(
    port: Annotated[int, typer.Option(min=0, max=65535, help="Port on this computer. 0 picks a free one")] = 0,
    open_browser: Annotated[bool, typer.Option("--open/--no-open", help="Open the page in your browser")] = True,
) -> None:
    """Show your scans in a local web page. It only reads: it never starts, approves or deletes anything."""
    from shrike.store import Store
    from shrike_dashboard.server import Dashboard

    try:
        server = Dashboard(Store(), port)
    except OSError as error:
        reason = error.strerror or type(error).__name__
        typer.echo(f"Error: Port {port} cannot be used ({reason}). Try another --port, or leave it out.", err=True)
        raise typer.Exit(1) from None
    with server:
        typer.echo("The dashboard is running on this computer only. Open this private link:")
        typer.echo(f"  {server.link}")
        typer.echo("The link shows your findings to anyone who uses it here, so do not share it. Press Ctrl+C to stop.")
        if open_browser and not webbrowser.open(server.link):
            typer.echo("No browser could be opened. Copy the link into one.")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            typer.echo("The dashboard has stopped.")
