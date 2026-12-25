"""Entry point of the `shrike` command.

Exit codes: 0 clean; 1 execution failed or coverage is incomplete; 2 findings at or above --fail-on, or a usage
error; 3 what ran is clean, but --stop-after or --type left something out; 130 cancelled or interrupted.
"""

from __future__ import annotations

import sys

from shrike import legacy

GLOBAL_OPTIONS = {"--help", "--version", "--install-completion", "--show-completion"}


def main(argv: list[str] | None = None) -> int:
    arguments = sys.argv[1:] if argv is None else argv
    # Before version 0.2 there were no subcommands: `shrike --target DIR --output DIR --fail-on LEVEL`.
    # That form still needs only the standard library, so the rest is imported after this check.
    if arguments and arguments[0].startswith("-") and arguments[0].partition("=")[0] not in GLOBAL_OPTIONS:
        return legacy.main(arguments)
    from shrike.orchestration.commands import run

    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")  # a legacy Windows code page must not crash the output
    return run(arguments)


if __name__ == "__main__":
    raise SystemExit(main())
