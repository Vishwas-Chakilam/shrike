import sys
from pathlib import Path

# `python -m` puts the current folder first on the import path. Someone who scans the folder they are in must not load
# modules from it, unless Shrike itself lives there.
if sys.path and Path(sys.path[0] or ".").resolve() == Path.cwd() != Path(__file__).resolve().parents[1]:
    del sys.path[0]

from shrike.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
