# Contributing to Shrike

Thank you for helping. Reports of false alarms and missed problems are as useful as code.

## Before you start

- A small fix: open a pull request.
- A new check, package or permission: open an issue first, so that nobody writes something that cannot be merged.
- A vulnerability in Shrike itself: do not open an issue. Follow [SECURITY.md](SECURITY.md).

Shrike is defensive. It reads, runs and measures the user's own software. It does not exploit weaknesses, extract data or act on systems that the user has not approved, and changes in that direction are not accepted.

## Set up

You need Python 3.12 and [uv](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/Vishwas-Chakilam/shrike.git
cd shrike
uv sync --extra dev --extra all
uv run shrike doctor
```

On Linux, `sh scripts/install_scanners.sh` installs the scanners and the Temporal CLI, with fixed versions and checksums.

## Work on one package

Every feature is a package of its own in `packages/`, with its own code, tests and README. You rarely need to touch more than one.

```bash
uv run pytest packages/web -m "not docker"            # fast tests of one package
uv run shrike scan tests/fixtures/webshop --only dast  # its steps on a sample project
```

[docs/architecture.md](docs/architecture.md) explains how a package plugs in, how to add one, and the rules every step follows.

## Before you open a pull request

```bash
uv run ruff check .
uv run mypy
uv run pytest -m "not docker and not tools and not temporal"
```

If your change starts containers, scanners or scans, also run the tests with those markers. GitHub runs them for `main`, not for every pull request.

Checklist:

- A new behaviour has a test that fails without the change.
- `tests/fixtures/cleanapp` still gives no findings, and `tests/fixtures/webshop` still gives its known ones.
- A check that did not run is never reported as passed. The user reads why.
- New permissions are in `shrike/gateway.py` or `shrike/toolspecs.py`, as narrow as possible, with a test that shows what stays refused.
- Your contribution is released under the [MIT licence](LICENSE), like the rest of Shrike.
- Rules, texts and sample code are your own work, or their licence allows this use and is named in the pull request.
- Messages are in short, plain English.
