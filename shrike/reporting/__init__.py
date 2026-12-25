"""Reports. `build` collects one view model from the store and `render` writes it in the requested formats."""

from __future__ import annotations

import uuid
from collections.abc import Callable, Iterable
from pathlib import Path

from shrike.reporting.export import to_csv, to_json, to_sarif
from shrike.reporting.html import to_html
from shrike.reporting.model import ReportData, build
from shrike.reporting.pdf import to_pdf
from shrike.store import Store

__all__ = ["FORMATS", "RenderError", "ReportData", "build", "render"]

# JSON comes first, so a problem in a richer format never costs the machine-readable result.
FORMATS = ("json", "sarif", "csv", "html", "pdf")


class RenderError(Exception):
    """Some formats failed. `written` holds the ones that were saved."""

    def __init__(self, failures: dict[str, str], written: list[Path]) -> None:
        super().__init__("; ".join(f"{name}: {reason}" for name, reason in failures.items()))
        self.failures = failures
        self.written = written


def render(store: Store, scan_id: str, formats: Iterable[str], output_dir: Path | None = None) -> list[Path]:
    """Write report.<format> files, by default to <run_dir>/report/. Works while a scan is still in progress."""
    wanted = set(formats)
    if unknown := wanted - set(FORMATS):
        raise ValueError(f"Unknown report format: {', '.join(sorted(unknown))}")
    run_dir = store.run_dir(scan_id)
    output = output_dir or run_dir / "report"
    if output.is_symlink() or output.is_junction():
        raise OSError("The report directory cannot be a symbolic link or junction")
    data = build(store, scan_id)
    output.mkdir(parents=True, exist_ok=True)
    renderers: dict[str, Callable[[], str | bytes]] = {
        "json": lambda: to_json(data), "sarif": lambda: to_sarif(data), "csv": lambda: to_csv(data),
        "html": lambda: to_html(data, run_dir, output), "pdf": lambda: to_pdf(data, run_dir)}
    written: list[Path] = []
    failures: dict[str, str] = {}
    for name in FORMATS:
        if name not in wanted:
            continue
        try:
            content = renderers[name]()
            written.append(_write(output / f"report.{name}", content))
        except Exception as error:  # noqa: BLE001 - one broken format must not cost the reader the others
            failures[name] = f"{type(error).__name__}: {error}"[:500]
            (output / f"report.{name}").unlink(missing_ok=True)  # an older one would pass for this result
    if failures:
        raise RenderError(failures, written)
    return written


def _write(path: Path, content: str | bytes) -> Path:
    temporary = path.with_name(f"{path.name}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        temporary.write_bytes(content.encode("utf-8") if isinstance(content, str) else content)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)
    return path
