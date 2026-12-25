"""Finds artifacts that are safe to embed or link. A finding names the path, so the path is not trusted."""

from __future__ import annotations

import base64
import io
import warnings
from pathlib import Path
from urllib.parse import quote

from PIL import Image

from shrike.contracts import Evidence, Model
from shrike.paths import real

MAX_IMAGE = 3 * 1024 * 1024
MAX_TOTAL = 15 * 1024 * 1024
MAX_PIXELS = 40_000_000
LINKABLE = {".txt", ".log", ".json", ".md", ".csv"}


class Screenshot(Model):
    source: str
    caption: str
    artifact: str
    width: int
    height: int


def locate(run_dir: Path, artifact: str) -> Path | None:
    """The artifact's real path if it is an ordinary file below the run directory."""
    try:
        base = real(run_dir)
        path = real(base / artifact)
        return path if path.is_relative_to(base) and path.is_file() else None
    except (OSError, ValueError):
        return None


def read_png(run_dir: Path, artifact: str) -> tuple[bytes, int, int]:
    """Raises ValueError with the reason if the file should not be embedded."""
    path = locate(run_dir, artifact)
    if path is None:
        raise ValueError("file not found in the run directory")
    if path.stat().st_size > MAX_IMAGE:
        raise ValueError(f"larger than {MAX_IMAGE // 1024 // 1024} MB")
    data = path.read_bytes()
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", Image.DecompressionBombWarning)
            with Image.open(io.BytesIO(data), formats=["PNG"]) as image:
                width, height = image.size
                if width * height > MAX_PIXELS:
                    raise ValueError("too many pixels")
                image.load()
    except (OSError, SyntaxError, Image.DecompressionBombError) as error:
        raise ValueError("not a valid PNG image") from error
    return data, width, height


def collect(run_dir: Path, items: list[tuple[str, Evidence]]) -> tuple[list[Screenshot], list[str]]:
    """Screenshots to embed, and a note for each one left out."""
    found: list[Screenshot] = []
    omitted: list[str] = []
    seen: set[str] = set()
    total = 0
    for source, evidence in items:
        name = evidence.artifact
        if evidence.kind != "screenshot" or not name or name in seen:
            continue
        seen.add(name)
        try:
            data, width, height = read_png(run_dir, name)
            if total + len(data) > MAX_TOTAL:
                raise ValueError("the report's image size limit was reached")
        except (ValueError, OSError) as error:
            omitted.append(f"Screenshot {name} was not embedded: {error}")
            continue
        total += len(data)
        found.append(Screenshot(source=source, caption=evidence.summary, artifact=name, width=width, height=height))
    return found, omitted


def data_uri(run_dir: Path, shot: Screenshot) -> str:
    return "data:image/png;base64," + base64.b64encode(read_png(run_dir, shot.artifact)[0]).decode("ascii")


def link(run_dir: Path, output: Path, artifact: str | None) -> str | None:
    """Relative link to redacted text evidence. logs/ holds raw tool output, so it is never linked."""
    path = locate(run_dir, artifact) if artifact else None
    base = real(run_dir)
    if path is None or path.suffix.lower() not in LINKABLE or not path.is_relative_to(base / "evidence"):
        return None
    try:
        depth = len(real(output).relative_to(base).parts)
    except ValueError:
        return None  # a report exported elsewhere will be moved or shared, so the link would break
    return "../" * depth + quote(path.relative_to(base).as_posix(), safe="/")
