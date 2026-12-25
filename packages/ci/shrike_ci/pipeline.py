"""The pipeline files that `shrike ci init` writes. Their text is in `pipelines/`."""

from __future__ import annotations

import os
from importlib.resources import files
from pathlib import Path

PLACES = {"github": ".github/workflows/shrike.yml", "gitlab": ".gitlab-ci.yml", "azure": "azure-pipelines.yml"}
DEPTH = {"quick": "1", "standard": "0"}  # a standard scan also looks for secrets in the whole Git history
NOTE = """\
# A standard scan needs approval to build and install the project, which runs the project's own code in containers.
# Until you add "--approve install_dependencies --approve build_image" to the scan command below, those checks are blocked,
# the scan is incomplete and this job fails. Add them only if you trust everyone who can start this pipeline."""


def text(provider: str, mode: str) -> str:
    lines = []
    template = files("shrike_ci").joinpath("pipelines", f"{provider}.yaml").read_text(encoding="utf-8")
    for line in template.splitlines():
        if line != "@NOTE@":
            lines.append(line.replace("@MODE@", mode).replace("@DEPTH@", DEPTH[mode]))
        elif mode == "standard":
            margin = " " * (len(lines[-1]) - len(lines[-1].lstrip()) - 2)  # the line before continues a command
            lines += [margin + note for note in NOTE.splitlines()]
    return "\n".join(lines) + "\n"


def is_link(path: Path) -> bool:
    return path.is_symlink() or path.is_junction()


def check_place(root: Path, provider: str, force: bool) -> Path:
    """Where the file goes. A link on the way could lead out of the project, so it is refused."""
    path = root
    for part in Path(PLACES[provider]).parts:
        path /= part
        if is_link(path):
            raise OSError(f"{path} is a link")
    if path.exists() and not (force and path.is_file()):
        raise FileExistsError(f"{path} already exists")
    return path


def write(path: Path, content: str, force: bool) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    if not force:  # "x" also refuses a file that appeared since it was checked
        with path.open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(content)
        return
    try:
        with temporary.open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(content)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)
