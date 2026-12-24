import re
import tomllib
from pathlib import Path

import pytest

from shrike.packages import FEATURES

ROOT = Path(__file__).parent.parent
PROJECTS = [ROOT, *sorted(path.parent for path in ROOT.glob("packages/*/pyproject.toml"))]


def settings(project):
    return tomllib.loads((project / "pyproject.toml").read_text(encoding="utf-8"))


@pytest.mark.parametrize("project", PROJECTS, ids=lambda path: path.name)
def test_every_data_file_is_packaged(project):
    """A file missing from the wheel only fails on a customer's machine."""
    (name, patterns), = settings(project)["tool"]["setuptools"]["package-data"].items()
    package = project / settings(project)["project"]["name"].replace("-", "_")
    assert name in {"*", package.name} and package.is_dir()
    included = {path for pattern in patterns for path in package.glob(pattern)}
    data = {path for path in package.rglob("*")
            if path.is_file() and path.suffix not in {".py", ".pyc"} and "__pycache__" not in path.parts}
    assert data - included == set()


def test_versions_match_exactly():
    """Core and features are tested together, so an installer must not be able to mix them."""
    version = settings(ROOT)["project"]["version"]
    for project in PROJECTS[1:]:
        found = settings(project)["project"]
        assert found["version"] == version and f"shrike=={version}" in found["dependencies"]


def test_features_do_not_import_each_other():
    for project in PROJECTS[1:]:
        own = settings(project)["project"]["name"].replace("-", "_")
        others = "|".join(item.module for item in FEATURES if item.module != own)
        for path in (project / own).rglob("*.py"):
            assert not re.search(rf"^\s*(from|import) ({others})\b", path.read_text(encoding="utf-8"), re.MULTILINE), path
