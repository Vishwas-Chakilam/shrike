import tomllib
from pathlib import Path

ROOT = Path(__file__).parent.parent


def test_every_data_file_is_packaged():
    """A file missing from the wheel only fails on a customer's machine."""
    settings = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    package = ROOT / "shrike"
    included = {path for pattern in settings["tool"]["setuptools"]["package-data"]["shrike"]
                for path in package.glob(pattern)}
    data = {path for path in package.rglob("*")
            if path.is_file() and path.suffix not in {".py", ".pyc"} and "__pycache__" not in path.parts}
    assert data - included == set()
