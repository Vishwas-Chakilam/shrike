"""Safe, bounded access to the files of an untrusted project."""

from __future__ import annotations

import os
import re
import stat
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from shrike.redaction import redact

MAX_FILES = 50_000
MAX_FILE_BYTES = 1024 * 1024
MAX_LOCK_BYTES = 20 * 1024 * 1024
MAX_TOTAL_BYTES = 300 * 1024 * 1024
MAX_LINE = 5000

# Never the project's own code. Skipped without comment.
METADATA_DIRS = {".git", ".hg", ".svn", "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox", ".nox",
                 ".idea", ".vs", ".gradle", ".terraform", ".cache", ".eggs"}
# Usually third-party or generated. Skipped, but reported: a project could keep real code there.
VENDORED_DIRS = {"node_modules", "bower_components", "vendor", "site-packages", "dist", "build", "out", ".next",
                 ".nuxt", ".svelte-kit", "coverage", "venv", ".venv", "obj"}
TEST_DIRS = {"test", "tests", "__tests__", "spec", "specs", "e2e", "cypress", "testdata", "fixtures", "__mocks__"}
TEST_PROJECT = re.compile(r".+\.(?:unit|integration|functional|e2e)?tests?$")  # .NET: Shop.Api.Tests/
# Installed packages. Only worth a look when nothing in the project explains why they are there.
INSTALLED = {"node_modules": "package.json", "bower_components": "bower.json"}
MAX_SKIPPED_ENTRIES = 50_000
TEST_FILE = re.compile(r"^(test_.*|.*_test|.*_spec|conftest|.*[.-](test|spec|cy))\.\w+$|^.*Tests?\.(java|kt|cs)$")

COMMENT_OR_STRING = re.compile(
    r"""("(?:\\.|[^"\\\n])*"?|'(?:\\.|[^'\\\n])*'?|`(?:\\.|[^`\\])*`?)|//[^\n]*|/\*(?:.*?\*/|.*)""", re.DOTALL)
HASH_COMMENT_OR_STRING = re.compile(r"""("(?:\\.|[^"\\\n])*"?|'(?:\\.|[^'\\\n])*'?)|\#[^\n]*""")


def clean(text: object, limit: int = 300) -> str:
    """One printable, redacted line. Lone surrogates from JSON or odd file names would break serialization."""
    value = str(text)[:limit * 4].encode("utf-8", "replace").decode("utf-8")
    value = "".join(char if char.isprintable() else " " for char in value)
    value = redact(" ".join(value.split()))
    return value if len(value) <= limit else value[:limit - 1] + "…"


def decode(data: bytes) -> str:
    """PowerShell's `pip freeze > requirements.txt` writes UTF-16, so honour byte order marks."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", "replace")
    return data.decode("utf-8-sig", "replace")


def strip_comments(text: str, hash_style: bool = False) -> str:
    """Blank out comments, keeping strings and line numbers."""
    pattern = HASH_COMMENT_OR_STRING if hash_style else COMMENT_OR_STRING
    return pattern.sub(lambda match: match.group(1) or "\n" * match.group(0).count("\n") or " ", text)


def is_link(path: Path) -> bool:
    return path.is_symlink() or path.is_junction()


def read_head(path: Path, size: int) -> bytes:
    """The start of a regular file, without following a link or blocking on a pipe. Raises OSError."""
    if is_link(path):
        raise OSError("is a link")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise OSError("not a regular file")
        return stream.read(size)


def read_regular(path: Path, limit: int) -> bytes:
    """All of a regular file. Raises OSError, or ValueError if it is too large."""
    data = read_head(path, limit + 1)
    if len(data) > limit:
        raise ValueError(f"larger than {limit // 1024} KiB")
    return data


@dataclass(frozen=True)
class SourceFile:
    path: Path
    rel: str  # POSIX, relative to the target
    is_test: bool

    @property
    def name(self) -> str:
        return self.rel.rpartition("/")[2]

    @property
    def folder(self) -> str:
        return self.rel.rpartition("/")[0]

    @property
    def suffix(self) -> str:
        return self.path.suffix.lower()


@dataclass
class Tree:
    root: Path
    files: list[SourceFile] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)
    truncated: bool = False
    bytes_read: int = 0
    skipped: list[str] = field(default_factory=list)  # vendored and build folders, relative to the root
    _bad: dict[str, list[str]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.paths: set[str] = set()

    def bytes(self, file: SourceFile, limit: int = MAX_FILE_BYTES) -> bytes | None:
        """Content, or None with the reason recorded as a coverage gap."""
        if self.bytes_read >= MAX_TOTAL_BYTES:
            self.truncated = True
            self.skip("project exceeds the total read limit", file.rel)
            return None
        try:
            data = read_regular(file.path, limit)
        except ValueError as error:
            self.skip(str(error), file.rel)
            return None
        except OSError as error:
            self.skip(f"unreadable ({error.strerror or error})", file.rel)
            return None
        self.bytes_read += len(data)
        return data

    def text(self, file: SourceFile, limit: int = MAX_FILE_BYTES) -> str | None:
        data = self.bytes(file, limit)
        return None if data is None else decode(data)

    def code(self, file: SourceFile, hash_style: bool = False) -> str | None:
        """Source text for regex analysis: no comments, and no very long (minified) lines."""
        text = self.text(file)
        if text is None:
            return None
        lines = text.split("\n")
        if any(len(line) > MAX_LINE for line in lines):
            self.skip("contains very long lines that were ignored", file.rel)
            text = "\n".join("" if len(line) > MAX_LINE else line for line in lines)
        return strip_comments(text, hash_style)

    def skip(self, reason: str, rel: str) -> None:
        self._bad.setdefault(reason, []).append(rel)

    def coverage_gaps(self) -> list[str]:
        gaps = list(self.gaps)
        for reason, names in self._bad.items():
            more = f" and {len(names) - 10} more" if len(names) > 10 else ""
            gaps.append(f"{len(names)} file(s) {reason}: {', '.join(clean(n, 200) for n in names[:10])}{more}")
        return gaps

    def exists(self, rel: str) -> bool:
        return rel in self.paths


def _vendored(base: Path, name: str, siblings: set[str]) -> bool:
    lower = name.lower()
    if lower == "target":  # Maven and Cargo output, but an ordinary name elsewhere
        return bool({"pom.xml", "Cargo.toml"} & siblings)
    return lower in VENDORED_DIRS or (base / name / "pyvenv.cfg").is_file()


def census(tree: Tree, languages: dict[str, str],
           checkpoint: Callable[[], None] = lambda: None) -> tuple[dict[str, str], bool]:
    """Languages found by file name in the skipped folders (language -> folder), and whether all were counted.

    A project can keep its only source in `build` or `vendor`, so skipping them must not look like absence.
    """
    found: dict[str, str] = {}
    left = MAX_SKIPPED_ENTRIES
    for rel in tree.skipped:
        folder, name = tree.root / rel, rel.rpartition("/")[2].lower()
        if name in INSTALLED and (folder.parent / INSTALLED[name]).is_file():
            continue
        # A virtual environment ships headers and scripts of its own, but never counts as another language.
        only = "Python" if name in {"venv", ".venv", "site-packages"} or (folder / "pyvenv.cfg").is_file() else None
        for directory, folders, names in os.walk(folder):
            checkpoint()
            folders[:] = sorted(item for item in folders if not is_link(Path(directory) / item))
            left -= len(names) + len(folders)
            for item in sorted(names):
                language = languages.get(Path(item).suffix.lower())
                if language and (only is None or language == only):
                    found.setdefault(language, rel)
            if left < 0:
                return found, False
    return found, True


def scan_tree(root: Path, checkpoint: Callable[[], None] = lambda: None) -> Tree:
    """List regular files in a stable order. `checkpoint` may raise to cancel."""
    tree = Tree(root)
    links: list[str] = []

    def failed(error: OSError) -> None:
        name = Path(error.filename).name if error.filename else "."
        tree.gaps.append(f"Directory could not be read: {clean(name)}")

    for directory, folders, names in os.walk(root, onerror=failed):
        checkpoint()
        base = Path(directory)
        prefix = base.relative_to(root).as_posix()
        prefix = "" if prefix == "." else f"{prefix}/"
        keep = []
        for name in sorted(folders):
            if is_link(base / name):
                links.append(prefix + name)
            elif _vendored(base, name, set(names)):
                tree.skipped.append(prefix + name)
            elif name.lower() not in METADATA_DIRS:
                keep.append(name)
        folders[:] = keep
        for name in sorted(names):
            path = base / name
            rel = prefix + name
            try:
                mode = path.lstat().st_mode
            except OSError:
                tree.skip("could not be inspected", rel)
                continue
            if is_link(path):
                links.append(rel)
                continue
            if not stat.S_ISREG(mode):
                tree.skip("not regular files", rel)
                continue
            if len(tree.files) >= MAX_FILES:
                tree.truncated = True
                tree.gaps.append(f"Only the first {MAX_FILES} files were examined")
                folders.clear()
                break
            # Names that are not valid Unicode (possible on Linux) must still be storable as JSON.
            rel = rel.encode("utf-8", "replace").decode("utf-8")
            parts = {part.lower() for part in rel.split("/")[:-1]}
            is_test = parts & TEST_DIRS or TEST_FILE.match(name) or any(map(TEST_PROJECT.fullmatch, parts))
            tree.files.append(SourceFile(path, rel, bool(is_test)))
        if tree.truncated:
            break
    tree.paths = {file.rel for file in tree.files}
    for title, items in (("Dependency or build directories not examined", tree.skipped), ("Links not followed", links)):
        if items:
            more = f" and {len(items) - 15} more" if len(items) > 15 else ""
            tree.gaps.append(f"{title}: {', '.join(clean(item, 200) for item in items[:15])}{more}")
    return tree
