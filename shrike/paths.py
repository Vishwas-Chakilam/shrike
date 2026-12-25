"""One way to resolve a path, for every containment check."""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
from collections.abc import Callable
from pathlib import Path
from typing import Any


def real(path: Path) -> Path:
    r"""Resolve links and `..`.

    On Windows, `Path.resolve()` can return a `\\?\C:\...` path while another thread is creating one of its folders.
    That spelling names the same file but is not "relative to" the usual one, so checks would fail at random.
    """
    resolved = str(path.resolve())
    if resolved.startswith("\\\\?\\UNC\\"):
        return Path("\\\\" + resolved[8:])
    if resolved.startswith("\\\\?\\"):
        return Path(resolved[4:])
    return Path(resolved)


def same_folder(one: str, other: str) -> bool:
    return os.path.normcase(os.path.normpath(one)) == os.path.normcase(os.path.normpath(other))


def is_remote(value: str) -> bool:
    r"""True for `\\server\share`, `//server/share`, `\\?\` and `\\.\` spellings.

    Check this before touching the path: merely looking at a network path makes Windows log in to the server it names.
    """
    return value.replace("/", "\\").startswith("\\\\")


def tree_digest(root: Path) -> str:
    """Hash the names, types, permissions and contents of everything below `root`. Links are hashed, not followed."""
    total = hashlib.sha256()

    def failed(error: OSError) -> None:
        raise error

    for directory, folders, files in os.walk(root, onerror=failed):
        folders.sort()
        for name in sorted([*files, *folders]):
            path = Path(directory) / name
            info = path.lstat()
            if path.is_symlink() or path.is_junction():
                kind, content = "link", os.readlink(path).encode("utf-8", "surrogatepass")
            elif stat.S_ISREG(info.st_mode):
                with path.open("rb") as stream:
                    kind, content = "file", hashlib.file_digest(stream, "sha256").digest()
            else:
                kind, content = "other", b""
            relative = path.relative_to(root).as_posix().encode("utf-8", "surrogatepass")
            entry = [relative, kind.encode(), str(stat.S_IMODE(info.st_mode)).encode(), content]
            for part in entry:  # lengths keep neighbouring fields from being confused with each other
                total.update(len(part).to_bytes(8, "big") + part)
    return total.hexdigest()


def _make_writable(function: Callable[..., Any], path: str, error: BaseException) -> None:
    """Git objects and similar files are read-only on Windows, which stops rmtree."""
    if os.name != "nt" or os.path.islink(path):  # a container may have planted a link to a file of the user
        raise error
    os.chmod(path, stat.S_IWRITE)
    function(path)


def discard(path: Path) -> None:
    """Delete a directory. On Linux a container may have left files that only root can delete; move those aside."""
    if not os.path.lexists(path):
        return
    try:
        shutil.rmtree(path, onexc=_make_writable)
    except OSError:
        number = next(n for n in range(1, 10_000) if not os.path.lexists(path.with_name(f"{path.name}.old{n}")))
        path.rename(path.with_name(f"{path.name}.old{number}"))
