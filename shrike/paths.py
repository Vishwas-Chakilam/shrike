"""One way to resolve a path, for every containment check."""

from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path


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
