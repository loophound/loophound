"""Small file-system helpers shared by the loader and the runner."""

from __future__ import annotations

import io
import os
import stat
from pathlib import Path

# O_NOFOLLOW makes open() fail on a symlink instead of following it, and
# O_NONBLOCK makes opening a named pipe return at once instead of waiting
# for a writer. Windows has neither, so there the path is checked with
# lstat first and the opened file must be that same file (see below).
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_OPEN_FLAGS = os.O_RDONLY | _NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)


def is_link(path: Path) -> bool:
    """A symlink, or a Windows junction (which ``is_symlink`` misses)."""
    return path.is_symlink() or path.is_junction()


def open_no_follow(path: Path, *, check_first: bool = not _NOFOLLOW) -> io.BufferedReader:
    """Open a regular file for binary reading.

    Refuses a symlink and anything that is not a regular file (a pipe or
    device swapped in after an earlier check), with ``OSError``.

    Where the OS has no ``O_NOFOLLOW`` (Windows), ``check_first`` lstats the
    path, refuses a link or non-file there, and after opening refuses a file
    that is not the one lstat saw, so a link swapped in between is caught.
    Seen on GitHub's Windows runner, where symlinks can be created: the old
    code followed them.
    """
    before = os.lstat(path) if check_first else None
    if before is not None and not stat.S_ISREG(before.st_mode):
        raise OSError(f"not a regular file (or a link): {path}")
    fd = os.open(path, _OPEN_FLAGS)
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode):
            raise OSError(f"not a regular file: {path}")
        if before is not None and (opened.st_dev, opened.st_ino) != (
            before.st_dev,
            before.st_ino,
        ):
            raise OSError(f"file changed while it was opened: {path}")
        return io.BufferedReader(io.FileIO(fd, "rb"))
    except BaseException:
        os.close(fd)
        raise
