"""Shared fixtures: making file and folder links on every OS."""

from __future__ import annotations

import os
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

LinkMaker = Callable[[Path, Path], None]


@pytest.fixture
def file_link() -> LinkMaker:
    """Make a file symlink, or skip where the OS refuses (Windows without
    Developer Mode). Linux CI runs these."""

    def make(link: Path, target: Path) -> None:
        try:
            os.symlink(target, link)
        except OSError as exc:
            pytest.skip(f"cannot create file symlinks here: {exc}")

    return make


@pytest.fixture
def dir_link() -> LinkMaker:
    """Make a folder link: a symlink, else a junction on Windows, which needs
    no special privilege. Both must be treated as links."""

    def make(link: Path, target: Path) -> None:
        try:
            os.symlink(target, link, target_is_directory=True)
        except OSError:
            if sys.platform != "win32":
                raise
            import _winapi

            _winapi.CreateJunction(str(target), str(link))

    return make
