import inspect
import os
import sys
from pathlib import Path

import pytest
from conftest import LinkMaker

from loophound import _fs
from loophound._fs import is_link, open_no_follow


def test_open_no_follow_reads_a_regular_file(tmp_path: Path) -> None:
    path = tmp_path / "f"
    path.write_bytes(b"data")
    with open_no_follow(path) as f:
        assert f.read() == b"data"


# No platform skip: GitHub's Windows runner can create symlinks, and the old
# code followed them there (CI, Dec 17). file_link skips where links can't be made.
@pytest.mark.parametrize("check_first", [True, False])
def test_open_no_follow_refuses_a_symlink(
    tmp_path: Path, file_link: LinkMaker, check_first: bool
) -> None:
    if not check_first and sys.platform == "win32":
        pytest.skip("Windows has no O_NOFOLLOW; it always checks first")
    target = tmp_path / "target"
    target.write_bytes(b"secret")
    file_link(tmp_path / "link", target)
    with pytest.raises(OSError) as caught:
        open_no_follow(tmp_path / "link", check_first=check_first)
    if check_first:  # refused before opening, with a message that says why
        assert "not a regular file (or a link)" in str(caught.value)


def test_checking_first_reads_a_regular_file(tmp_path: Path) -> None:
    path = tmp_path / "f"
    path.write_bytes(b"data")
    with open_no_follow(path, check_first=True) as f:
        assert f.read() == b"data"


def test_checking_first_refuses_a_file_swapped_in_after_the_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path, other = tmp_path / "f", tmp_path / "other"
    path.write_bytes(b"data")
    other.write_bytes(b"secret")
    seen_before = os.lstat(other)  # what lstat saw: a different file
    monkeypatch.setattr(os, "lstat", lambda _p: seen_before)
    with pytest.raises(OSError, match="changed while it was opened"):
        open_no_follow(path, check_first=True)


def test_windows_always_checks_first() -> None:
    assert (_fs._NOFOLLOW == 0) == (sys.platform == "win32")
    default = inspect.signature(open_no_follow).parameters["check_first"].default
    assert default is (sys.platform == "win32")


def test_is_link_sees_folder_links_and_junctions(tmp_path: Path, dir_link: LinkMaker) -> None:
    target = tmp_path / "target"
    target.mkdir()
    dir_link(tmp_path / "link", target)
    assert is_link(tmp_path / "link")
    assert not is_link(target)


@pytest.mark.skipif(sys.platform == "win32", reason="named pipes via mkfifo are POSIX-only")
def test_open_no_follow_refuses_a_pipe_without_hanging(tmp_path: Path) -> None:
    fifo = tmp_path / "pipe"
    if sys.platform != "win32":  # skipif guards the run; this guards mypy on Windows
        os.mkfifo(fifo)
        with pytest.raises(OSError, match="not a regular file"):
            open_no_follow(fifo)
