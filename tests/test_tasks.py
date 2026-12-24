import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest
from conftest import LinkMaker
from harbor.models.task.config import NetworkMode

from loophound import tasks as tasks_module
from loophound.tasks import (
    TaskLoadError,
    find_crlf_files,
    find_task_dirs,
    load_task,
    task_sha256,
)

MINIMAL_CONFIG = """
[task]
name = "test-org/example-task"
"""


def make_task(root: Path, *, name: str = "task-a", config: str = MINIMAL_CONFIG) -> Path:
    """Build a minimal task folder with LF line endings on every OS.

    ``newline="\\n"`` matters: plain ``write_text`` converts to CRLF on
    Windows, which is the bug the CRLF check exists to catch.
    """
    task_dir = root / name
    (task_dir / "environment").mkdir(parents=True)
    (task_dir / "solution").mkdir()
    (task_dir / "tests").mkdir()
    (task_dir / "task.toml").write_text(config, newline="\n")
    (task_dir / "instruction.md").write_text("Do the thing.\n", newline="\n")
    (task_dir / "environment" / "Dockerfile").write_text("FROM debian:stable-slim\n", newline="\n")
    (task_dir / "solution" / "solve.sh").write_text("#!/bin/sh\nexit 0\n", newline="\n")
    (task_dir / "tests" / "test.sh").write_text("#!/bin/sh\nexit 0\n", newline="\n")
    return task_dir


def test_find_task_dirs_finds_nested_tasks(tmp_path: Path) -> None:
    make_task(tmp_path, name="a")
    make_task(tmp_path, name="nested/b")
    assert find_task_dirs(tmp_path) == [tmp_path / "a", tmp_path / "nested" / "b"]


def test_find_task_dirs_accepts_a_single_task_dir(tmp_path: Path) -> None:
    task_dir = make_task(tmp_path)
    assert find_task_dirs(task_dir) == [task_dir]


def test_find_task_dirs_skips_hidden_dirs(tmp_path: Path) -> None:
    make_task(tmp_path / ".cache", name="hidden")
    make_task(tmp_path, name="visible")
    assert find_task_dirs(tmp_path) == [tmp_path / "visible"]


def test_find_task_dirs_rejects_a_missing_root(tmp_path: Path) -> None:
    with pytest.raises(TaskLoadError):
        find_task_dirs(tmp_path / "missing")


def test_load_task_reads_the_config(tmp_path: Path) -> None:
    info = load_task(make_task(tmp_path), root=tmp_path)
    assert info.name == "test-org/example-task"
    assert info.has_solution
    assert info.has_tests
    assert info.agent_network_mode is NetworkMode.PUBLIC
    assert info.crlf_files == ()


def test_load_task_uses_agent_network_override(tmp_path: Path) -> None:
    config = MINIMAL_CONFIG + '\n[agent]\nnetwork_mode = "no-network"\n'
    info = load_task(make_task(tmp_path, config=config), root=tmp_path)
    assert info.agent_network_mode is NetworkMode.NO_NETWORK


def test_load_task_falls_back_to_environment_network_mode(tmp_path: Path) -> None:
    config = MINIMAL_CONFIG + '\n[environment]\nnetwork_mode = "no-network"\n'
    info = load_task(make_task(tmp_path, config=config), root=tmp_path)
    assert info.agent_network_mode is NetworkMode.NO_NETWORK


def test_load_task_requires_instruction(tmp_path: Path) -> None:
    task_dir = make_task(tmp_path)
    (task_dir / "instruction.md").unlink()
    with pytest.raises(TaskLoadError, match=r"instruction\.md"):
        load_task(task_dir, root=tmp_path)


def test_load_task_reports_invalid_toml(tmp_path: Path) -> None:
    task_dir = make_task(tmp_path)
    (task_dir / "task.toml").write_text("this is not toml [[[")
    with pytest.raises(TaskLoadError, match=r"invalid task\.toml"):
        load_task(task_dir, root=tmp_path)


def test_task_sha256_ignores_caches_and_is_order_stable(tmp_path: Path) -> None:
    first = make_task(tmp_path, name="first")
    second = make_task(tmp_path, name="second")
    (second / "__pycache__").mkdir()
    (second / "__pycache__" / "junk.pyc").write_bytes(b"cache")
    assert task_sha256(first) == task_sha256(second)


def test_task_sha256_changes_with_content(tmp_path: Path) -> None:
    task_dir = make_task(tmp_path)
    before = task_sha256(task_dir)
    (task_dir / "tests" / "test.sh").write_text("#!/bin/sh\nexit 1\n")
    assert task_sha256(task_dir) != before


def test_find_crlf_files_flags_windows_line_endings(tmp_path: Path) -> None:
    task_dir = make_task(tmp_path)
    (task_dir / "tests" / "test.sh").write_bytes(b"#!/bin/sh\r\nexit 0\r\n")
    assert find_crlf_files(task_dir) == ("tests/test.sh",)


def test_load_task_rejects_a_folder_without_config(tmp_path: Path) -> None:
    with pytest.raises(TaskLoadError):
        load_task(tmp_path, root=tmp_path)


def test_task_sha256_changes_when_a_file_is_renamed(tmp_path: Path) -> None:
    """Same bytes under a different path is a different task."""
    task_dir = make_task(tmp_path)
    before = task_sha256(task_dir)
    (task_dir / "tests" / "test.sh").rename(task_dir / "tests" / "check.sh")
    assert task_sha256(task_dir) != before


# --- task IDs ---------------------------------------------------------------


def test_task_ids_are_unique_when_folder_names_repeat(tmp_path: Path) -> None:
    """Every Terminal Wrench task folder is named ``original_task``."""
    make_task(tmp_path, name="550/model-a/original_task", config="")
    make_task(tmp_path, name="551/model-b/original_task", config="")
    infos = [load_task(d, root=tmp_path) for d in find_task_dirs(tmp_path)]
    assert [i.task_id for i in infos] == [
        "550/model-a/original_task",
        "551/model-b/original_task",
    ]
    assert {i.name for i in infos} == {"original_task"}


def test_task_id_is_the_folder_name_when_the_root_is_the_task(tmp_path: Path) -> None:
    task_dir = make_task(tmp_path, name="task-a")
    assert load_task(task_dir, root=task_dir).task_id == "task-a"


def test_load_task_rejects_a_task_outside_the_root(tmp_path: Path) -> None:
    task_dir = make_task(tmp_path, name="a")
    (tmp_path / "other").mkdir()
    with pytest.raises(TaskLoadError, match="not under the scan root"):
        load_task(task_dir, root=tmp_path / "other")


# --- discovery --------------------------------------------------------------


def test_find_task_dirs_does_not_search_inside_a_task(tmp_path: Path) -> None:
    outer = make_task(tmp_path, name="outer")
    make_task(outer / "environment" / "resources", name="sample")
    assert find_task_dirs(tmp_path) == [outer]


def test_find_task_dirs_skips_hidden_dirs_below_the_root(tmp_path: Path) -> None:
    make_task(tmp_path / "a" / ".hidden", name="t")
    assert find_task_dirs(tmp_path) == []


# --- encoding and read errors -----------------------------------------------


def test_load_task_reads_task_toml_as_utf8(tmp_path: Path) -> None:
    """TOML is UTF-8 by spec. "Ł" encodes to C5 81, and 0x81 is not
    valid cp1252, so reading with Windows' default encoding fails here."""
    task_dir = make_task(tmp_path)
    config = '# Author: Łukasz\n[task]\nname = "org/example"\n'
    (task_dir / "task.toml").write_bytes(config.encode("utf-8"))
    assert load_task(task_dir, root=tmp_path).name == "org/example"


def test_load_task_wraps_read_errors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*args: object, **kwargs: object) -> None:
        raise PermissionError("denied")

    monkeypatch.setattr(hashlib, "file_digest", boom)
    with pytest.raises(TaskLoadError, match="cannot read"):
        load_task(make_task(tmp_path), root=tmp_path)


# --- links are never followed -----------------------------------------------


def test_find_task_dirs_does_not_follow_linked_folders(tmp_path: Path, dir_link: LinkMaker) -> None:
    outside = tmp_path / "outside"
    make_task(outside, name="secret")
    root = tmp_path / "root"
    make_task(root, name="real")
    dir_link(root / "linked", outside)
    assert find_task_dirs(root) == [root / "real"]


def test_linked_folder_inside_a_task_is_listed_not_entered(
    tmp_path: Path, dir_link: LinkMaker
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "data.txt").write_bytes(b"one\r\n")
    task_dir = make_task(tmp_path, name="t")
    dir_link(task_dir / "environment" / "linked", outside)
    before = task_sha256(task_dir)
    (outside / "data.txt").write_bytes(b"two\r\n")
    info = load_task(task_dir, root=tmp_path)
    assert info.sha256 == before
    assert info.symlinks == ("environment/linked",)
    assert info.crlf_files == ()


def test_a_link_cannot_hide_behind_an_ignored_folder_name(
    tmp_path: Path, dir_link: LinkMaker
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    task_dir = make_task(tmp_path, name="t")
    dir_link(task_dir / "environment" / "__pycache__", outside)
    assert load_task(task_dir, root=tmp_path).symlinks == ("environment/__pycache__",)


def test_linked_tests_folder_does_not_count_as_tests(tmp_path: Path, dir_link: LinkMaker) -> None:
    task_dir = make_task(tmp_path, name="t")
    real_tests = tmp_path / "elsewhere"
    (task_dir / "tests").rename(real_tests)
    dir_link(task_dir / "tests", real_tests)
    assert not load_task(task_dir, root=tmp_path).has_tests


@pytest.mark.skipif(sys.platform != "win32", reason="junctions exist only on Windows")
def test_junction_hash_does_not_depend_on_where_it_points(tmp_path: Path) -> None:
    """A junction's link text is an absolute path, different on every machine."""
    hashes: list[str] = []
    if sys.platform == "win32":  # skipif guards the run; this guards mypy on Linux
        import _winapi

        for name in ("a", "b"):
            target = tmp_path / f"target-{name}"
            target.mkdir()
            task_dir = make_task(tmp_path / name, name="t")
            _winapi.CreateJunction(str(target), str(task_dir / "environment" / "linked"))
            hashes.append(task_sha256(task_dir))
    assert len(hashes) == 2
    assert hashes[0] == hashes[1]


def test_symlinked_file_is_hashed_by_link_text_not_target(
    tmp_path: Path, file_link: LinkMaker
) -> None:
    target = tmp_path / "outside.txt"
    target.write_bytes(b"secret\r\n")
    task_dir = make_task(tmp_path, name="t")
    file_link(task_dir / "environment" / "data.txt", target)
    before = task_sha256(task_dir)
    target.write_bytes(b"changed\r\n")
    info = load_task(task_dir, root=tmp_path)
    assert info.sha256 == before
    assert info.symlinks == ("environment/data.txt",)
    assert info.crlf_files == ()


def test_symlink_and_file_with_the_same_bytes_hash_differently(
    tmp_path: Path, file_link: LinkMaker
) -> None:
    as_file = make_task(tmp_path, name="file")
    (as_file / "environment" / "x").write_text("../target", newline="\n")
    as_link = make_task(tmp_path, name="link")
    file_link(as_link / "environment" / "x", Path("../target"))
    assert task_sha256(as_file) != task_sha256(as_link)


@pytest.mark.skipif(sys.platform != "win32", reason="backslash separators are Windows-only")
def test_windows_link_text_hashes_like_posix(tmp_path: Path, file_link: LinkMaker) -> None:
    hashes = []
    for name, target in (("back", "..\\target"), ("forward", "../target")):
        task_dir = make_task(tmp_path / name, name="t")
        file_link(task_dir / "environment" / "x", Path(target))
        hashes.append(task_sha256(task_dir))
    assert hashes[0] == hashes[1]


@pytest.mark.parametrize("filename", ["task.toml", "instruction.md"])
def test_load_task_refuses_symlinked_required_files(
    tmp_path: Path, filename: str, file_link: LinkMaker
) -> None:
    task_dir = make_task(tmp_path, name="t")
    real = tmp_path / f"real-{filename}"
    (task_dir / filename).rename(real)
    file_link(task_dir / filename, real)
    with pytest.raises(TaskLoadError, match="symlink"):
        load_task(task_dir, root=tmp_path)


# --- same order and hash on every OS ------------------------------------------


def test_files_are_ordered_by_code_point_on_every_os(tmp_path: Path) -> None:
    """Windows paths compare case-insensitively; the hash must not."""
    task_dir = make_task(tmp_path, name="t")
    for name in ("a.sh", "B.sh"):
        (task_dir / "tests" / name).write_bytes(b"x\r\n")
    assert find_crlf_files(task_dir) == ("tests/B.sh", "tests/a.sh")


def test_task_dirs_are_ordered_by_code_point_on_every_os(tmp_path: Path) -> None:
    """Split sampling depends on this order."""
    make_task(tmp_path, name="a")
    make_task(tmp_path, name="B")
    assert find_task_dirs(tmp_path) == [tmp_path / "B", tmp_path / "a"]


@pytest.mark.skipif(sys.platform == "win32", reason="needs non-UTF-8 byte file names")
def test_non_utf8_names_are_reported_printably(tmp_path: Path) -> None:
    task_dir = make_task(tmp_path, name="t")
    env = os.fsencode(task_dir / "environment")
    with open(os.path.join(env, b"\xff.sh"), "wb") as f:
        f.write(b"x\r\n")
    os.symlink(b"\xfe", os.path.join(env, b"l\xfdnk"))
    info = load_task(task_dir, root=tmp_path)
    assert info.crlf_files == ("environment/\\xff.sh",)
    assert info.symlinks == ("environment/l\\xfdnk",)
    # Reports and logs are UTF-8; these must encode without error.
    json.dumps(info.crlf_files + info.symlinks, ensure_ascii=False).encode("utf-8")


def test_crlf_scan_does_not_skip_unreadable_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    task_dir = make_task(tmp_path, name="t")

    def deny(path: Path) -> Any:
        raise PermissionError(13, "Permission denied", str(path))

    monkeypatch.setattr(tasks_module, "open_no_follow", deny)
    with pytest.raises(OSError):
        find_crlf_files(task_dir)


# --- unreadable folders are errors, not gaps ---------------------------------


def _deny_scandir(monkeypatch: pytest.MonkeyPatch, blocked: str) -> None:
    real_scandir = os.scandir

    def fake(path: Any = ".") -> Any:
        if Path(os.fsdecode(path)).name == blocked:
            raise PermissionError(13, "Permission denied", os.fsdecode(path))
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", fake)


def test_load_task_fails_on_an_unreadable_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    task_dir = make_task(tmp_path, name="t")
    (task_dir / "environment" / "secret").mkdir()
    _deny_scandir(monkeypatch, "secret")
    with pytest.raises(TaskLoadError, match="cannot read"):
        load_task(task_dir, root=tmp_path)


def test_find_task_dirs_fails_on_an_unreadable_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    make_task(tmp_path, name="a")
    (tmp_path / "secret").mkdir()
    _deny_scandir(monkeypatch, "secret")
    with pytest.raises(TaskLoadError, match="cannot read"):
        find_task_dirs(tmp_path)


def test_find_task_dirs_can_collect_unreadable_folders(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One unreadable folder (say, a root-owned jobs/ folder) must not hide
    every other task; the caller gets the list and can warn."""
    make_task(tmp_path, name="a")
    (tmp_path / "secret").mkdir()
    make_task(tmp_path, name="z")
    _deny_scandir(monkeypatch, "secret")
    unreadable: list[Path] = []
    assert find_task_dirs(tmp_path, unreadable=unreadable) == [tmp_path / "a", tmp_path / "z"]
    assert unreadable == [tmp_path / "secret"]
