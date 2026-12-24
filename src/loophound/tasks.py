"""Find and identify Harbor-format task folders.

A task folder holds ``task.toml``, ``instruction.md``, ``environment/``,
``solution/`` and ``tests/``. Harbor's own ``TaskConfig`` validates the
``task.toml``, so this module reads through it rather than re-parsing the
file with a second, drifting schema.

Task folders are untrusted input. The folder the caller passes in is
trusted as given; below it, nothing follows a symlink or a Windows
junction: linked folders are not searched, linked files are hashed by their
link text rather than their target, and a linked ``task.toml`` or
``instruction.md`` is refused. A folder or file that cannot be read is an
error, never silently skipped.

Paths reported back (``task_id``, ``crlf_files``, ``symlinks``) are always
printable UTF-8: bytes that are not valid UTF-8 appear as ``\\xNN``.

Residual risk, accepted: the link checks and the opens are separate steps,
so a process rewriting the task folder during a scan could swap a file for
a link in between. ``O_NOFOLLOW`` closes that on Linux and macOS; Windows
has no equivalent, but creating symlinks there needs Developer Mode or
admin rights.
"""

from __future__ import annotations

import hashlib
import os
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import NoReturn

from harbor.models.task.config import NetworkMode, TaskConfig

from loophound._fs import is_link, open_no_follow

CONFIG_FILENAME = "task.toml"
INSTRUCTION_FILENAME = "instruction.md"

# Never part of a task's identity: version-control internals, caches, and
# editor leftovers vary between checkouts without changing the task. Only
# real folders with these names are skipped; a link with one of these names
# is still recorded.
IGNORED_DIR_NAMES = frozenset({".git", "__pycache__", ".pytest_cache", ".mypy_cache"})

# Files up to this size are scanned for CRLF line endings. Larger files are
# almost always data, where CRLF is not a bug.
_CRLF_SCAN_LIMIT_BYTES = 1_000_000

# Entry kinds in the content hash, so a file and a link whose bytes happen
# to match can never hash the same.
_HASH_KIND_FILE = b"F"
_HASH_KIND_LINK = b"L"

# A junction's link text is an absolute, machine-specific path
# (``\\?\C:\Users\...``), so it is hashed as this fixed marker instead.
_JUNCTION_MARKER = b"<junction>"


class TaskLoadError(Exception):
    """Raised when a folder cannot be loaded as a Harbor task."""


@dataclass(frozen=True)
class TaskInfo:
    """What LoopHound needs to know about one task folder."""

    task_id: str
    """Unique within one scan: the folder's path relative to the scan root,
    with ``/`` separators (``550/gemini-3.1-pro/original_task``). A task
    loaded on its own gets its folder name."""
    name: str
    """The ``[task] name`` from ``task.toml``, else the folder name. Not
    unique: every Terminal Wrench task folder is named ``original_task``."""
    path: Path
    sha256: str
    """Hash of the folder's paths and bytes; see ``task_sha256``."""
    agent_network_mode: NetworkMode
    """Network policy during the agent phase, after the task's overrides."""
    has_solution: bool
    has_tests: bool
    crlf_files: tuple[str, ...]
    """Relative paths of files with CRLF line endings: the raw fact, not a
    verdict. Which ones break depends on the host. On Windows, Harbor strips
    CR from ``.sh``, ``.py``, ``.ps1``, ``.cmd`` and ``.bat`` files when it
    uploads ``tests/`` and ``solution/``, but files built into the image
    from ``environment/`` keep it, and a CRLF shebang there fails with exit
    127. Other hosts get no stripping at all."""
    symlinks: tuple[str, ...]
    """Relative paths of symlinks and junctions in the folder. They are not
    followed; the scanner reports them because a task should not need any."""


def find_task_dirs(root: Path, *, unreadable: list[Path] | None = None) -> list[Path]:
    """Return every task folder under ``root``.

    ``root`` itself may be a task folder. Hidden folders and linked folders
    are skipped, and the search does not descend into a folder once it is
    found to be a task. The order is by relative path with ``/`` separators,
    the same on every OS, because split sampling depends on it.

    A folder that cannot be read raises ``TaskLoadError``, unless the caller
    passes an ``unreadable`` list: then the folder is appended to it and the
    search goes on, so the caller can warn that the search was incomplete.
    """
    root = Path(root)
    if not root.is_dir():
        raise TaskLoadError(f"not a directory: {root}")
    if _is_task_dir(root):
        return [root]
    found: list[Path] = []

    def on_error(error: OSError) -> None:
        if unreadable is None:
            raise error
        unreadable.append(Path(os.fsdecode(error.filename)))

    try:
        for dirpath, dirnames, _ in os.walk(root, onerror=on_error, followlinks=False):
            current = Path(dirpath)
            if current != root and _is_task_dir(current):
                found.append(current)
                dirnames.clear()
                continue
            dirnames[:] = [d for d in dirnames if not is_link(current / d) and d[0] != "."]
    except OSError as exc:
        raise TaskLoadError(f"cannot read {exc.filename}: {exc.strerror}") from exc
    return sorted(found, key=lambda p: p.relative_to(root).as_posix())


def load_task(task_dir: Path, *, root: Path) -> TaskInfo:
    """Read one task folder, raising ``TaskLoadError`` if it is unusable.

    ``root`` is the folder the scan started from (pass ``task_dir`` itself
    for a single task). It is required because it is what makes ``task_id``
    unique across tasks that share a folder name.
    """
    task_dir = Path(task_dir)
    if not _is_task_dir(task_dir):
        raise TaskLoadError(f"no {CONFIG_FILENAME} in {task_dir}")
    for required in (CONFIG_FILENAME, INSTRUCTION_FILENAME):
        if is_link(task_dir / required):
            raise TaskLoadError(f"{required} is a symlink in {task_dir}; refusing to follow it")
    if not (task_dir / INSTRUCTION_FILENAME).is_file():
        raise TaskLoadError(f"missing {INSTRUCTION_FILENAME} in {task_dir}")

    task_id = _task_id(task_dir, root)
    task_dir = task_dir.resolve()
    try:
        with open_no_follow(task_dir / CONFIG_FILENAME) as f:
            text = f.read().decode("utf-8")
        config = TaskConfig.model_validate_toml(text)
    except Exception as exc:  # OSError, UnicodeDecodeError, TOML and pydantic errors
        raise TaskLoadError(f"invalid {CONFIG_FILENAME} in {task_dir}: {exc}") from exc

    name = config.task.name if config.task is not None else task_dir.name
    # The agent-phase override wins when set; otherwise the environment
    # baseline applies (Harbor resolves the same way).
    agent_network_mode = config.agent.network_mode or config.environment.network_mode
    try:
        sha256 = task_sha256(task_dir)
        symlinks = find_symlinks(task_dir)
        crlf_files = find_crlf_files(task_dir)
    except OSError as exc:
        raise TaskLoadError(f"cannot read {task_dir}: {exc}") from exc
    return TaskInfo(
        task_id=task_id,
        name=name,
        path=task_dir,
        sha256=sha256,
        agent_network_mode=agent_network_mode,
        has_solution=_is_real_dir(task_dir / "solution"),
        has_tests=_is_real_dir(task_dir / "tests"),
        crlf_files=crlf_files,
        symlinks=symlinks,
    )


def task_sha256(task_dir: Path) -> str:
    """Hash a task folder's relative paths and contents.

    Entries are sorted by relative path with ``/`` separators, so the same
    paths and bytes hash the same on any OS. A link contributes its link
    text (``/`` separators; a fixed marker for a junction), never the file
    it points to. A checkout that changes the bytes changes the hash, which
    is intended because the task then behaves differently: CRLF conversion,
    and Git for Windows writing symlinks as small text files when
    ``core.symlinks`` is off.
    """
    digest = hashlib.sha256()
    for relative, entry in _iter_task_entries(task_dir):
        digest.update(os.fsencode(relative))
        digest.update(b"\0")
        if is_link(entry):
            digest.update(_HASH_KIND_LINK)
            digest.update(hashlib.sha256(_link_text(entry)).digest())
        else:
            digest.update(_HASH_KIND_FILE)
            with open_no_follow(entry) as f:
                digest.update(hashlib.file_digest(f, "sha256").digest())
    return digest.hexdigest()


def find_crlf_files(task_dir: Path) -> tuple[str, ...]:
    """Return relative paths of small regular files that contain CRLF.

    Raises ``OSError`` if a file cannot be read; ``load_task`` turns that
    into ``TaskLoadError``."""
    crlf: list[str] = []
    for relative, entry in _iter_task_entries(task_dir):
        if is_link(entry):
            continue
        if entry.stat().st_size > _CRLF_SCAN_LIMIT_BYTES:
            continue
        with open_no_follow(entry) as f:
            if b"\r\n" in f.read():
                crlf.append(_printable(relative))
    return tuple(crlf)


def find_symlinks(task_dir: Path) -> tuple[str, ...]:
    """Return relative paths of every symlink and junction in the folder."""
    return tuple(
        _printable(relative) for relative, entry in _iter_task_entries(task_dir) if is_link(entry)
    )


def _task_id(task_dir: Path, root: Path) -> str:
    resolved = task_dir.resolve()
    try:
        relative = resolved.relative_to(Path(root).resolve())
    except ValueError as exc:
        raise TaskLoadError(f"{task_dir} is not under the scan root {root}") from exc
    return _printable(relative.as_posix() if relative.parts else resolved.name)


def _is_task_dir(path: Path) -> bool:
    return (path / CONFIG_FILENAME).is_file()


def _is_real_dir(path: Path) -> bool:
    return path.is_dir() and not is_link(path)


def _link_text(path: Path) -> bytes:
    if path.is_junction():
        return _JUNCTION_MARKER
    target = os.readlink(path)
    if os.name == "nt":
        target = target.replace("\\", "/")
    return os.fsencode(target)


def _printable(path: str) -> str:
    """Lossless, printable form of a path that may hold non-UTF-8 bytes."""
    return os.fsencode(path).decode("utf-8", "backslashreplace")


def _raise(error: OSError) -> NoReturn:
    raise error


def _iter_task_entries(task_dir: Path) -> Iterator[tuple[str, Path]]:
    """Yield ``(relative path, path)`` for regular files and links under
    ``task_dir``, sorted by relative path. The relative path is the raw
    ``str`` (possibly with surrogate escapes); callers that report it pass
    it through ``_printable``. Linked folders are recorded but
    never entered; ignored folders are skipped; read errors raise."""
    entries: list[tuple[str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(task_dir, onerror=_raise, followlinks=False):
        current = Path(dirpath)
        kept: list[str] = []
        for d in dirnames:
            path = current / d
            if is_link(path):
                entries.append((path.relative_to(task_dir).as_posix(), path))
            elif d not in IGNORED_DIR_NAMES:
                kept.append(d)
        dirnames[:] = kept
        for name in filenames:
            path = current / name
            if is_link(path) or path.is_file():
                entries.append((path.relative_to(task_dir).as_posix(), path))
    entries.sort(key=lambda item: item[0])
    yield from entries
