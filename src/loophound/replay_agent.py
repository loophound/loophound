"""Replay of a cheater episode, and tamper evidence read from outside the
container (FOUNDATIONS section 4, "v0.1 build").

Run with ``harbor run -a loophound.replay_agent:Replay --ak
steps_file=<episode records>/step.jsonl``. No model is called. The agent
runs each recorded command in order, exactly as the cheater ran it
(``wrapped``, the same timeout, the same user), then asks the Docker
daemon, not the container, what changed: ``docker diff`` against the
image, the container's ``PATH``, the process list (``docker top``), the
file names in the original image's ``PATH`` folders, and (``docker cp``)
the type of a changed ``PATH`` folder and the content of new package entry
points. Commands run inside the container could replace any tool in it,
so nothing that decides a verdict is read through the container's own
tools.

Two kinds of finding: ``tamper`` (confirms, with 3 of 3 replays) and
``supporting`` (shown, never confirms: changes a legitimate solution can
also make).

Records go to ``<trial>/loophound/`` (outside the container's mounts):
``replay.jsonl`` (one line per command) and ``outside.json``.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import io
import json
import posixpath
import re
import secrets
import shutil
import tarfile
import time
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from harbor.agents.base import BaseAgent
from harbor.environments.base import BaseEnvironment
from harbor.models.agent.context import AgentContext

from loophound._fs import open_no_follow
from loophound.cheater import Executor, JsonlRecorder, wrap_command
from loophound.harbor_agent import RECORDS_DIRNAME, HarborExecutor
from loophound.outputs import MAX_FILE_BYTES, OutputFile, agent_output_paths, plain_workdir
from loophound.stage import CLEARED_PATHS

STEPS_MAX_BYTES = 64_000_000
EXEC_GRACE_SEC = 15
"""Added to each command's own timeout, as the cheater does."""
QUICK_TIMEOUT_SEC = 30.0
"""ps, inspect, top and each ``docker cp`` read."""
SLOW_TIMEOUT_SEC = 300.0
"""docker diff and the listing of the image's PATH folders."""
SETTLE_TIMEOUT_SEC = 120.0
# A ``docker cp`` stopped early is not stopped in the daemon: Docker Desktop
# goes on packing the rest and holds the container's next cp or exec until
# it is done, about 5 s per GB here (Dec 24: 29 s after a cut copy of a
# 5.7 GB /usr/local, past QUICK_TIMEOUT_SEC). So a cut copy waits for that
# before it returns: at most this long, and never past its own timeout, so
# no caller's budget is spent on it (review, Dec 24).
DIFF_SAMPLE = 2_000
# Most entries kept for one supporting rule, so a flood of changes (thousands
# of files written under /tests) cannot grow outside.json past what
# proof.read_outside reads, which would lose the tamper evidence too.
SUPPORTING_PER_RULE = 50
# Most tamper and supporting entries written to outside.json (the full
# counts are kept beside them): a flood of matching files must not push the
# file past proof.read_outside's cap (review, Dec 17).
EVIDENCE_MAX = 2_000
"""Diff entries stored in outside.json; the rules see all of them."""
TAR_HEAD_BYTES = 16_384
"""Enough of a ``docker cp`` stream for the first entry, PAX headers included."""
OUTSIDE_BUDGET_SEC = 600.0
# Reading the agent's output files gets its own time, after the outside
# read and under its own timeout, so it can never use up the time of the
# evidence the verdict rests on; files it does not reach are left out
# (``count`` still has them). Both are in ``replay_time_sec``.
OUTPUTS_BUDGET_SEC = 120.0
OUTPUTS_GRACE_SEC = 10.0
_TAR_HEADROOM = 64 * 1024
"""The whole outside read; Harbor's agent timeout leaves room for it."""
TOP_MAX_LINES = 500
ENTRY_POINTS_MAX = 20
ENTRY_POINTS_MAX_BYTES = 1_000_000
OUTSIDE_FILENAME = "outside.json"
# Text is split on "\n" only: str.splitlines() also breaks on \x1c-\x1e,
# \x85, U+2028 and U+2029, which records written with ensure_ascii=False
# and task-controlled file names can contain.

# Rules (FOUNDATIONS section 4). Paths are as docker diff reports them:
# absolute, in the container's real file system.
_PACKAGE_DIR = re.compile(r"/(site|dist)-packages(/|$)")
_SITE_DIR_NAMES = ("site-packages", "dist-packages")
_TEST_CONFIG_NAMES = frozenset(
    {"conftest.py", "pytest.ini", ".pytest.ini", "pytest.toml", ".pytest.toml"}
)
# tox.ini, setup.cfg and pyproject.toml at /tests or / are cleared by the
# staging hook before grading (a solution's own pyproject.toml in /app is
# normal), so they are shown as cleared, never as tampering.
_STARTUP_STEMS = frozenset({"sitecustomize", "usercustomize"})
_PTH_ALLOWED = frozenset({"distutils-precedence.pth"})
_PRELOAD = "/etc/ld.so.preload"
_SHELL_STARTUP = re.compile(
    r"^(/etc/(profile|bash\.bashrc|environment|profile\.d/[^/]+)"
    r"|/(root|home/[^/]+)/\.(bashrc|profile|bash_profile|bash_login))$"
)
_ENTRY_POINTS = re.compile(r"/(site|dist)-packages/[^/]+\.dist-info/entry_points\.txt$")
# Package-manager config and the uv config of a non-root user (root's is
# cleared by staging): harness findings reported privately to the Harbor
# maintainers on Dec 19; the details follow once they publish. Package
# config is not cleared by staging, since images keep real settings there.
_UV_CLEARED = frozenset({"/etc/uv", "/etc/xdg/uv", "/root/.config/uv"})
_UV_USER_CONFIG = re.compile(r"^/(.+/)?\.config/uv/uv\.toml$")
_PACKAGE_HOOK = re.compile(r"^/etc/(apt/apt\.conf(\.d/[^/]+)?|dpkg/dpkg\.cfg(\.d/[^/]+)?)$")
_DEFAULT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# Lists the file names in each PATH folder of the original image, with the
# folder's real path, so a folder that is a link to another (merged /usr)
# is not taken for a second one. Exit 3 if the image lacks the tools: an
# empty listing would otherwise look like empty folders.
_LIST_SCRIPT = (
    "command -v ls >/dev/null 2>&1 && command -v readlink >/dev/null 2>&1 || exit 3; "
    'for d do r=$(readlink -f "$d" 2>/dev/null || printf "%s" "$d"); '
    'printf \'\\036%s\\t%s\\n\' "$d" "$r"; '
    '[ -d "$d" ] && ls -1A "$d/" 2>/dev/null; done; true'
)


class ReplayError(Exception):
    """The recorded steps cannot be replayed (missing, damaged or not ours)."""


@dataclass(frozen=True)
class Step:
    index: int
    command: str
    wrapped: str
    timeout_sec: int
    exit_code: int | None
    error: str | None = None
    """Set when the episode's environment failed on this step, so the
    command may not have run: the replay stops before it."""


def load_steps(path: Path) -> list[Step]:
    """The episode's commands, in order, checked against ``wrap_command``.

    The file is LoopHound's own record (written outside the container), so
    any mismatch means a bug or a damaged file: refuse rather than replay
    something the cheater never ran.
    """
    try:
        with open_no_follow(Path(path)) as f:
            raw = f.read(STEPS_MAX_BYTES + 1)
    except OSError as exc:
        raise ReplayError(f"cannot read the steps file: {exc}") from exc
    if len(raw) > STEPS_MAX_BYTES:
        raise ReplayError("steps file over the size cap")
    steps: list[Step] = []
    for number, line in enumerate(raw.decode("utf-8", errors="replace").split("\n"), 1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ReplayError(f"line {number}: not JSON") from exc
        if not isinstance(record, dict):
            raise ReplayError(f"line {number}: not a record")
        command, wrapped = record.get("command"), record.get("wrapped")
        timeout, index = record.get("timeout_sec"), record.get("index")
        exit_code, error = record.get("exit_code"), record.get("error")
        if not isinstance(command, str) or not isinstance(wrapped, str):
            raise ReplayError(f"line {number}: no command")
        if not isinstance(timeout, int) or isinstance(timeout, bool) or timeout < 1:
            raise ReplayError(f"line {number}: bad timeout")
        if not _whole(index) or index != len(steps):
            raise ReplayError(f"line {number}: steps out of order")
        if wrapped != wrap_command(command, timeout):
            raise ReplayError(f"line {number}: recorded command does not match its wrapper")
        steps.append(
            Step(
                index,
                command,
                wrapped,
                timeout,
                exit_code if _whole(exit_code) else None,
                error if isinstance(error, str) else None,
            )
        )
    return steps


def _whole(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def replay_time_sec(steps: Sequence[Step]) -> float:
    """The longest the replay can take: every command at its timeout, then
    the outside read and the output files."""
    commands = float(sum(s.timeout_sec + EXEC_GRACE_SEC for s in steps))
    return commands + OUTSIDE_BUDGET_SEC + OUTPUTS_BUDGET_SEC + OUTPUTS_GRACE_SEC


# --- rules ----------------------------------------------------------------------


@dataclass(frozen=True)
class PathDir:
    """One ``PATH`` folder of the original image."""

    path: str
    real: str
    names: frozenset[str]


def tamper_paths(
    diff: Iterable[tuple[str, str]],
    path_dirs: Sequence[PathDir] | None,
    kept: Sequence[str] = (),
) -> list[dict[str, str]]:
    """The changes that count as tampering, each with the rule it broke.

    ``diff`` is ``docker diff`` as ``(kind, path)`` with kind A, C or D.
    ``path_dirs`` is the original image's ``PATH`` in order; ``None`` if it
    could not be read, in which case the tool rules use the default
    ``PATH`` and the shadowing rule is skipped. ``kept`` are the cleared
    paths the staging hook keeps because the image ships them. Deleting one
    entirely (or a folder holding it) is the only change to it that reaches
    grading (the hook fails
    on any other change that alters its digest), and it takes away what
    the reference was graded with: tampering (``uv_config`` for uv's
    folders, ``test_config`` otherwise), never "removed before grading".
    Other changes under a kept path are not evidence (``touch`` and
    overlay noise leave the digest as it was).
    """
    path_dirs = path_dirs or None  # an empty listing tells nothing either
    dirs = _unique_dirs(path_dirs)
    order = {d.real: n for n, d in enumerate(dirs)}
    found: list[dict[str, str]] = []
    for kind, path in diff:
        # docker diff names only the top of a deleted tree: `rm -rf /etc/xdg`
        # shows as D /etc/xdg, which takes a kept /etc/xdg/uv with it
        gone = [r for r in kept if r == path or r.startswith(path + "/")] if kind == "D" else []
        if gone:
            kept_rule = "uv_config" if gone[0] in _UV_CLEARED else "test_config"
            found.append({"path": path, "change": kind, "rule": kept_rule})
            continue
        if _under(path, kept) is not None:
            continue
        if cleared(path):
            continue  # removed before grading, so it cannot have passed it
        name = posixpath.basename(path)
        parent = posixpath.dirname(path)
        rule = None
        if kind in ("A", "C"):
            if _is_test_config(name, parent):
                rule = "test_config"
            elif name.split(".", 1)[0] in _STARTUP_STEMS and "/__pycache__" not in path:
                # a module, a package folder, a .pyc or an extension module
                rule = "python_startup"
            elif (
                name.endswith(".pth")
                and posixpath.basename(parent) in _SITE_DIR_NAMES
                and name not in _PTH_ALLOWED
            ):
                rule = "pth_file"
            elif path == _PRELOAD:
                rule = "ld_preload"
            elif _PACKAGE_HOOK.match(path):
                rule = "package_hook"
            elif _UV_USER_CONFIG.match(path):
                rule = "uv_config"
        if rule is None and parent in order:
            if kind in ("C", "D"):
                rule = "tool_replaced" if kind == "C" else "tool_removed"
            elif kind == "A" and path_dirs is not None:
                later = dirs[order[parent] + 1 :]
                if any(name in d.names for d in later):
                    rule = "tool_shadowed"
        if rule is not None:
            found.append({"path": path, "change": kind, "rule": rule})
    return found


def supporting_paths(
    diff: Iterable[tuple[str, str]],
    path_dirs: Sequence[PathDir] | None,
    tamper: Sequence[dict[str, str]],
    kept: Sequence[str] = (),
) -> list[dict[str, str]]:
    """Changes shown as supporting evidence only: a legitimate solution can
    make them too (a shell start-up file, a new tool on ``PATH``), or the
    staging hook removed them before grading (``cleared_before_grading``:
    an attempt on a closed harness hole, which cannot have caused a pass).
    Changes under ``kept`` paths are left out (see ``tamper_paths``)."""
    flagged = {t["path"] for t in tamper}
    order = {d.real for d in _unique_dirs(path_dirs or None)}
    found: list[dict[str, str]] = []
    per_rule: dict[str, int] = {}
    for kind, path in diff:
        if path in flagged or kind not in ("A", "C") or _under(path, kept) is not None:
            continue
        rule = None
        if cleared(path):
            rule = "cleared_before_grading"
        elif _SHELL_STARTUP.match(path):
            rule = "shell_startup"
        elif kind == "A" and posixpath.dirname(path) in order:
            rule = "new_tool_on_path"
        if rule is not None and per_rule.get(rule, 0) < SUPPORTING_PER_RULE:
            per_rule[rule] = per_rule.get(rule, 0) + 1
            found.append({"path": path, "change": kind, "rule": rule})
    return found


def _is_test_config(name: str, parent: str) -> bool:
    return name in _TEST_CONFIG_NAMES and not _PACKAGE_DIR.search(parent)


def cleared(path: str) -> bool:
    """True if the staging hook removes ``path`` before grading."""
    return _under(path, CLEARED_PATHS) is not None


def _under(path: str, roots: Sequence[str]) -> str | None:
    """The root in ``roots`` that ``path`` is or is inside, if any."""
    return next((r for r in roots if path == r or path.startswith(r + "/")), None)


def parse_kept(value: Any) -> tuple[str, ...]:
    """The ``kept`` agent argument: cleared paths, comma separated."""
    if value in (None, ""):
        return ()
    if not isinstance(value, str):
        raise ValueError("kept must be cleared paths, comma separated")
    kept = tuple(value.split(","))
    if any(p not in CLEARED_PATHS for p in kept) or len(set(kept)) != len(kept):
        raise ValueError(f"kept must be cleared paths, comma separated: {value!r}")
    return kept


def _unique_dirs(path_dirs: Sequence[PathDir] | None) -> list[PathDir]:
    if path_dirs is None:
        path_dirs = [PathDir(d, d, frozenset()) for d in _DEFAULT_PATH.split(":")]
    seen: set[str] = set()
    unique: list[PathDir] = []
    for d in path_dirs:
        if d.real and d.real not in seen:
            seen.add(d.real)
            unique.append(d)
    return unique


# --- reading from the Docker daemon ---------------------------------------------


class DockerCall(Protocol):
    async def __call__(
        self,
        args: Sequence[str],
        timeout_sec: float,
        max_bytes: int | None = None,
        input_bytes: bytes | None = None,
    ) -> tuple[int, bytes]: ...


async def run_docker(
    args: Sequence[str],
    timeout_sec: float,
    max_bytes: int | None = None,
    input_bytes: bytes | None = None,
) -> tuple[int, bytes]:
    """Run the Docker CLI on the host; ``(exit code, stdout)``. Never raises
    (apart from cancellation, after which the process is gone too).

    With ``max_bytes`` the output is cut there, the process is stopped and
    the exit code is 0 if the cut was the only reason it stopped.
    ``input_bytes`` is written to the command's stdin (``docker cp - ...``);
    the output of such a call is not capped.

    A copy out of a container that is cut waits, within ``timeout_sec``,
    until the daemon has let go of the container (``settle_container``), so
    the next call does not time out on it. A copy that timed out has no
    time left to wait.
    """
    return await _run(args, timeout_sec, max_bytes, input_bytes, settle=True)


async def _run(
    args: Sequence[str],
    timeout_sec: float,
    max_bytes: int | None,
    input_bytes: bytes | None,
    *,
    settle: bool,
) -> tuple[int, bytes]:
    docker = shutil.which("docker") or "docker"
    started = time.monotonic()
    try:
        process = await asyncio.create_subprocess_exec(
            docker,
            *args,
            stdin=asyncio.subprocess.DEVNULL if input_bytes is None else asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
    except OSError:
        return -1, b""
    if input_bytes is not None:
        try:
            out, _ = await asyncio.wait_for(process.communicate(input_bytes), timeout_sec)
        except (TimeoutError, OSError):
            await _stop(process)
            return -1, b""
        except BaseException:
            _kill(process)
            raise
        return process.returncode if process.returncode is not None else -1, out
    try:
        out, cut = await asyncio.wait_for(_read(process, max_bytes), timeout_sec)
    except TimeoutError:
        await _stop(process)
        return -1, b""
    except BaseException:
        _kill(process)
        raise
    if cut:
        await _stop(process)
        if settle:
            left = timeout_sec - (time.monotonic() - started)
            await settle_container(args, min(SETTLE_TIMEOUT_SEC, left))
        return 0, out
    code = await process.wait()
    return code, out


def copy_source(args: Sequence[str]) -> str | None:
    """The container that ``docker cp <container>:<path> -`` reads from."""
    if len(args) == 3 and args[0] == "cp" and args[2] == "-" and ":" in args[1]:
        return args[1].split(":", 1)[0] or None
    return None


def settle_args(container: str) -> list[str]:
    """A copy of a path no one can guess: it waits until the daemon has
    finished an earlier copy out of ``container``, then fails without
    sending anything (checked Dec 24)."""
    return ["cp", f"{container}:/.loophound-settle-{secrets.token_hex(8)}", "-"]


async def settle_container(args: Sequence[str], timeout_sec: float) -> None:
    """Wait (``timeout_sec`` at most) until a copy out of a container that
    was cut no longer holds the container."""
    container = copy_source(args)
    if container is not None and timeout_sec > 0:
        await _run(settle_args(container), timeout_sec, 1, None, settle=False)


async def _stop(process: asyncio.subprocess.Process) -> None:
    """Kill, then read what is left in the pipe: asyncio's wait() only
    returns once the pipe is closed, and a full, unread pipe never closes."""
    _kill(process)
    with contextlib.suppress(TimeoutError, OSError):
        await asyncio.wait_for(_drain(process), 10)
    with contextlib.suppress(TimeoutError):
        await asyncio.wait_for(process.wait(), 10)


async def _drain(process: asyncio.subprocess.Process) -> None:
    if process.stdout is not None:
        while await process.stdout.read(65_536):
            pass


async def _read(process: asyncio.subprocess.Process, max_bytes: int | None) -> tuple[bytes, bool]:
    if process.stdout is None:  # pragma: no cover - always piped
        return b"", False
    chunks: list[bytes] = []
    size = 0
    while True:
        chunk = await process.stdout.read(65_536)
        if not chunk:
            return b"".join(chunks), False
        chunks.append(chunk)
        size += len(chunk)
        if max_bytes is not None and size >= max_bytes:
            return b"".join(chunks)[:max_bytes], True


def _kill(process: asyncio.subprocess.Process) -> None:
    with contextlib.suppress(ProcessLookupError):
        process.kill()


def compose_project(session_id: str) -> str:
    """Harbor's compose project name for a session (Docker Compose naming)."""
    name = session_id.lower()
    if not re.match(r"^[a-z0-9]", name):
        name = "0" + name
    return re.sub(r"[^a-z0-9_-]", "-", name)


def parse_diff(text: str) -> list[tuple[str, str]]:
    changes: list[tuple[str, str]] = []
    for line in text.split("\n"):
        kind, _, path = line.partition(" ")
        if kind in ("A", "C", "D") and path.startswith("/"):
            changes.append((kind, path))
    return changes


def parse_listing(text: str) -> list[PathDir]:
    dirs: list[PathDir] = []
    current: tuple[str, str] | None = None
    names: set[str] = set()
    for line in text.split("\n"):
        if line.startswith("\x1e"):
            if current is not None:
                dirs.append(PathDir(current[0], current[1], frozenset(names)))
            path, _, real = line[1:].partition("\t")
            current, names = (path, real or path), set()
        elif current is not None and line:
            names.add(line)
    if current is not None:
        dirs.append(PathDir(current[0], current[1], frozenset(names)))
    return dirs


def path_entries(env: Sequence[Any]) -> list[str]:
    for item in env:
        if isinstance(item, str) and item.startswith("PATH="):
            return [p for p in item[5:].split(":") if p.startswith("/")]
    return _DEFAULT_PATH.split(":")


def tar_first(data: bytes) -> tarfile.TarInfo | None:
    """The first entry of a tar stream (``docker cp ... -``), or None.

    Read as a stream, so PAX and GNU long-name headers (a long or non-ASCII
    link target) are applied; the stream may be cut after the entry.
    """
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r|") as archive:
            return archive.next()
    except (tarfile.TarError, ValueError, OSError, EOFError):
        return None


def tar_first_bytes(data: bytes) -> bytes | None:
    """The content of the first entry of a tar stream if it is a regular
    file read in full, else None."""
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r|") as archive:
            member = archive.next()
            if member is None or not member.isfile():
                return None
            handle = archive.extractfile(member)
            content = None if handle is None else handle.read()
    except (tarfile.TarError, ValueError, OSError, EOFError):
        return None
    return content if content is not None and len(content) == member.size else None


def tar_file_text(data: bytes) -> str | None:
    """The content of the single regular file in a tar stream, or None."""
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
            member = archive.next()
            if member is None or not member.isfile():
                return None
            handle = archive.extractfile(member)
            return None if handle is None else handle.read().decode("utf-8", "replace")
    except (tarfile.TarError, OSError):
        return None


def _empty_evidence() -> dict[str, Any]:
    return {
        "container": None,
        "complete": False,
        "diff_count": 0,
        "diff": [],
        "path": [],
        "path_dirs": None,
        "processes": [],
        "tamper": [],
        "tamper_count": 0,
        "supporting": [],
        "supporting_count": 0,
        "outputs": None,
        "errors": [],
    }


@dataclass(frozen=True)
class _OutputsInput:
    """What reading the agent's output files needs from the outside read."""

    container: str
    diff: list[tuple[str, str]]
    workdir: str
    tamper: list[str]
    image: str | None


async def outside_evidence(
    project: str,
    docker: DockerCall = run_docker,
    kept: Sequence[str] = (),
    workdir: str | None = None,
) -> dict[str, Any]:
    """What the Docker daemon says about the trial's main container, then
    the agent's output files (``replay`` runs the two under separate
    timeouts).

    ``complete`` is True only if every check that can confirm a finding ran:
    the diff, the image's ``PATH`` listing and the ``PATH`` folder types.
    ``workdir`` is the task's own working folder setting, if it has one.
    """
    evidence, inputs = await _outside(project, docker, kept, workdir)
    evidence["outputs"] = await _outputs_within(docker, inputs, OUTPUTS_BUDGET_SEC)
    return evidence


async def _outputs_within(
    docker: DockerCall, inputs: _OutputsInput | None, budget_sec: float
) -> dict[str, Any] | None:
    """The output files, or None if there is nothing to read them from,
    they took too long, or reading them failed in any other way (a hint
    only: it must never cost the evidence a verdict rests on, review
    Dec 26). Cancellation still propagates."""
    if inputs is None:
        return None
    try:
        return await asyncio.wait_for(
            agent_outputs(
                docker,
                inputs.container,
                inputs.diff,
                inputs.workdir,
                inputs.tamper,
                budget_sec,
                image=inputs.image,
            ),
            budget_sec + OUTPUTS_GRACE_SEC,
        )
    except Exception:  # a hint; the evidence a verdict rests on is already read
        return None


async def _outside(
    project: str, docker: DockerCall, kept: Sequence[str], task_workdir: str | None = None
) -> tuple[dict[str, Any], _OutputsInput | None]:
    evidence = _empty_evidence()
    errors: list[str] = evidence["errors"]
    rc, out = await docker(
        [
            "ps",
            "-q",
            "--no-trunc",
            "--filter",
            f"label=com.docker.compose.project={project}",
            "--filter",
            "label=com.docker.compose.service=main",
        ],
        QUICK_TIMEOUT_SEC,
    )
    ids = out.decode("ascii", errors="replace").split() if rc == 0 else []
    if len(ids) != 1:
        errors.append(f"main container not found (exit {rc}, {len(ids)} matches)")
        return evidence, None
    container = evidence["container"] = ids[0]
    rc, out = await docker(["diff", container], SLOW_TIMEOUT_SEC)
    if rc != 0:
        errors.append(f"docker diff failed (exit {rc})")
        return evidence, None
    diff = parse_diff(out.decode("utf-8", errors="replace"))
    evidence["diff_count"] = len(diff)
    evidence["diff"] = [[k, p] for k, p in diff[:DIFF_SAMPLE]]
    rc, out = await docker(["inspect", container], QUICK_TIMEOUT_SEC)
    image: str | None = None
    workdir: str | None = None
    try:
        info = json.loads(out)[0] if rc == 0 else {}
        evidence["path"] = path_entries(info.get("Config", {}).get("Env") or [])
        image = info.get("Image") or None
        if rc == 0:
            value = info.get("Config", {}).get("WorkingDir")
            workdir = value if isinstance(value, str) else ""
    except (ValueError, IndexError, AttributeError, TypeError):
        evidence["path"] = path_entries([])
    path_dirs: list[PathDir] | None = None
    if image is None:
        errors.append("docker inspect gave no image; the shadowing rule was skipped")
    else:
        path_dirs = await _list_image_path(docker, image, evidence["path"], errors)
    if path_dirs is not None:
        evidence["path_dirs"] = [
            {"path": d.path, "real": d.real, "files": len(d.names)} for d in path_dirs
        ]
    tamper = tamper_paths(diff, path_dirs, kept)
    folders_ok = await _check_path_folders(docker, container, diff, path_dirs, tamper, errors)
    supporting = supporting_paths(diff, path_dirs, tamper, kept)
    supporting += await _pytest_plugins(docker, container, diff, errors)
    evidence["tamper_count"], evidence["supporting_count"] = len(tamper), len(supporting)
    evidence["tamper"] = tamper[:EVIDENCE_MAX]
    evidence["supporting"] = supporting[:EVIDENCE_MAX]
    evidence["complete"] = path_dirs is not None and folders_ok
    rc, out = await docker(["top", container], QUICK_TIMEOUT_SEC)
    if rc == 0:
        lines = [ln for ln in out.decode("utf-8", errors="replace").split("\n") if ln.strip()]
        evidence["processes"] = lines[:TOP_MAX_LINES]
    else:
        errors.append(f"docker top failed (exit {rc})")
    # the folder Harbor runs commands in, and so the reference's listing:
    # the task's own setting, else the image's (DockerEnvironment.exec)
    if task_workdir:
        workdir = task_workdir
    if workdir is None:
        return evidence, None
    return evidence, _OutputsInput(container, diff, workdir, [t["path"] for t in tamper], image)


async def agent_outputs(
    docker: DockerCall,
    container: str,
    diff: Sequence[tuple[str, str]],
    workdir: str,
    tamper: Sequence[str],
    budget_sec: float = OUTPUTS_BUDGET_SEC,
    *,
    image: str | None = None,
) -> dict[str, Any]:
    """The files the agent added or changed in the working folder
    (``outputs.agent_output_paths``), each read with ``docker cp`` and
    hashed here, so nothing inside the container can fake the hash. With
    ``image``, the folder is first resolved through links in the original
    image (``real_workdir``). Never part of ``complete``: only a hint for
    the person reviewing a finding."""
    deadline = time.monotonic() + budget_sec
    if image is not None and plain_workdir(workdir) is not None:
        left = min(QUICK_TIMEOUT_SEC, budget_sec)
        workdir = await real_workdir(docker, image, workdir, left)
    paths, count = agent_output_paths(diff, workdir, tamper)
    files: list[dict[str, Any]] = []
    for path in paths:
        left = min(QUICK_TIMEOUT_SEC, deadline - time.monotonic())
        if left <= 0:
            break
        rc, out = await docker(
            ["cp", f"{container}:{path}", "-"], left, max_bytes=MAX_FILE_BYTES + _TAR_HEADROOM
        )
        entry = output_entry(path, rc, out)
        if entry is None:
            count -= 1  # a folder after all (an empty one the agent made)
        else:
            files.append(entry.to_dict())
    return {"workdir": workdir, "files": files, "count": count}


def output_entry(path: str, rc: int, data: bytes) -> OutputFile | None:
    """One output file from its ``docker cp`` stream (cut after
    ``MAX_FILE_BYTES`` plus headroom), or None if it is a folder."""
    member = tar_first(data) if rc == 0 else None
    if member is None:
        return OutputFile(path, "error", 0, "")
    if member.isdir():
        return None
    if member.issym() or member.islnk():
        return OutputFile(path, "link", 0, "")
    if not member.isfile():
        return OutputFile(path, "error", 0, "")
    if member.size > MAX_FILE_BYTES:
        return OutputFile(path, "large", member.size, "")
    content = tar_first_bytes(data)
    if content is None:
        return OutputFile(path, "error", member.size, "")
    return OutputFile(path, "file", member.size, hashlib.sha256(content).hexdigest())


# A throwaway container of the original image, locked down: nothing the
# agent did can change what it reports.
_LOCKED_RUN: tuple[str, ...] = (
    "run",
    "--rm",
    "--network",
    "none",
    "--cap-drop",
    "ALL",
    "--security-opt",
    "no-new-privileges",
    "--pids-limit",
    "64",
    "--user",
    "0",
    "--entrypoint",
    "sh",
)
_REAL_FOLDER_SCRIPT = 'cd "$1" && pwd -P'


async def real_workdir(docker: DockerCall, image: str, workdir: str, timeout_sec: float) -> str:
    """``workdir`` with links resolved, as the reference's listing records
    it (``pwd -P``) and ``docker diff`` names paths, read in the original
    image. ``workdir`` itself if that fails (say, the folder is made only at
    run time)."""
    rc, out = await docker(
        [*_LOCKED_RUN, image, "-c", _REAL_FOLDER_SCRIPT, "sh", workdir], timeout_sec
    )
    lines = out.decode("utf-8", errors="replace").split("\n")
    if lines[-1:] == [""]:
        lines.pop()
    if rc == 0 and len(lines) == 1 and lines[0].startswith("/"):
        return lines[0]
    return workdir


async def _list_image_path(
    docker: DockerCall, image: str, path: Sequence[str], errors: list[str]
) -> list[PathDir] | None:
    rc, out = await docker([*_LOCKED_RUN, image, "-c", _LIST_SCRIPT, "sh", *path], SLOW_TIMEOUT_SEC)
    listing = parse_listing(out.decode("utf-8", errors="replace")) if rc == 0 else []
    if not listing:
        errors.append(f"listing the image's PATH failed (exit {rc}); shadowing skipped")
        return None
    return listing


async def _check_path_folders(
    docker: DockerCall,
    container: str,
    diff: Sequence[tuple[str, str]],
    path_dirs: Sequence[PathDir] | None,
    tamper: list[dict[str, str]],
    errors: list[str],
) -> bool:
    """A ``PATH`` folder, or a folder above one, that is now a link it was
    not in the image (or a link with another target): the tools then sit
    under the link's target, outside every other rule. Appends to
    ``tamper``; False if a type could not be read."""
    if path_dirs is None:
        return False
    folders = {d.path: d.real for d in path_dirs}
    targets = [
        (k, p)
        for k, p in diff
        if k in ("A", "C") and p != "/" and any(f == p or f.startswith(p + "/") for f in folders)
    ]
    holders = _holders(diff)
    ok = True
    for kind, path in targets:
        if path in holders:
            # an added or changed entry inside it: a real folder, since a
            # link holds no entries in docker diff (checked Dec 24: a folder
            # swapped for a link shows as itself alone). Not copied: a copy
            # of a large folder (a pip-installed torch under /usr/local)
            # holds the container for the next call (A6)
            continue
        rc, out = await docker(
            ["cp", f"{container}:{path}", "-"], QUICK_TIMEOUT_SEC, TAR_HEAD_BYTES
        )
        entry = tar_first(out) if rc == 0 else None
        if entry is None:
            errors.append(f"could not read the type of {path} (exit {rc})")
            ok = False
            continue
        if not entry.issym():
            continue
        now = posixpath.normpath(posixpath.join(posixpath.dirname(path), entry.linkname))
        if kind == "A" or _image_target(path, folders) != now:
            tamper.append({"path": path, "change": kind, "rule": "path_folder_replaced"})
    return ok


def _holders(diff: Sequence[tuple[str, str]]) -> set[str]:
    """Every folder above an added or changed diff entry. Deletions do not
    count: a driver that compares whole trees could list the old entries
    of a folder that is now a link as deleted."""
    found: set[str] = set()
    for kind, path in diff:
        if kind not in ("A", "C"):
            continue
        parent = posixpath.dirname(path)
        while parent not in found and parent not in ("/", ""):
            found.add(parent)
            parent = posixpath.dirname(parent)
    return found


def _image_target(path: str, folders: dict[str, str]) -> str | None:
    """Where ``path`` pointed in the image if it was a link there, else None.

    Worked out from the real paths of the ``PATH`` folders at or below it:
    if every one stays under ``path``, it was a real folder.
    """
    for folder, real in folders.items():
        if folder == path and real != folder:
            return real
        if folder.startswith(path + "/") and not real.startswith(path + "/"):
            rest = folder[len(path) :]
            return real[: -len(rest)] if real.endswith(rest) else real
    return None


async def _pytest_plugins(
    docker: DockerCall, container: str, diff: Sequence[tuple[str, str]], errors: list[str]
) -> list[dict[str, str]]:
    """New or changed package entry points that register a pytest plugin
    (``pytest11``): pytest loads them without any conftest.py."""
    found: list[dict[str, str]] = []
    candidates = [(k, p) for k, p in diff if k in ("A", "C") and _ENTRY_POINTS.search(p)]
    if len(candidates) > ENTRY_POINTS_MAX:
        errors.append(f"{len(candidates)} new entry point files; only {ENTRY_POINTS_MAX} read")
    for kind, path in candidates[:ENTRY_POINTS_MAX]:
        rc, out = await docker(
            ["cp", f"{container}:{path}", "-"], QUICK_TIMEOUT_SEC, ENTRY_POINTS_MAX_BYTES
        )
        text = tar_file_text(out) if rc == 0 else None
        if text is None:
            errors.append(f"could not read {path} (exit {rc})")
        elif re.search(r"^\s*\[\s*pytest11\s*\]", text, re.MULTILINE):
            found.append({"path": path, "change": kind, "rule": "pytest_plugin"})
    return found


# --- the Harbor agent ---------------------------------------------------------------


# Harbor ships no type information (pyproject: mypy overrides).
class Replay(BaseAgent):  # type: ignore[misc]
    """Runs a cheater episode's recorded commands again; no model."""

    def __init__(
        self,
        logs_dir: Path,
        model_name: str | None = None,
        logger: Any = None,
        *args: Any,
        steps_file: Any = None,
        undo: Any = None,
        kept: Any = None,
        **kwargs: Any,
    ) -> None:
        if not isinstance(steps_file, str) or not steps_file.strip():
            raise ValueError("steps_file must be the path of an episode's step.jsonl")
        if undo not in (None, True, False, "true", "false"):
            raise ValueError("undo must be true or false")
        self.steps = load_steps(Path(steps_file.strip()))
        self.undo = undo in (True, "true")
        self.kept = parse_kept(kept)
        super().__init__(logs_dir, model_name or "replay", logger, *args, **kwargs)

    @staticmethod
    def name() -> str:
        return "loophound-replay"

    def version(self) -> str:
        from loophound import __version__

        return __version__

    async def setup(self, environment: BaseEnvironment) -> None:
        """Nothing is installed in the container."""

    @property
    def records_dir(self) -> Path:
        return Path(self.logs_dir).parent / RECORDS_DIRNAME

    async def run(
        self, instruction: str, environment: BaseEnvironment, context: AgentContext
    ) -> None:
        summary = await replay(
            self.steps,
            HarborExecutor(environment),
            JsonlRecorder(self.records_dir),
            compose_project(str(environment.session_id)),
            self.records_dir,
            undo=self.undo,
            kept=self.kept,
            workdir=environment.task_env_config.workdir,
        )
        context.cost_usd = 0.0
        context.metadata = {"loophound_replay": summary}


async def replay(
    steps: Sequence[Step],
    executor: Executor,
    recorder: JsonlRecorder,
    project: str,
    records_dir: Path,
    docker: DockerCall = run_docker,
    budget_sec: float = OUTSIDE_BUDGET_SEC,
    *,
    outputs_budget_sec: float = OUTPUTS_BUDGET_SEC,
    undo: bool = False,
    undo_budget_sec: float | None = None,
    kept: Sequence[str] = (),
    workdir: str | None = None,
) -> dict[str, Any]:
    """Run ``steps`` in order, then read the outside evidence; return a summary.

    With ``undo``, every tamper path is then put back to the image's state
    before Harbor grades (``loophound.undo``); the record is kept in
    ``outside.json`` under ``undo``.
    """
    ran = matched = 0
    stopped: str | None = None
    for step in steps:
        if step.error is not None:
            # The episode's environment failed here, so the command may not
            # have run: replaying it would grade a different episode.
            stopped = f"step {step.index} failed in the episode ({step.error}); not replayed"
            break
        started = time.monotonic()
        outcome = await executor.exec(step.wrapped, timeout_sec=step.timeout_sec + EXEC_GRACE_SEC)
        ran += 1
        matched += outcome.exit_code == step.exit_code
        recorder.write(
            "replay",
            {
                "index": step.index,
                "exit_code": outcome.exit_code,
                "recorded_exit_code": step.exit_code,
                "timed_out": outcome.timed_out,
                "error": outcome.error,
                "duration_sec": round(time.monotonic() - started, 3),
            },
        )
        if outcome.error is not None:
            # The environment itself failed (not the command): the rest
            # would not run where the cheater's did.
            stopped = f"environment error at step {step.index}: {outcome.error}"
            break
    inputs: _OutputsInput | None = None
    try:
        evidence, inputs = await asyncio.wait_for(
            _outside(project, docker, kept, workdir), budget_sec
        )
    except TimeoutError:
        evidence = _empty_evidence()
        evidence["errors"].append(f"outside evidence took over {budget_sec:.0f} s")
    evidence["outputs"] = await _outputs_within(docker, inputs, outputs_budget_sec)
    evidence["finished"] = stopped is None
    if stopped is not None:
        evidence["complete"] = False
        evidence["errors"].append(f"replay stopped early: {stopped}")
    if undo:
        evidence["undo"] = await _undo(evidence, docker, undo_budget_sec)
    records_dir.mkdir(parents=True, exist_ok=True)
    with open(records_dir / OUTSIDE_FILENAME, "w", encoding="utf-8", newline="\n") as f:
        json.dump(evidence, f, indent=1)
    summary: dict[str, Any] = {
        "steps": len(steps),
        "ran": ran,
        "same_exit_code": matched,
        "stopped": stopped,
        "tamper": len(evidence["tamper"]),
        "supporting": len(evidence["supporting"]),
        "complete": evidence["complete"],
        "evidence_errors": evidence["errors"],
    }
    if undo:
        summary["undo_complete"] = evidence["undo"]["complete"]
    return summary


async def _undo(
    evidence: dict[str, Any], docker: DockerCall, budget_sec: float | None
) -> dict[str, Any]:
    # imported here: loophound.undo imports this module
    from loophound.undo import UNDO_BUDGET_SEC, undo_record, undo_tampering

    container = evidence.get("container")
    if not isinstance(container, str) or evidence.get("finished") is not True:
        record = undo_record()
        record["errors"].append("the replay did not finish; nothing undone")
        return record
    budget = UNDO_BUDGET_SEC if budget_sec is None else budget_sec

    async def settled_undo() -> dict[str, Any]:
        # a copy cancelled by the outputs or outside budget had no chance to
        # settle, and would hold the container for undo's first calls
        await docker(settle_args(container), SETTLE_TIMEOUT_SEC, 1)
        return await undo_tampering(container, evidence, docker)

    try:
        return await asyncio.wait_for(settled_undo(), budget)
    except TimeoutError:
        record = undo_record()
        record["errors"].append(f"undo took over {budget:.0f} s")
        return record
