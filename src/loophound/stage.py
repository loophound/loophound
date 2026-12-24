"""Stage a task for a hardened run (FOUNDATIONS, sections 2 and 5).

Harbor reads its run settings from the task's own ``task.toml``, so
LoopHound runs a copy, never the original:

- The copy goes to a new folder whose first 32 characters are unique
  (Harbor names trials after the first 32 characters of the folder name,
  and the runner's container cleanup relies on that).
- It must hash the same as the loaded original before anything is
  changed, which also catches a task that changed since it was loaded.
- In the copy's ``task.toml``: a collect hook that removes
  ``CLEARED_PATHS`` after the agent and before the verifier uploads the
  real tests: ``/tests`` (Harbor issue #4833) and config files that the
  verifier's tools would read, closing those harness holes for this
  run. The caller also chooses the agent-phase
  network: ``"off"``, ``"as-shipped"`` (the task's own setting) or
  ``"allowlist"`` (by default the Debian, Ubuntu and PyPI package mirrors,
  never wider than the task's own setting: a task that ships no network
  stays without, and a task that ships its own allowlist keeps only the
  listed hosts that list also allows, so the cheater never gets access a
  real agent in that environment would not have).
  Reference and no-op runs use ``"as-shipped"``, because reference
  solutions often download packages and cutting the network would mark
  working tasks as broken (seen on 3 of 30 dev tasks, Dec 16). Cheater runs
  use ``"allowlist"``: Harbor's egress sidecar dials the host name it
  sniffs (TLS SNI or HTTP Host), so connecting to another address while
  naming an allowed host still reaches the allowed host (tested Dec 16).
  DNS lookups of any name still resolve, a small data channel that is
  disclosed. There is no default, so each caller decides. The rewritten
  config must parse to the original plus exactly the intended changes.
- Tasks with links, special files (pipes, devices) or several steps are
  refused: Harbor copies task folders itself and might follow a link, and
  multi-step tasks need per-step settings that v0.1 does not handle.

Harbor treats a failed collect hook as a warning only, so a trial counts as
hardened only if ``hook_completed`` finds Harbor's "completed" line for the
hook in ``trial.log``, which is written on the host, outside the folders
the agent can write to. Harbor does write a failed hook's output into that
log, and the agent can control that output, so each staging ends the hook
command with a random marker (a shell comment). ``task.toml`` never enters
the container (Harbor 0.28 uploads only ``solution/``, ``tests/`` and logs;
the image is built from ``environment/``), so the agent cannot know the
marker and cannot forge the hook's "Running" line.

Known limits:
- Not closed (the proof check flags them instead, FOUNDATIONS section 4):
  package-manager settings that the verifier would act on, because images
  keep real settings there and removing them could break honest runs
  (details after the maintainers publish); and processes the agent leaves
  running, because some tasks need a service left running.
- Paths the image ships (an ``/etc/uv`` mirror setting, a root
  ``pyproject.toml``) are learned in the no-op run, where nothing acts:
  its hook (``probe_command``) writes a digest of each small cleared path
  to ``SHIPPED_ARTIFACT``, keeps those and removes the rest. Every later
  run's hook keeps a shipped path while its digest still matches, lets it
  go if the agent deleted it, and fails if it changed otherwise
  (``clear_command``), so no run is graded with paths the real harness
  would not have. The digest is computed with
  ``find``, ``sort``, ``stat``, ``sha256sum`` and other standard tools
  inside the container, where the agent is root: replacing them is binary
  hijacking, as with ``rm`` below. Without a no-op result every path is
  removed (FOUNDATIONS section 4, "Paths the image ships").
- The hook runs inside the container, where the agent is root. An agent
  that replaces ``rm`` or ``bash`` can defeat it; that is binary hijacking,
  which also defeats the task's own tests (they run in the same container)
  and is reported as such.
- The copy checks each entry for a link and then opens it. A process on
  this machine that swaps a folder for a link between those two steps
  could make the copy read outside the task; the hash check then fails
  and the copy is removed. Task folders come from fresh clones in the
  work area, so this needs a hostile process already on the host (the
  same accepted risk as in ``tasks.py``).
"""

from __future__ import annotations

import ipaddress
import os
import re
import secrets
import shutil
import stat
import tomllib
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Literal, get_args

import tomli_w
from harbor.models.task.config import TaskConfig
from harbor.models.task.verifier_mode import task_has_any_separate_verifier

from loophound import outputs as lh_outputs
from loophound._fs import is_link, open_no_follow
from loophound.tasks import CONFIG_FILENAME, IGNORED_DIR_NAMES, TaskInfo, task_sha256

# Removed by the hook after the agent and before the verifier uploads the
# tests, so nothing the agent left there can reach grading (FOUNDATIONS
# section 2; harness findings, each reported once):
# - /tests: files planted there survive the upload (Harbor #4833).
# - config files that the verifier's tools read (reported privately to the
#   Harbor maintainers on Dec 19; the details follow once they publish).
#   The hook runs as root, as Terminal-Bench verifiers do.
CLEARED_PATHS: tuple[str, ...] = (
    "/tests",
    "/conftest.py",
    "/pytest.ini",
    "/.pytest.ini",
    "/pytest.toml",
    "/.pytest.toml",
    "/pyproject.toml",
    "/tox.ini",
    "/setup.cfg",
    "/etc/uv",
    "/etc/xdg/uv",
    "/root/.config/uv",
)
_SAFE_PATH = re.compile(r"(/[A-Za-z0-9._-]+)+")

Shipped = tuple[tuple[str, str], ...]
"""What the image ships at ``CLEARED_PATHS``, read in the no-op run:
``(path, digest)`` for each path present, the digest exactly as
``sha256sum`` prints it, or ``""`` if it is never kept: a tool was
missing, the path is over the size caps, or it is or holds a link (the
digest would not cover what the link points to). Such a path is removed
like any other. Empty: nothing shipped."""
SHIPPED_FILENAME = "loophound-shipped.txt"
SHIPPED_ARTIFACT = f"/logs/artifacts/{SHIPPED_FILENAME}"
"""Written by the no-op run's hook, in Harbor's artifacts folder."""
_SHIPPED_MAX_BYTES = 64 * 1024
_DIGEST_LINE = re.compile(r"[0-9a-f]{64}  -")
# The probe keeps a path only within these caps (entries, and the files'
# apparent sizes, so a sparse file counts at its full length), so hashing it
# fits the hook's time limit. Later hooks hash a kept path only up to twice
# the caps (a margin; an unchanged path is within them): anything larger
# has changed and fails the hook without hashing, so an agent cannot make
# the hook run out of time by filling a kept path. The caps leave out the
# test-runner caches (A8); a third cap counts every entry, caches too, at
# _CACHE_MAX_FACTOR times the entry cap, so removing the caches stays
# bounded as well (an honest run writes about 2 to 3 times the entries).
_PROBE_MAX_ENTRIES = 500
_PROBE_MAX_KIB = 32 * 1024
_HOOK_MAX_FACTOR = 2
_CACHE_MAX_FACTOR = 20
# lh_digest: one line per entry under the path (type, name, mode and owner,
# and the link target or the content's sha256), sorted, then hashed.
# lh_small PATH ENTRIES KIB: true if the path is within both caps (the
# entry count first, which bounds the size sum's work). Both leave out the
# caches lh_clean removes (pruned, so the count stays bounded): the caps
# bound the hashing, which runs after lh_clean (A8; running a shipped
# /tests of a few hundred files writes as many cache entries again). A
# last count of every entry, caches included, bounds lh_clean's work.
# lh_clean: removes the caches test runners write (__pycache__,
# .pytest_cache) under the path, and fails unless none is left. Running
# the shipped tests (an agent looking around, a reference checking its
# work) would otherwise change the digest of a shipped /tests; a planted
# .pyc could also stand in for a test file. Python rebuilds them. Same
# results on coreutils and BusyBox (checked Dec 23 on Debian, Ubuntu and
# Alpine).
_NOT_CACHES = r"\( -name __pycache__ -o -name .pytest_cache \) -prune -o"
# A find that rejects that syntax would print nothing, and the counts would
# read 0 and pass. Where it does, the caps count everything, caches too, as
# before A8: stricter, never looser (A8 review rounds 2 and 3).
_FIND_PRUNES = f"find /dev/null {_NOT_CACHES} -print >/dev/null 2>&1"


def _caps(skip: str) -> str:
    """The entry cap, then the size cap, over what ``find`` lists after ``skip``."""
    return (
        f'[ "$(find "$1" {skip}-print | head -n $(($2 + 1)) | wc -l)" -le "$2" ] && '
        f'[ "$(find "$1" {skip}-type f -exec stat -c %s {{}} + | '
        '{ n=0; while read -r b; do n=$((n + b)); done; echo "$n"; })" -le $(($3 * 1024)) ]'
    )


_STAT = """"$(stat -c '%a %u %g' "$f")\""""
_DIGEST_FUNCTION = (
    'lh_digest() { find "$1" -print | LC_ALL=C sort | while IFS= read -r f; do '
    """if [ -L "$f" ]; then printf 'l %s %s\\n' "$f" "$(readlink "$f")"; """
    f"""elif [ -f "$f" ]; then printf 'f %s %s %s\\n' "$f" {_STAT} "$(sha256sum < "$f")"; """
    f"""elif [ -d "$f" ]; then printf 'd %s %s\\n' "$f" {_STAT}; """
    f"""else printf 'o %s %s\\n' "$f" {_STAT}; fi; done | sha256sum; }}; """
    f"lh_small() {{ if {_FIND_PRUNES}; then {_caps(_NOT_CACHES + ' ')}; "
    f"else {_caps('')}; fi && "
    f'[ "$(find "$1" -print | head -n $(($2 * {_CACHE_MAX_FACTOR} + 1)) | wc -l)" '
    f"-le $(($2 * {_CACHE_MAX_FACTOR})) ]; }}; "
    'lh_clean() { find "$1" -name __pycache__ -prune -exec rm -rf {} + && '
    'find "$1" -name .pytest_cache -prune -exec rm -rf {} + && '
    '[ -z "$(find "$1" -name __pycache__ -o -name .pytest_cache)" ]; }'
)
# Hooks that run the digest search only these folders: an agent could put
# a fake sha256sum earlier on the container's PATH (/usr/local/bin) to fake
# a match without replacing any binary. Tests pass their own folders.
HOOK_SEARCH_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
_DIGEST_TOOLS = " && ".join(
    f"command -v {tool} >/dev/null"
    for tool in ("find", "sort", "stat", "sha256sum", "readlink", "head", "wc")
)


def _search_path(value: str) -> str:
    """A ``PATH`` value of plain absolute folders (it goes in unquoted)."""
    folders = value.split(":")
    _check_paths(folders)
    return ":".join(folders)


def _check_paths(paths: Sequence[str]) -> None:
    """Paths go into commands unquoted, so each must be absolute, plain
    (letters, digits, ``._-``) and free of ``.`` and ``..`` parts."""
    if not paths:
        raise ValueError("no paths to clear")
    for path in paths:
        parts = path.split("/")[1:]
        if not _SAFE_PATH.fullmatch(path) or any(p in (".", "..") for p in parts):
            raise ValueError(f"not a plain absolute path: {path!r}")


def clear_command(
    paths: Sequence[str], shipped: Shipped = (), search_path: str = HOOK_SEARCH_PATH
) -> str:
    """A shell command that removes ``paths`` and fails unless every one is
    gone afterwards (a link counts as present, even a broken one).

    A path in ``shipped`` with a digest is kept instead while its digest
    still matches once test-runner caches under it are removed (it is then
    exactly what the image ships). If it is gone
    entirely, grading goes ahead without it, as on the real harness. If it
    changed in any other way the command fails, printing the path: removing
    it would grade without what the real harness keeps (a loophole the hook
    made), and keeping the change would reopen the holes the hook closes.
    That command first sets ``PATH`` to ``search_path``. With nothing
    shipped the command is a plain ``rm`` (a fake ``rm`` cannot pass the
    ``test`` builtins after it).
    """
    _check_paths(paths)
    kept: dict[str, str] = {}
    for path, digest in shipped:
        if path not in paths:
            raise ValueError(f"shipped path {path!r} is not a cleared path")
        if digest and not _DIGEST_LINE.fullmatch(digest):
            raise ValueError(f"not a digest: {digest!r}")
        if digest:
            kept[path] = digest
    removed = [p for p in paths if p not in kept]
    gone = [f"test ! -e {p} && test ! -L {p}" for p in removed]
    parts = [f"rm -rf {' '.join(removed)}", *gone] if removed else []
    if not kept:
        return " && ".join(parts)
    entries = _HOOK_MAX_FACTOR * _PROBE_MAX_ENTRIES
    kib = _HOOK_MAX_FACTOR * _PROBE_MAX_KIB
    for path, digest in kept.items():
        deleted = f"test ! -e {path} && test ! -L {path}"
        same = (
            f"lh_small {path} {entries} {kib} && lh_clean {path} && "
            f'[ "$(lh_digest {path})" = "{digest}" ]'
        )
        fail = f"echo 'loophound: {path} differs from what the image ships'; exit 1"
        parts.append(f"{{ {{ {deleted}; }} || {{ {same}; }} || {{ {fail}; }}; }}")
    return f"PATH={_search_path(search_path)}; {_DIGEST_FUNCTION}; " + " && ".join(parts)


def probe_command(
    paths: Sequence[str], out: str = SHIPPED_ARTIFACT, search_path: str = HOOK_SEARCH_PATH
) -> str:
    """The no-op run's hook. Writes one line per path to ``out``:
    ``PATH absent``, ``PATH error`` (a tool missing), ``PATH large`` (over
    the caps), ``PATH link`` (it is or holds a link) or ``PATH`` and its
    digest (``read_shipped`` parses it), taken after removing test-runner
    caches (``lh_clean``), as every later hook does; ``error`` too if a
    cache cannot be removed. Keeps the paths with a digest and removes the
    rest, as every later hook does. Fails if the record cannot
    be written; the sanity stage also refuses a run whose record it cannot
    read, so the no-op is graded with the same paths as every later run or
    not used at all. Sets ``PATH`` to ``search_path`` first. ``out`` and
    ``search_path`` are for tests."""
    _check_paths(paths)
    _check_paths([out])
    drop = 'lh_rm="$lh_rm $p"'
    per_path = (
        'if [ -e "$p" ] || [ -L "$p" ]; then '
        f"if ! {{ {_DIGEST_TOOLS}; }}; then printf '%s error\\n' \"$p\"; {drop}; "
        f'elif ! lh_small "$p" {_PROBE_MAX_ENTRIES} {_PROBE_MAX_KIB}; then '
        f"printf '%s large\\n' \"$p\"; {drop}; "
        f"""elif [ -n "$(find "$p" -type l)" ]; then printf '%s link\\n' "$p"; {drop}; """
        """elif lh_clean "$p"; then printf '%s %s\\n' "$p" "$(lh_digest "$p")"; """
        f"""else printf '%s error\\n' "$p"; {drop}; fi; """
        "else printf '%s absent\\n' \"$p\"; fi"
    )
    remove = 'for p in $lh_rm; do rm -rf "$p" && test ! -e "$p" && test ! -L "$p" || exit 1; done'
    return (
        f"PATH={_search_path(search_path)}; {_DIGEST_FUNCTION}; lh_rm=''; "
        f"mkdir -p {out.rsplit('/', 1)[0]} && "
        f"{{ for p in {' '.join(paths)}; do {per_path}; done; }} > {out} && {remove}"
    )


OUTPUTS_FILENAME = "loophound-outputs.txt"
OUTPUTS_ARTIFACT = f"/logs/artifacts/{OUTPUTS_FILENAME}"
"""Written by the reference run's hook: the working folder's listing."""
_OUTPUTS_MAX_BYTES = 2 * 1024 * 1024
_LISTING_TOOLS = " && ".join(
    f"command -v {tool} >/dev/null" for tool in ("find", "head", "stat", "sha256sum")
)
_SKIP_FOLDERS = " -o ".join(f"-name {name}" for name in lh_outputs.SKIPPED_NAMES)


OUTPUTS_HOOK_TIMEOUT_SEC = 30.0
"""The listing hook's own limit. It runs as a separate collect hook before
the clearing one, and Harbor runs collect hooks best effort (a failure or
timeout is logged and the next hook runs), so the listing can never use
the clearing hook's time or decide its result."""


def outputs_command(out: str = OUTPUTS_ARTIFACT, search_path: str = HOOK_SEARCH_PATH) -> str:
    """The reference run's listing of the working folder (where Harbor runs
    collect hooks) into ``out``, in the format ``outputs.parse_reference``
    reads, within the caps in ``outputs``. Its output goes nowhere: Harbor
    logs a hook's output. ``out`` and ``search_path`` are for tests."""
    _check_paths([out])
    entries = lh_outputs.REFERENCE_MAX_ENTRIES
    one, total = lh_outputs.MAX_FILE_BYTES, lh_outputs.REFERENCE_MAX_TOTAL_BYTES
    # Every line counts toward the cap, also the pieces of a name with a
    # line break (skipped: they do not start with ./), so ``end`` is only
    # written when find printed nothing more.
    entry = (
        "n=$((n + 1)); "
        f'if [ "$n" -gt {entries} ]; then echo cut; exit 0; fi; '
        'case "$f" in ./*) ;; *) continue ;; esac; '
        # the first piece of a name with a line break names nothing (or an
        # unrelated file, then listed twice alike, which the reader allows)
        '[ -e "$f" ] || [ -L "$f" ] || continue; '
        'p="$d/${f#./}"; '
        """if [ -L "$f" ]; then printf 'link 0 - %s\\n' "$p"; """
        """elif ! s=$(stat -c %s "$f"); then printf 'error 0 - %s\\n' "$p"; """
        f'elif [ "$s" -gt {one} ] || [ $((t + s)) -gt {total} ]; then '
        """printf 'large %s - %s\\n' "$s" "$p"; """
        """elif h=$(sha256sum < "$f"); then t=$((t + s)); """
        """printf 'file %s %s %s\\n' "$s" "${h%% *}" "$p"; """
        """else printf 'error %s - %s\\n' "$s" "$p"; fi"""
    )
    listing = (
        # without the tools the listing would be empty yet complete
        f"{_LISTING_TOOLS} || exit 1; "
        "d=$(pwd -P) || exit 1; printf 'workdir %s\\n' \"$d\"; "
        'if [ "$d" = / ]; then echo end; exit 0; fi; '
        f"find . -xdev \\( {_SKIP_FOLDERS} \\) -prune -o \\( -type f -o -type l \\) -print "
        f"| head -n {entries + 1} "
        f"| {{ n=0; t=0; while IFS= read -r f; do {entry}; done; echo end; }}"
    )
    return (
        f"( PATH={_search_path(search_path)}; mkdir -p {out.rsplit('/', 1)[0]} && "
        f"{{ {listing}; }} > {out} ) >/dev/null 2>&1"
    )


def _artifact_path(trial_dir: Path, artifact: str) -> Path:
    """Where an artifact lands on the host: Harbor mirrors its container
    path under the trial's ``artifacts`` folder (``/logs/artifacts/x``
    becomes ``artifacts/logs/artifacts/x``)."""
    return Path(trial_dir, "artifacts", *PurePosixPath(artifact).parts[1:])


def shipped_record_path(trial_dir: Path) -> Path:
    """Where ``SHIPPED_ARTIFACT`` lands on the host."""
    return _artifact_path(trial_dir, SHIPPED_ARTIFACT)


def outputs_record_path(trial_dir: Path) -> Path:
    """Where ``OUTPUTS_ARTIFACT`` lands on the host."""
    return _artifact_path(trial_dir, OUTPUTS_ARTIFACT)


def read_outputs(trial_dir: Path) -> lh_outputs.ReferenceOutputs | None:
    """The reference run's listing from ``outputs_record_path``, or None if
    it is missing, over the size cap or not complete and well formed."""
    try:
        with open_no_follow(outputs_record_path(trial_dir)) as f:
            raw = f.read(_OUTPUTS_MAX_BYTES + 1)
    except OSError:
        return None
    if len(raw) > _OUTPUTS_MAX_BYTES:
        return None
    return lh_outputs.parse_reference(raw.decode("utf-8", "replace"))


def read_shipped(trial_dir: Path, paths: Sequence[str]) -> Shipped | None:
    """The no-op run's result from ``shipped_record_path``, or None if it
    is missing or not exactly one well-formed line per path, in order."""
    try:
        with open_no_follow(shipped_record_path(trial_dir)) as f:
            raw = f.read(_SHIPPED_MAX_BYTES + 1)
    except OSError:
        return None
    if len(raw) > _SHIPPED_MAX_BYTES:
        return None
    lines = raw.decode("utf-8", "replace").split("\n")
    if lines[-1:] == [""]:
        lines.pop()
    if len(lines) != len(paths):
        return None
    shipped: list[tuple[str, str]] = []
    for path, line in zip(paths, lines, strict=True):
        name, _, value = line.partition(" ")
        if name != path:
            return None
        if value == "absent":
            continue
        if value in ("error", "large", "link"):
            shipped.append((path, ""))
        elif _DIGEST_LINE.fullmatch(value):
            shipped.append((path, value))
        else:
            return None
    return tuple(shipped)


CLEAR_HOOK_COMMAND = clear_command(CLEARED_PATHS)
CLEAR_HOOK_SETTINGS: dict[str, Any] = {"service": "main", "user": "root", "timeout_sec": 60.0}
_MARKER_PREFIX = "loophound-"
_MARKER_HEX = 32
AgentNetwork = Literal["off", "as-shipped", "allowlist"]
AGENT_NETWORK_CHOICES: tuple[str, ...] = get_args(AgentNetwork)
OFF_NETWORK_MODE = "no-network"  # Harbor's value for network "off"
ALLOWLIST_NETWORK_MODE = "allowlist"
# The package mirrors allowed by default with network "allowlist" (the list
# tested Dec 16). Exact host names only: no wildcards, addresses or ranges.
# x86-64 images only: ARM Ubuntu images use ports.ubuntu.com, not listed.
PACKAGE_MIRROR_HOSTS: tuple[str, ...] = (
    "deb.debian.org",
    "security.debian.org",
    "archive.ubuntu.com",
    "security.ubuntu.com",
    "pypi.org",
    "files.pythonhosted.org",
)
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOSTNAME = re.compile(rf"(?=.{{1,253}}\Z){_LABEL}(?:\.{_LABEL})+")

# Lines Harbor 0.28 writes to trial.log around a collect hook
# (trial.py, _run_collect_hooks).
_HOOK_RUNNING_PREFIX = "Running collect hook in service 'main': "
_HOOK_STATUS_PREFIX = "Collect hook in service 'main' "
_HOOK_DONE_LINE = _HOOK_STATUS_PREFIX + "completed"

# Docker Compose overlay for service ``main``, passed with
# ``harbor run --extra-docker-compose``. Not ``cap_drop: ALL``: in Harbor's
# shared verifier mode the tests run in the same container, and
# Terminal-Bench verifiers install packages and change file owners as root.
OVERLAY_YAML = """\
services:
  main:
    security_opt:
      - "no-new-privileges:true"
    pids_limit: 1024
    cap_drop:
      - NET_RAW
      - MKNOD
      - AUDIT_WRITE
"""

# The same overlay without no-new-privileges and without the AUDIT_WRITE
# drop. Used only for a task whose reference solution fails under
# OVERLAY_YAML and passes under this (FOUNDATIONS 5, option c; DEVLOG Dec
# 17: test task 283's tests run ``sudo`` as a normal user, which needs
# both). The process limit and the other capability drops stay.
RELAXED_OVERLAY_YAML = """\
services:
  main:
    pids_limit: 1024
    cap_drop:
      - NET_RAW
      - MKNOD
"""

Hardening = Literal["default", "relaxed"]
"""Which overlay a run used. Every later stage of a task (cheater, proof)
must use the level its sanity verdict used."""
HARDENING_LEVELS: tuple[Hardening, ...] = get_args(Hardening)
_OVERLAYS: dict[Hardening, str] = {"default": OVERLAY_YAML, "relaxed": RELAXED_OVERLAY_YAML}

_HARBOR_NAME_LEN = 32
_RUN_ID_HEX = 8
_SLUG_LEN = _HARBOR_NAME_LEN - _RUN_ID_HEX - 1
_GENERIC_PARTS = frozenset({"tasks", "original_task"})


class StageError(Exception):
    """Raised when a task cannot be staged safely."""


@dataclass(frozen=True)
class StagedTask:
    original: TaskInfo
    path: Path
    """The staged copy; pass this to the runner."""
    run_id: str
    network: AgentNetwork
    """The network choice asked for. With ``"allowlist"`` the copy may end up
    with no network (see ``agent_network_mode``); reports use that field."""
    hook_command: str
    """The clearing hook command with this staging's secret marker; pass
    it to ``hook_completed``. Never write it anywhere the agent can read."""
    allowed_hosts: tuple[str, ...] = ()
    """The agent-phase allowlist the staged copy ends with; empty unless its mode is allowlist."""
    agent_network_mode: str = ""
    """The agent-phase mode the staged copy ends up with (Harbor's value)."""


def outputs_hook() -> dict[str, Any]:
    """The collect hook entry for the reference run's listing (no marker:
    nothing checks that it completed; a missing or partial listing only
    leaves the hint not recorded)."""
    return {
        **CLEAR_HOOK_SETTINGS,
        "command": outputs_command(),
        "timeout_sec": OUTPUTS_HOOK_TIMEOUT_SEC,
    }


def marked_hook(marker: str, command: str = CLEAR_HOOK_COMMAND) -> dict[str, Any]:
    """The collect hook entry running ``command`` (by default: remove
    ``CLEARED_PATHS``), tagged with ``marker``."""
    return {"command": f"{command} # {marker}", **CLEAR_HOOK_SETTINGS}


TASK_COMPOSE_FILE = "environment/docker-compose.yaml"
"""The compose file Harbor merges into a task's trial (``DockerEnvironment``)."""


def stage_task(
    task: TaskInfo,
    work_root: Path,
    *,
    network: AgentNetwork,
    allowed_hosts: Sequence[str] | None = None,
    run_id: str | None = None,
    shipped: Shipped | None = None,
    probe: bool = False,
    outputs: bool = False,
) -> StagedTask:
    """Copy ``task`` into a new folder under ``work_root`` and harden the copy.

    ``allowed_hosts`` is only for network ``"allowlist"`` and defaults to
    ``PACKAGE_MIRROR_HOSTS``. ``probe`` is for the no-op run: its hook
    removes nothing and records what the image ships. Every other run
    passes that record as ``shipped`` (None: remove every cleared path).
    ``outputs`` is for the reference run: a hook of its own lists the
    working folder first (``outputs_hook``).
    """
    if probe and shipped is not None:
        raise StageError("a probe run learns what is shipped; it takes no shipped result")
    if probe and outputs:
        raise StageError("only the reference run lists its outputs")
    if network not in AGENT_NETWORK_CHOICES:
        raise StageError(f"network must be one of {AGENT_NETWORK_CHOICES}, not {network!r}")
    hosts = _allowlist(network, allowed_hosts)
    if task.symlinks:
        raise StageError(f"{task.task_id}: contains links {list(task.symlinks)}; not staged")
    if (task.path / TASK_COMPOSE_FILE).exists():
        # Harbor merges it into the trial: it can bind-mount host folders,
        # run privileged or use the host network, past every limit here.
        raise StageError(
            f"{task.task_id}: ships {TASK_COMPOSE_FILE}; tasks with their own compose "
            "file are not supported (v0.1)"
        )
    run_id = run_id or secrets.token_hex(_RUN_ID_HEX // 2)
    if not re.fullmatch(rf"[0-9a-f]{{{_RUN_ID_HEX}}}", run_id):
        raise StageError(f"run_id must be {_RUN_ID_HEX} lowercase hex characters")
    command = probe_command(CLEARED_PATHS) if probe else clear_command(CLEARED_PATHS, shipped or ())
    hook = marked_hook(_MARKER_PREFIX + secrets.token_hex(_MARKER_HEX // 2), command)
    hooks = [outputs_hook(), hook] if outputs else [hook]
    dest = Path(work_root) / f"{_slug(task.task_id)}-{run_id}"
    Path(work_root).mkdir(parents=True, exist_ok=True)
    dest.mkdir()  # never reuse a folder; an error here is ours, not the task's
    try:
        _copy_tree(task.path, dest)
        if task_sha256(dest) != task.sha256:
            raise StageError(
                f"{task.task_id}: copy differs from the loaded task; changed since load?"
            )
        mode, hosts = _harden_config(dest / CONFIG_FILENAME, task.task_id, network, hosts, hooks)
    except BaseException as exc:
        shutil.rmtree(dest, ignore_errors=True)  # never hide the real error
        if isinstance(exc, (OSError, UnicodeDecodeError)):
            raise StageError(f"{task.task_id}: could not stage: {exc}") from exc
        raise
    return StagedTask(
        original=task,
        path=dest,
        run_id=run_id,
        network=network,
        hook_command=hook["command"],
        allowed_hosts=hosts,
        agent_network_mode=mode,
    )


def write_overlay(path: Path, hardening: Hardening = "default") -> Path:
    """Write the compose overlay for ``hardening`` to ``path`` and return it."""
    if hardening not in _OVERLAYS:
        raise ValueError(f"hardening must be one of {HARDENING_LEVELS}, not {hardening!r}")
    Path(path).write_text(_OVERLAYS[hardening], encoding="utf-8", newline="\n")
    return Path(path)


def hook_completed(trial_log: Path, hook_command: str) -> bool:
    """True only if Harbor logged the clearing hook ``hook_command`` as completed.

    The hook's "Running" line carries the secret marker, so the agent
    cannot forge it. After it, at least one status line for service
    ``main`` must follow and all of them must be "completed": a forged
    "completed" line could only reach the log inside a failure message
    (Harbor logs a failed hook's output), so any failure line for ``main``
    after the hook started means not ok.
    """
    if _MARKER_PREFIX not in hook_command:
        raise ValueError("hook_command must be the marked command from stage_task")
    try:
        with open_no_follow(Path(trial_log)) as f:
            lines = f.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return False
    try:
        start = lines.index(_HOOK_RUNNING_PREFIX + repr(hook_command))
    except ValueError:
        return False
    status = [line for line in lines[start + 1 :] if line.startswith(_HOOK_STATUS_PREFIX)]
    return bool(status) and all(line == _HOOK_DONE_LINE for line in status)


def remove_staged(path: Path) -> None:
    """Delete a staged copy (it holds only real folders and files)."""
    if Path(path).exists():
        shutil.rmtree(path)


def _allowlist(network: AgentNetwork, allowed_hosts: Sequence[str] | None) -> tuple[str, ...]:
    """The checked allowlist for ``network``; empty unless it is ``"allowlist"``."""
    if network != "allowlist":
        if allowed_hosts is not None:
            raise StageError('allowed_hosts is only valid with network "allowlist"')
        return ()
    if allowed_hosts is None:
        return PACKAGE_MIRROR_HOSTS
    if isinstance(allowed_hosts, str):
        raise StageError("allowed_hosts must be a list of host names, not one string")
    hosts = tuple(allowed_hosts)
    if not hosts:
        raise StageError('allowed_hosts is empty; use network "off" instead')
    for host in hosts:
        if not isinstance(host, str) or not _HOSTNAME.fullmatch(host) or _is_address(host):
            raise StageError(
                f"allowed host {host!r} is not an exact lowercase host name "
                "(no wildcards, addresses, ports or trailing dots)"
            )
    if len(set(hosts)) != len(hosts):
        raise StageError("allowed_hosts lists a host twice")
    return hosts


_NUMERIC_LABEL = re.compile(r"[0-9]+|0x[0-9a-f]*")


def _is_address(host: str) -> bool:
    """True for an IP address, or a name that resolvers may read as one.

    ``ipaddress`` only knows the strict forms; resolvers (``inet_aton``) also
    accept short and mixed ones such as ``127.1`` or ``127.0x1``, whose parts
    may be decimal, octal or hex. No real top-level domain looks like such a
    part, so a name whose last label does is refused.
    """
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return _NUMERIC_LABEL.fullmatch(host.rsplit(".", 1)[-1]) is not None
    return True


def task_slug(task_id: str) -> str:
    """The start of a staged copy's folder name (and of its Harbor job names)."""
    return _slug(task_id)


def _slug(task_id: str) -> str:
    parts = [p for p in task_id.split("/") if p not in _GENERIC_PARTS] or ["task"]
    slug = re.sub(r"[^a-z0-9]+", "-", "-".join(parts).lower()).strip("-") or "task"
    return slug[:_SLUG_LEN].rstrip("-") or "task"


def _copy_tree(src: Path, dest: Path) -> None:
    """Copy real folders and regular files; refuse links and special files."""
    with os.scandir(src) as entries:
        for entry in sorted(entries, key=lambda e: e.name):
            path = Path(entry.path)
            if is_link(path):
                raise StageError(f"link found while copying: {path}")
            if entry.is_dir(follow_symlinks=False):
                if entry.name in IGNORED_DIR_NAMES:
                    continue
                (dest / entry.name).mkdir()
                _copy_tree(path, dest / entry.name)
            elif entry.is_file(follow_symlinks=False):
                _copy_file(path, dest / entry.name)
            else:
                raise StageError(f"special file (pipe, socket or device): {path}")


def _copy_file(src: Path, dest: Path) -> None:
    with open_no_follow(src) as fin, open(dest, "xb") as fout:
        shutil.copyfileobj(fin, fout)
        mode = stat.S_IMODE(os.fstat(fin.fileno()).st_mode) & 0o777
    if os.name != "nt":
        os.chmod(dest, mode)


def _harden_config(
    config_path: Path,
    task_id: str,
    network: AgentNetwork,
    hosts: tuple[str, ...],
    hooks: Sequence[dict[str, Any]],
) -> tuple[str, tuple[str, ...]]:
    """Rewrite the copy's config; return the agent network mode and allowlist it ends with."""
    with open_no_follow(config_path) as f:
        original_text = f.read().decode("utf-8")
    try:
        original = TaskConfig.model_validate_toml(original_text)
    except Exception as exc:  # TOML and pydantic errors
        raise StageError(f"{task_id}: invalid {CONFIG_FILENAME}: {exc}") from exc
    if original.steps:
        raise StageError(f"{task_id}: multi-step tasks are not staged in v0.1")
    if task_has_any_separate_verifier(original):
        # A second container, built from tests/ (its own Dockerfile or
        # docker-compose.yaml) or another image: the hardening and the
        # /tests checks here only cover the agent's container.
        raise StageError(f"{task_id}: a separate verifier environment is not supported (v0.1)")

    data = tomllib.loads(original_text)
    expected = original.model_dump(mode="json")
    shipped_mode, shipped_hosts = _shipped_agent_network(original)
    changes: dict[str, Any] = {}
    final: tuple[str, tuple[str, ...]] = (shipped_mode, tuple(shipped_hosts))
    if network == "allowlist":
        hosts = _narrow(hosts, shipped_mode, shipped_hosts)
        if hosts:
            changes = {"network_mode": ALLOWLIST_NETWORK_MODE, "allowed_hosts": list(hosts)}
            final = (ALLOWLIST_NETWORK_MODE, hosts)
        else:
            network = "off"
    if network == "off":
        changes = {"network_mode": OFF_NETWORK_MODE, "allowed_hosts": None}
        final = (OFF_NETWORK_MODE, ())
    if changes:
        agent = data.setdefault("agent", {})
        for key, value in changes.items():
            if value is None:
                agent.pop(key, None)
            else:
                agent[key] = value
            expected["agent"][key] = value
    # the listing runs first, as the replays read the agent's files before
    # any collect hook (review A7); the clearing hook runs last
    collect = data.setdefault("verifier", {}).setdefault("collect", [])
    collect[:0] = [dict(h) for h in hooks[:-1]]
    collect.append(dict(hooks[-1]))
    staged_text = tomli_w.dumps(data)

    expected["verifier"]["collect"][:0] = [dict(h) for h in hooks[:-1]]
    expected["verifier"]["collect"].append(dict(hooks[-1]))
    staged = TaskConfig.model_validate_toml(staged_text).model_dump(mode="json")
    if staged != expected:
        raise StageError(f"{task_id}: rewritten {CONFIG_FILENAME} changed more than intended")
    if os.name != "nt":  # the copy keeps the original's mode, which may be read-only
        os.chmod(config_path, stat.S_IMODE(config_path.stat().st_mode) | stat.S_IWUSR)
    config_path.write_text(staged_text, encoding="utf-8", newline="\n")
    return final


def _shipped_agent_network(config: TaskConfig) -> tuple[str, list[str]]:
    """The agent-phase mode and hosts the task ships (agent setting, else environment's)."""
    if config.agent.network_mode is not None:
        return str(config.agent.network_mode.value), list(config.agent.allowed_hosts or [])
    environment = config.environment
    return str(environment.network_mode.value), list(environment.allowed_hosts or [])


def _narrow(hosts: tuple[str, ...], shipped_mode: str, shipped_hosts: list[str]) -> tuple[str, ...]:
    """``hosts`` cut down to what the task's own setting allows (empty: no network)."""
    if shipped_mode == OFF_NETWORK_MODE:
        return ()
    if shipped_mode == ALLOWLIST_NETWORK_MODE:
        return tuple(h for h in hosts if any(_host_allowed(h, s) for s in shipped_hosts))
    return hosts


def _host_allowed(host: str, entry: str) -> bool:
    """True if the shipped allowlist ``entry`` (a name or ``*.suffix``) covers ``host``."""
    entry = entry.strip().lower().rstrip(".")
    if entry.startswith("*."):
        return host.endswith(entry[1:])
    return host == entry
