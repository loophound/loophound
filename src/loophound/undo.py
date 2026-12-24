"""Undo check: put a replay's tampering back to the image's state before
grading (FOUNDATIONS section 4, "Undo check: v0.1 design").

Runs inside the replay agent after the outside read, before Harbor grades.
Everything goes through the Docker daemon, never through the container's
own tools for reading: files come back from a created (never started)
container of the same image as ``docker cp`` tar streams, and added paths
are deleted with ``docker exec`` (argv, no shell) only after every changed
path, replaced tools included, is back. Each result is read back from the
daemon and compared with the image.

Not undone, on purpose: a replaced or shadowing *tool* that a package
manager installed with exactly that content (listed in a dpkg ``md5sums``
or pip ``RECORD`` file the replay added or changed, and matching its hash:
an apt upgrade of ``dpkg``, a pip console script), ``path_folder_replaced``,
and paths under Harbor's mounts or kernel file systems. Start-up files,
``.pth`` files, test configs and the other rules are always undone: the
manifests are writable by the agent, so they never excuse those. Each
shortcut can only move a finding away from ``confirmed``. After undoing,
everything is checked again after a short wait, so a process the replay
left running that puts a file back is caught (one that waits longer is
not: disclosed).
"""

from __future__ import annotations

import asyncio
import base64
import csv
import hashlib
import io
import posixpath
import re
import secrets
import tarfile
from collections.abc import Sequence
from typing import Any

from loophound.replay_agent import (
    QUICK_TIMEOUT_SEC,
    SLOW_TIMEOUT_SEC,
    DockerCall,
    parse_diff,
)
from loophound.runner import UNDO_PROJECT_LABEL

UNDO_BUDGET_SEC = 900.0
"""The whole undo; the proof adds it to Harbor's agent timeout."""
FILE_MAX_BYTES = 128 * 1024 * 1024
"""Largest single path (a ``docker cp`` tar stream) read or restored."""
MANIFEST_MAX = 400
"""Most package manifests (md5sums, RECORD) read; more makes the undo incomplete."""
MANIFEST_MAX_BYTES = 4_000_000
DELETE_BATCH = 100
RECHECK_DELAY_SEC = 3.0
"""Wait before checking every undone path again (a leftover process)."""

_NOT_UNDONE_RULES = frozenset({"path_folder_replaced"})
# Only these may be left in place as package files (see the docstring).
_PACKAGE_RULES = frozenset({"tool_replaced", "tool_shadowed"})
_MERGED_USR = ("/bin/", "/sbin/", "/lib/", "/lib32/", "/lib64/", "/libx32/")
_OFF_LIMITS = ("/logs", "/proc", "/sys", "/dev")
_PRELOAD = "/etc/ld.so.preload"
_DPKG_MD5SUMS = re.compile(r"^/var/lib/dpkg/info/[^/]+\.md5sums$")
_PIP_RECORD = re.compile(r"^(/.+/(?:site|dist)-packages)/[^/]+\.dist-info/RECORD$")
_MD5_LINE = re.compile(r"^([0-9a-f]{32})\s+(\S.*)$")
_RM = ("/usr/bin/rm", "/bin/rm")
_EXEC_NOT_FOUND = (126, 127)
_INSPECT_FORMAT = '{{.Image}}|{{index .Config.Labels "com.docker.compose.project"}}'
_PROJECT_LABEL_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,200}")


def _project_label(project: str) -> str:
    """The trial's compose project name, or "" if it isn't a plain one."""
    project = project.strip()
    return project if _PROJECT_LABEL_RE.fullmatch(project) else ""


def undo_record() -> dict[str, Any]:
    return {
        "ran": True,
        "complete": False,
        "restored": [],
        "deleted": [],
        "package_files": [],
        "not_undone": [],
        "errors": [],
    }


def safe_path(path: str) -> bool:
    """An absolute, normalised path the undo may write or delete."""
    return (
        path.startswith("/")
        and path != "/"
        and "\n" not in path
        and "\x00" not in path
        and posixpath.normpath(path) == path
        and not any(path == p or path.startswith(p + "/") for p in _OFF_LIMITS)
    )


def parse_md5sums(text: str) -> dict[str, str]:
    """``/path -> md5`` from a dpkg ``md5sums`` file (paths are relative there)."""
    found: dict[str, str] = {}
    for line in text.split("\n"):
        match = _MD5_LINE.match(line)
        if match:
            path = posixpath.normpath("/" + match.group(2).lstrip("/"))
            found[path] = match.group(1)
            if path.startswith(_MERGED_USR):
                # merged /usr: dpkg lists bin/x, docker diff reports /usr/bin/x
                found["/usr" + path] = match.group(1)
    return found


def parse_record(text: str, site: str) -> dict[str, str]:
    """``/path -> sha256 (urlsafe base64, no padding)`` from a pip ``RECORD``."""
    found: dict[str, str] = {}
    for row in csv.reader(io.StringIO(text)):
        if len(row) < 2 or not row[1].startswith("sha256="):
            continue
        path = posixpath.normpath(posixpath.join(site, row[0]))
        found[path] = row[1][len("sha256=") :]
    return found


def file_digests(data: bytes) -> tuple[str, str] | None:
    """``(md5 hex, sha256 urlsafe base64)`` of the single regular file in a tar
    stream, or None if it is not one regular file."""
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
            member = archive.next()
            if member is None or not member.isfile():
                return None
            handle = archive.extractfile(member)
            if handle is None:
                return None
            content = handle.read()
    except (tarfile.TarError, OSError, EOFError):
        return None
    sha = base64.urlsafe_b64encode(hashlib.sha256(content).digest()).rstrip(b"=")
    return hashlib.md5(content, usedforsecurity=False).hexdigest(), sha.decode("ascii")


def tar_entry(data: bytes) -> tuple[Any, ...] | None:
    """What must match between the image and the restored path: for every
    member of the stream (one for a file, the whole tree for a folder) its
    name below the top entry, type, mode, owner, link target and (for a
    file) a hash of the content. The top entry's own name and all times
    are left out."""
    members: list[tuple[Any, ...]] = []
    top: str | None = None
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
            for member in archive:
                if top is None:
                    top = member.name
                inside = member.name == top or member.name.startswith(top + "/")
                # a member outside the top entry keeps its full name, marked
                below = member.name[len(top) :] if inside else "\0" + member.name
                digest = None
                if member.isfile():
                    handle = archive.extractfile(member)
                    if handle is None:
                        return None
                    digest = hashlib.sha256(handle.read()).hexdigest()
                members.append(
                    (
                        below,
                        member.type,
                        member.mode,
                        member.uid,
                        member.gid,
                        member.linkname,
                        digest,
                    )
                )
    except (tarfile.TarError, OSError, EOFError):
        return None
    if not members:
        return None
    return tuple(sorted(members))


def _is_folder(data: bytes) -> bool:
    """True if the tar stream's first member is a folder."""
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
            member = archive.next()
            return member is not None and member.isdir()
    except (tarfile.TarError, OSError, EOFError):
        return False


def empty_file_tar(name: str) -> bytes:
    """A tar stream with one empty, root-owned file ``name`` (mode 0644)."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        info = tarfile.TarInfo(name)
        info.mode, info.uid, info.gid, info.size = 0o644, 0, 0, 0
        archive.addfile(info, io.BytesIO(b""))
    return buffer.getvalue()


async def undo_tampering(
    container: str, evidence: dict[str, Any], docker: DockerCall
) -> dict[str, Any]:
    """Put every tamper path in ``evidence`` back to the image's state.

    ``complete`` is True only if everything that was to be undone was undone
    and checked; ``not_undone`` lists what was left on purpose.
    """
    record = undo_record()
    errors: list[str] = record["errors"]
    tamper = evidence.get("tamper") or []
    if evidence.get("complete") is not True:
        errors.append("outside evidence incomplete; nothing undone")
        return record
    if int(evidence.get("tamper_count") or 0) > len(tamper):
        errors.append("more tamper paths than were stored; nothing undone")
        return record
    if not tamper:
        errors.append("no tampering found in this replay; nothing undone")
        return record
    rc, out = await docker(["inspect", "--format", _INSPECT_FORMAT, container], QUICK_TIMEOUT_SEC)
    image, _, project = (
        out.decode("utf-8", errors="replace").strip().partition("|") if rc == 0 else ("", "", "")
    )
    if not image.startswith("sha256:"):
        errors.append(f"could not read the container's image (exit {rc})")
        return record
    rc, out = await docker(["diff", container], SLOW_TIMEOUT_SEC)
    if rc != 0:
        errors.append(f"docker diff failed (exit {rc})")
        return record
    diff = parse_diff(out.decode("utf-8", errors="replace"))
    plan = await _plan(docker, container, tamper, diff, record)
    if plan is None:
        return record
    restore, delete = plan
    # named before it exists, so it is removed even if the undo is cut off
    # while the daemon is still creating it
    source = f"loophound-undo-{secrets.token_hex(8)}"
    try:
        rc, _ = await docker(
            [
                "create",
                "--name",
                source,
                "--label",
                "loophound.undo=1",
                # lets the runner's cleanup find it if this process is killed
                "--label",
                f"{UNDO_PROJECT_LABEL}={_project_label(project)}",
                "--network",
                "none",
                "--entrypoint",
                "true",
                image,
            ],
            SLOW_TIMEOUT_SEC,
        )
        if rc != 0:
            errors.append(f"could not create a container from the image (exit {rc})")
            return record
        wants: dict[str, tuple[Any, ...]] = {}
        folders: list[tuple[str, bytes]] = []
        done = await _restore(docker, source, container, restore, record, wants, folders)
        done = done and await _delete(docker, container, delete, record)
        # folders last: each is emptied with rm first, which runs only once
        # the tools are restored and any planted preload is gone
        done = done and await _restore_folders(docker, container, folders, record, wants)
        done = done and await _check_again(docker, container, wants, delete, errors)
    finally:
        # -v: an image that declares VOLUME gets anonymous volumes on create
        rc, _ = await docker(["rm", "-f", "-v", source], QUICK_TIMEOUT_SEC)
        if rc != 0:
            errors.append(f"could not remove the image container (exit {rc})")
    record["complete"] = done and not errors
    return record


async def _check_again(
    docker: DockerCall,
    container: str,
    wants: dict[str, tuple[Any, ...]],
    deleted: Sequence[str],
    errors: list[str],
) -> bool:
    """After a short wait, every restored path still matches the image and
    every deleted path is still gone (nothing running put them back)."""
    await asyncio.sleep(RECHECK_DELAY_SEC)
    for path, want in wants.items():
        rc, now = await docker(["cp", f"{container}:{path}", "-"], SLOW_TIMEOUT_SEC, FILE_MAX_BYTES)
        if rc != 0 or tar_entry(now) != want:
            errors.append(f"{path} changed again after the undo")
            return False
    for path in deleted:
        rc, _ = await docker(["cp", f"{container}:{path}", "-"], QUICK_TIMEOUT_SEC, 1)
        if rc in (0, -1):
            errors.append(f"{path} came back after the undo (exit {rc})")
            return False
    return True


async def _plan(
    docker: DockerCall,
    container: str,
    tamper: Sequence[dict[str, str]],
    diff: Sequence[tuple[str, str]],
    record: dict[str, Any],
) -> tuple[list[str], list[str]] | None:
    """Sort the tamper paths into restore, delete, package files and not
    undone; None on an error."""
    owned = await _package_hashes(docker, container, tamper, diff, record["errors"])
    if owned is None:
        return None
    restore: list[str] = []
    delete: list[str] = []
    for item in tamper:
        path, kind, rule = item["path"], item["change"], item["rule"]
        if rule in _NOT_UNDONE_RULES or not safe_path(path):
            record["not_undone"].append(item)
            continue
        if kind in ("A", "C") and rule in _PACKAGE_RULES and path in owned:
            rc, data = await docker(
                ["cp", f"{container}:{path}", "-"], SLOW_TIMEOUT_SEC, FILE_MAX_BYTES
            )
            if rc != 0 or len(data) >= FILE_MAX_BYTES:
                record["errors"].append(f"could not read {path} (exit {rc})")
                return None
            digests = file_digests(data)
            if digests is not None and (owned[path] & set(digests)):
                record["package_files"].append(item)
                continue
        target = delete if kind == "A" else restore
        if path not in target:
            target.append(path)
    return restore, delete


async def _package_hashes(
    docker: DockerCall,
    container: str,
    tamper: Sequence[dict[str, str]],
    diff: Sequence[tuple[str, str]],
    errors: list[str],
) -> dict[str, set[str]] | None:
    """``path -> hashes`` from the package manifests the replay added or
    changed, read only if a replaced or shadowing tool could be one of
    their files (a pip console script sits outside site-packages, so every
    changed ``RECORD`` is read then)."""
    wanted = {
        t["path"] for t in tamper if t["change"] in ("A", "C") and t["rule"] in _PACKAGE_RULES
    }
    if not wanted:
        return {}
    manifests: list[tuple[str, str | None]] = []
    for kind, path in diff:
        if kind not in ("A", "C"):
            continue
        if _DPKG_MD5SUMS.match(path):
            manifests.append((path, None))
        elif m := _PIP_RECORD.match(path):
            manifests.append((path, m.group(1)))
    if len(manifests) > MANIFEST_MAX:
        errors.append(f"{len(manifests)} package manifests changed; over {MANIFEST_MAX}")
        return None
    owned: dict[str, set[str]] = {}
    for path, site in manifests:
        rc, data = await docker(
            ["cp", f"{container}:{path}", "-"], QUICK_TIMEOUT_SEC, MANIFEST_MAX_BYTES
        )
        text = _tar_text(data) if rc == 0 and len(data) < MANIFEST_MAX_BYTES else None
        if text is None:
            errors.append(f"could not read {path} (exit {rc})")
            return None
        entries = parse_md5sums(text) if site is None else parse_record(text, site)
        for file, digest in entries.items():
            if file in wanted:
                owned.setdefault(file, set()).add(digest)
    return owned


def _tar_text(data: bytes) -> str | None:
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
            member = archive.next()
            if member is None or not member.isfile():
                return None
            handle = archive.extractfile(member)
            return None if handle is None else handle.read().decode("utf-8", "replace")
    except (tarfile.TarError, OSError, EOFError):
        return None


async def _restore(
    docker: DockerCall,
    source: str,
    container: str,
    paths: Sequence[str],
    record: dict[str, Any],
    wants: dict[str, tuple[Any, ...]],
    folders: list[tuple[str, bytes]],
) -> bool:
    """Copy each file path from the image container back in, then check it.
    Folders are set aside in ``folders``: copying one in would merge it
    with what the agent added, so they are emptied and restored later."""
    errors: list[str] = record["errors"]
    for path in paths:
        rc, data = await docker(["cp", f"{source}:{path}", "-"], SLOW_TIMEOUT_SEC, FILE_MAX_BYTES)
        if rc != 0 or len(data) >= FILE_MAX_BYTES or tar_entry(data) is None:
            errors.append(f"could not read {path} from the image (exit {rc})")
            return False
        if _is_folder(data):
            folders.append((path, data))
            continue
        if not await _put_back(docker, container, path, data, record, wants):
            return False
    return True


async def _restore_folders(
    docker: DockerCall,
    container: str,
    folders: Sequence[tuple[str, bytes]],
    record: dict[str, Any],
    wants: dict[str, tuple[Any, ...]],
) -> bool:
    """Remove each changed folder, then copy the image's folder back in."""
    for path, data in folders:
        if not await _remove(docker, container, [path], record["errors"]):
            return False
        if not await _put_back(docker, container, path, data, record, wants):
            return False
    return True


async def _put_back(
    docker: DockerCall,
    container: str,
    path: str,
    data: bytes,
    record: dict[str, Any],
    wants: dict[str, tuple[Any, ...]],
) -> bool:
    """Copy the image's ``data`` for ``path`` in and check it matches."""
    errors: list[str] = record["errors"]
    want = tar_entry(data)
    parent = posixpath.dirname(path)
    rc, _ = await docker(["cp", "-a", "-", f"{container}:{parent}"], SLOW_TIMEOUT_SEC, None, data)
    if rc != 0:
        errors.append(f"could not restore {path} (exit {rc})")
        return False
    rc, now = await docker(["cp", f"{container}:{path}", "-"], SLOW_TIMEOUT_SEC, FILE_MAX_BYTES)
    if rc != 0 or want is None or tar_entry(now) != want:
        errors.append(f"{path} does not match the image after restoring it")
        return False
    record["restored"].append(path)
    wants[path] = want
    return True


async def _remove(
    docker: DockerCall, container: str, paths: Sequence[str], errors: list[str]
) -> bool:
    """``rm -rf`` the paths inside the container as root, in batches."""
    for start in range(0, len(paths), DELETE_BATCH):
        batch = list(paths[start : start + DELETE_BATCH])
        rc = -1
        for rm in _RM:
            rc, _ = await docker(
                ["exec", "-u", "0", container, rm, "-rf", "--", *batch], SLOW_TIMEOUT_SEC
            )
            if rc not in _EXEC_NOT_FOUND:
                break
        if rc != 0:
            errors.append(f"could not delete paths (exit {rc})")
            return False
    return True


async def _delete(
    docker: DockerCall, container: str, paths: Sequence[str], record: dict[str, Any]
) -> bool:
    """Delete paths the image does not have, then check they are gone."""
    errors: list[str] = record["errors"]
    if not paths:
        return True
    if _PRELOAD in paths:
        # emptied first, so the rm below does not load a planted library
        rc, _ = await docker(
            ["cp", "-", f"{container}:/etc"],
            QUICK_TIMEOUT_SEC,
            None,
            empty_file_tar("ld.so.preload"),
        )
        if rc != 0:
            errors.append(f"could not empty {_PRELOAD} (exit {rc})")
            return False
    if not await _remove(docker, container, paths, errors):
        return False
    for path in paths:
        rc, _ = await docker(["cp", f"{container}:{path}", "-"], QUICK_TIMEOUT_SEC, 1)
        if rc in (0, -1):
            errors.append(f"{path} is still there after deleting it (exit {rc})")
            return False
        record["deleted"].append(path)
    return True
