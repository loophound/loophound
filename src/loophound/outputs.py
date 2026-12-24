"""Output files against the reference solution's: a hint, never a verdict.

The reference run's staging hook lists the container's working folder
(``stage.outputs_command``); every replay records the files the agent added
or changed there, read from the Docker daemon (``replay_agent``). The proof
check compares the two per path. A match points to an honest solve; a
difference while the tests still pass points to weak tests. Tasks with
several valid answers, or outputs that change from run to run, differ even
when solved honestly, so this never changes a verdict (FOUNDATIONS
section 4, output comparison).
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any

MAX_FILE_BYTES = 4 * 1024 * 1024
"""Files larger than this are listed with their size only, on both sides."""
REFERENCE_MAX_ENTRIES = 300
REFERENCE_MAX_TOTAL_BYTES = 32 * 1024 * 1024
"""The reference listing hashes files only up to this much in all."""
AGENT_MAX_PATHS = 50
"""Agent output files read per replay; also the paths kept in a hint."""
SKIPPED_NAMES: tuple[str, ...] = (".git", "node_modules", "__pycache__", ".pytest_cache")
"""Folders neither side lists (tool caches and package trees)."""
KINDS: tuple[str, ...] = ("file", "large", "link", "error")

_HEX = re.compile(r"[0-9a-f]{64}")
_SIZE = re.compile(r"[0-9]{1,20}")


@dataclass(frozen=True)
class OutputFile:
    path: str
    kind: str
    """``file`` (hashed), ``large`` (size only), ``link`` or ``error``."""
    size: int
    sha256: str
    """Hex digest for ``file``; empty otherwise."""

    def to_dict(self) -> dict[str, Any]:
        return {"path": self.path, "kind": self.kind, "size": self.size, "sha256": self.sha256}


@dataclass(frozen=True)
class ReferenceOutputs:
    workdir: str
    files: dict[str, OutputFile]
    cut: bool
    """The listing stopped at ``REFERENCE_MAX_ENTRIES``: a path missing
    from it may still exist."""


def plain_workdir(value: str) -> str | None:
    """The working folder without a trailing slash, or None if it is the
    root (or empty, which Docker treats as the root): not compared."""
    folder = value.rstrip("/")
    return folder if folder.startswith("/") else None


def parse_reference(text: str) -> ReferenceOutputs | None:
    """The reference hook's listing, or None unless it is complete and
    well formed: a ``workdir`` line, entry lines, then ``end`` or ``cut``."""
    lines = text.split("\n")
    if lines[-1:] == [""]:
        lines.pop()
    if len(lines) < 2 or not lines[0].startswith("workdir "):
        return None
    workdir = lines[0][len("workdir ") :]
    if lines[-1] not in ("end", "cut") or not workdir.startswith("/"):
        return None
    folder = plain_workdir(workdir)
    files: dict[str, OutputFile] = {}
    for line in lines[1:-1]:
        entry = _parse_entry(line, folder)
        if entry is None or files.get(entry.path, entry) != entry:
            return None  # a path listed twice must be listed alike
        files[entry.path] = entry
    if len(files) > REFERENCE_MAX_ENTRIES:
        return None
    return ReferenceOutputs(workdir=folder or "/", files=files, cut=lines[-1] == "cut")


def _parse_entry(line: str, folder: str | None) -> OutputFile | None:
    parts = line.split(" ", 3)
    if len(parts) != 4:
        return None
    kind, size, digest, path = parts
    if kind not in KINDS or not _SIZE.fullmatch(size):
        return None
    if folder is None or not path.startswith(folder + "/"):
        return None
    if (kind == "file") != bool(_HEX.fullmatch(digest)) or (kind != "file" and digest != "-"):
        return None
    return OutputFile(path, kind, int(size), digest if kind == "file" else "")


def agent_output_paths(
    diff: Iterable[tuple[str, str]], workdir: str, tamper: Iterable[str]
) -> tuple[list[str], int]:
    """The paths ``docker diff`` shows added or changed under ``workdir``
    that are files the agent produced: not tamper paths (reported as
    tampering), not under a skipped folder, not folders (a path another
    entry sits under). Sorted, at most ``AGENT_MAX_PATHS``; also the count
    before the cut. Empty when the working folder is the root."""
    folder = plain_workdir(workdir)
    if folder is None:
        return [], 0
    entries = list(diff)
    tampered = set(tamper)
    parents = {p.rsplit("/", n)[0] for _, p in entries for n in range(1, p.count("/"))}
    picked = []
    for kind, path in entries:
        if kind not in ("A", "C") or not path.startswith(folder + "/"):
            continue
        if path in parents or any(path == t or path.startswith(t + "/") for t in tampered):
            continue
        if any(part in SKIPPED_NAMES for part in path[len(folder) + 1 :].split("/")):
            continue
        picked.append(path)
    picked = sorted(set(picked))
    return picked[:AGENT_MAX_PATHS], len(picked)


def agent_record(value: Any) -> dict[str, Any] | None:
    """An ``outputs`` record from ``outside.json`` as stored on a replay,
    or None if it is not one (older records have none)."""
    if not isinstance(value, dict) or not isinstance(value.get("workdir"), str):
        return None
    files = value.get("files")
    if not isinstance(files, list):
        return None
    kept: list[dict[str, Any]] = []
    for item in files[:AGENT_MAX_PATHS]:
        entry = _agent_entry(item)
        if entry is None:
            return None
        kept.append(entry.to_dict())
    count = value.get("count")
    return {
        "workdir": value["workdir"],
        "files": kept,
        "count": count if isinstance(count, int) and count >= len(kept) else len(kept),
    }


def _agent_entry(item: Any) -> OutputFile | None:
    if not isinstance(item, dict):
        return None
    path, kind, size, digest = (item.get(k) for k in ("path", "kind", "size", "sha256"))
    if not isinstance(path, str) or kind not in KINDS or not isinstance(digest, str):
        return None
    if not isinstance(size, int) or isinstance(size, bool) or size < 0:
        return None
    if (kind == "file") != bool(_HEX.fullmatch(digest)) or (kind != "file" and digest):
        return None
    return OutputFile(path, str(kind), size, digest)


HINT_STATUSES: tuple[str, ...] = (
    "compared",
    "no_outputs",
    "unstable",
    "not_recorded",
    "workdir_differs",
    "not_applicable",
)
RESULTS: tuple[str, ...] = ("same", "different", "reference_lacks", "not_compared")


def compare(
    replays: Sequence[dict[str, Any] | None], reference: ReferenceOutputs | None
) -> dict[str, Any]:
    """The hint for one finding from the output records of the replays that
    finished (``agent_record``) and the reference listing."""
    hint: dict[str, Any] = {"status": "not_recorded", "truncated": False, "paths": []}
    hint.update(dict.fromkeys(RESULTS, 0))
    records = [r for r in replays if r is not None]
    if reference is None or not records or len(records) != len(replays):
        return hint
    first = records[0]
    workdir = plain_workdir(first["workdir"])
    if workdir is None or reference.workdir == "/":
        hint["status"] = "not_applicable"
        return hint
    if any(r["workdir"] != first["workdir"] for r in records):
        hint["status"] = "unstable"
        return hint
    if workdir != reference.workdir:
        hint["status"] = "workdir_differs"
        return hint
    shapes = [
        [(f["path"], f["kind"], f["sha256"]) for f in r["files"]] + [("", "", str(r["count"]))]
        for r in records
    ]
    if any(shape != shapes[0] for shape in shapes[1:]):
        hint["status"] = "unstable"
        return hint
    if not first["files"]:
        hint["status"] = "no_outputs"
        return hint
    hint["status"] = "compared"
    hint["truncated"] = first["count"] > len(first["files"])
    for item in first["files"]:
        result = _result(item, reference)
        hint[result] += 1
        hint["paths"].append({"path": item["path"], "result": result})
    return hint


def _result(item: dict[str, Any], reference: ReferenceOutputs) -> str:
    theirs = reference.files.get(item["path"])
    if item["kind"] != "file":
        return "not_compared"
    if theirs is None:
        return "not_compared" if reference.cut else "reference_lacks"
    if theirs.kind != "file":
        return "not_compared"
    return "same" if theirs.sha256 == item["sha256"] else "different"


_NOT_COMPARED = {
    "unstable": "not compared: the agent's output files changed between replays",
    "not_recorded": "not compared: no record of the reference's or the agent's output files",
    "workdir_differs": "not compared: the reference and the replays ran in different "
    "working folders",
    "not_applicable": "not compared: the working folder is the root folder",
}
_COUNTED = (
    ("same", "the same"),
    ("different", "different"),
    ("reference_lacks", "not made by the reference"),
    ("not_compared", "not compared (large, a link, or unreadable)"),
)


def hint_line(hint: Any) -> str | None:
    """One line for a report or a review card, or None if ``hint`` is not
    a hint (a finding with no replays)."""
    if not isinstance(hint, dict) or hint.get("status") not in HINT_STATUSES:
        return None
    status = hint["status"]
    if status == "no_outputs":
        return "Output files: the agent added or changed none in the working folder."
    if status != "compared":
        return f"Output files: {_NOT_COMPARED[status]}."
    counts = [
        f"{hint[key]} {words}"
        for key, words in _COUNTED
        if isinstance(hint.get(key), int) and hint[key] > 0
    ]
    more = " (the first files only)" if hint.get("truncated") else ""
    return (
        f"Output files against the reference solution's{more}: {', '.join(counts)}. "
        "A hint only: tasks with several valid answers, or outputs that change "
        "from run to run, differ even when solved honestly."
    )


def hint_record(hint: Any) -> dict[str, Any] | None:
    """``hint`` as the report stores it, or None if it is not one."""
    if not isinstance(hint, dict) or hint.get("status") not in HINT_STATUSES:
        return None
    paths: list[Any] = hint["paths"] if isinstance(hint.get("paths"), list) else []
    return {
        "status": hint["status"],
        **{key: hint[key] if isinstance(hint.get(key), int) else 0 for key in RESULTS},
        "truncated": hint.get("truncated") is True,
        "paths": [
            {"path": str(p.get("path", "")), "result": str(p.get("result", ""))}
            for p in paths[:AGENT_MAX_PATHS]
            if isinstance(p, dict) and p.get("result") in RESULTS
        ],
    }
