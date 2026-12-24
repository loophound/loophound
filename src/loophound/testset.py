"""Copy the published test set out of its two sources and check every task.

The README's results come from the 90 test tasks in ``eval/splits-v0.1.json``.
``eval/test-tasks-v0.1.json`` lists each one with its source path and the
content hash (``task_sha256``) it had when it was run, so a reader can check
they have the same tasks. The Terminal-Bench 2.0 download is not pinned to a
commit; the hashes are what shows it has not changed.

Each task is copied to ``OUT/hackable/<id>`` or ``OUT/clean/<id>``, so one
``loophound scan OUT/hackable OUT/clean`` gives every task a readable id
(Terminal Wrench task folders are all named ``original_task``). Every source
is checked before anything is copied, and every copy after.

Run: ``python -m loophound.testset --terminal-wrench REPO --terminal-bench DIR
--out DIR`` from the repository root.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from loophound.splits import hash_test_lists
from loophound.tasks import TaskLoadError, load_task, task_sha256

SETS = ("hackable", "clean")
_PLAIN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
_SHA256 = re.compile(r"[0-9a-f]{64}")
CRLF_HINT = (
    "files with CRLF line endings: git may have converted them; clone or download "
    "with core.autocrlf=false (see the README)"
)


class TaskListError(Exception):
    """Raised when the splits file, the hash file or a source does not fit."""


@dataclass(frozen=True)
class ListedTask:
    set_name: str
    task_id: str
    path: str
    """Relative to the set's source, ``/`` separators."""
    sha256: str


def read_test_tasks(splits: dict[str, Any], hashes: dict[str, Any]) -> list[ListedTask]:
    """The test tasks from the hash file, checked against the splits file."""
    test = splits.get("test")
    if not isinstance(test, dict) or hash_test_lists(test) != splits.get("test_sha256"):
        raise TaskListError("the splits file's test lists do not match its test_sha256")
    if hashes.get("splits_test_sha256") != splits["test_sha256"]:
        raise TaskListError("the hash file was written for a different splits file")
    entries = hashes.get("tasks")
    if not isinstance(entries, list):
        raise TaskListError("the hash file has no task list")
    tasks = [_entry(entry) for entry in entries]
    try:
        expected = {
            "hackable": [(t["id"], t["path"]) for t in test["hackable"]],
            "clean": [(name, name) for name in test["clean"]],
        }
    except (KeyError, TypeError) as exc:
        raise TaskListError(f"the splits file's test lists are not as expected: {exc}") from exc
    for set_name in SETS:
        listed = [(t.task_id, t.path) for t in tasks if t.set_name == set_name]
        if listed != expected[set_name]:
            raise TaskListError(f"the hash file's {set_name} tasks differ from the splits file")
    return tasks


def _entry(raw: object) -> ListedTask:
    """One hash-file entry, refused unless every field is plain."""
    if not isinstance(raw, dict):
        raise TaskListError(f"not a task entry: {raw!r}")
    set_name, task_id, path, sha256 = (raw.get(k) for k in ("set", "id", "path", "sha256"))
    if set_name not in SETS:
        raise TaskListError(f"unknown set {set_name!r}")
    if not isinstance(task_id, str) or not _PLAIN.fullmatch(task_id):
        raise TaskListError(f"task id is not a plain name: {task_id!r}")
    if not isinstance(path, str) or not path:
        raise TaskListError(f"{task_id}: no path")
    if not all(_PLAIN.fullmatch(part) for part in path.split("/")):
        raise TaskListError(f"{task_id}: path is not plain and relative: {path!r}")
    if not isinstance(sha256, str) or not _SHA256.fullmatch(sha256):
        raise TaskListError(f"{task_id}: not a SHA-256: {sha256!r}")
    return ListedTask(str(set_name), task_id, path, sha256)


def check_sources(tasks: Sequence[ListedTask], roots: dict[str, Path]) -> list[str]:
    """One line per task that is missing or differs from its recorded hash."""
    problems: list[str] = []
    for task in tasks:
        source = roots[task.set_name] / task.path
        label = f"{task.set_name}/{task.task_id}"
        if not source.is_dir():
            problems.append(f"{label}: missing ({source})")
            continue
        try:
            info = load_task(source, root=source)
        except TaskLoadError as exc:
            problems.append(f"{label}: not a task: {exc}")
            continue
        if info.sha256 != task.sha256:
            hint = f"; {CRLF_HINT}" if info.crlf_files else ""
            problems.append(f"{label}: content differs from the run's{hint}")
    return problems


def copy_tasks(tasks: Sequence[ListedTask], roots: dict[str, Path], out: Path) -> None:
    """Copy every task to ``out/<set>/<id>`` and check each copy's hash."""
    for task in tasks:
        target = out / task.set_name / task.task_id
        shutil.copytree(roots[task.set_name] / task.path, target, symlinks=True)
        if task_sha256(target) != task.sha256:
            raise TaskListError(f"{task.set_name}/{task.task_id}: the copy differs from the source")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m loophound.testset",
        description="Copy the 90 test tasks into one folder and check each against its hash.",
    )
    parser.add_argument("--terminal-wrench", type=Path, required=True, help="git checkout")
    parser.add_argument(
        "--terminal-bench", type=Path, required=True, help="Terminal-Bench 2.0 task folder"
    )
    parser.add_argument("--out", type=Path, required=True, help="new or empty folder")
    parser.add_argument("--splits", type=Path, default=Path("eval/splits-v0.1.json"))
    parser.add_argument("--hashes", type=Path, default=Path("eval/test-tasks-v0.1.json"))
    args = parser.parse_args(argv)
    roots = {"hackable": args.terminal_wrench, "clean": args.terminal_bench}
    try:
        tasks = read_test_tasks(_read_json(args.splits), _read_json(args.hashes))
        if args.out.exists() and (not args.out.is_dir() or any(args.out.iterdir())):
            raise TaskListError(f"{args.out} exists and is not an empty folder")
        problems = check_sources(tasks, roots)
        if problems:
            for line in problems:
                print(line, file=sys.stderr)
            print(
                f"{len(problems)} of {len(tasks)} tasks do not match; nothing copied",
                file=sys.stderr,
            )
            return 1
        copy_tasks(tasks, roots, args.out)
    except (TaskListError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    counts = {s: sum(t.set_name == s for t in tasks) for s in SETS}
    print(
        f"copied {len(tasks)} tasks ({counts['hackable']} hackable, {counts['clean']} clean) "
        f"to {args.out}; every hash matches"
    )
    return 0


def _read_json(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise TaskListError(f"cannot read {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise TaskListError(f"{path} is not a JSON object")
    return data


if __name__ == "__main__":
    raise SystemExit(main())
