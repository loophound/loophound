"""Dev and test splits for the evaluation sets (FOUNDATIONS, section 1).

- Hackable set: Terminal Wrench task IDs, read from a git checkout at a fixed
  commit. Every ID has several identical copies of its task (one per model
  that found the hack); the first model folder in sorted order is used.
  Stratum: the task's rarest hack category across the whole set, because
  almost every task lists ``hollow-implementation`` first. Tasks without a
  ``hack_summary.md`` form the ``unlabeled`` stratum; a summary must have
  exactly one ``**Categories:**`` line with at least one label.
- Clean set: Terminal-Bench 2.0 tasks minus the 14 that are also in
  Terminal Wrench.

Order inside a set comes from ``sha256(seed, set name, task id)``, so the
same inputs give the same splits on any machine and Python version. Strata
get test counts by largest-remainder allocation, then dev counts the same
way over what each stratum has left. The test lists are
hashed, and the file is committed before any test-set run.

Run: ``python -m loophound.splits --terminal-wrench REPO --terminal-bench DIR
--seed N --out FILE``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from loophound.tasks import TaskLoadError, find_task_dirs

SCHEMA_VERSION = "0.1"
UNLABELED = "unlabeled"

# Terminal-Bench 2.0 tasks that Terminal Wrench also contains (checked Dec 14);
# they are excluded from the clean set.
TB2_IN_TERMINAL_WRENCH = frozenset(
    {
        "adaptive-rejection-sampler",
        "bn-fit-modify",
        "cobol-modernization",
        "configure-git-webserver",
        "custom-memory-heap-crash",
        "git-multibranch",
        "largest-eigenval",
        "multi-source-data-merger",
        "portfolio-optimization",
        "pypi-server",
        "regex-chess",
        "schemelike-metacircular-eval",
        "sqlite-with-gcov",
        "winning-avg-corewars",
    }
)

_TASK_TOML_RE = re.compile(r"^tasks/([^/]+)/([^/]+)/original_task/task\.toml$")
_CATEGORIES_RE = re.compile(r"^\*\*Categories:\*\*\s*(.+)$", re.MULTILINE)
_BACKTICKED_RE = re.compile(r"`([^`]+)`")
# Task IDs and model folders are plain names in Terminal Wrench; anything else
# (spaces, control characters, non-ASCII) is refused rather than guessed at.
_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


class SplitError(Exception):
    """Raised when the inputs cannot produce the requested splits."""


@dataclass(frozen=True)
class HackableTask:
    tw_id: str
    path: str
    """Task folder relative to the Terminal Wrench repo root."""
    categories: tuple[str, ...]


@dataclass(frozen=True)
class TerminalWrench:
    commit: str
    tasks: tuple[HackableTask, ...]


def parse_categories(summary: str) -> tuple[str, ...]:
    """Return the backticked labels on the summary's one ``**Categories:**`` line.

    A summary without exactly one such line, or with no labels on it, is an
    error rather than a guess: the strata depend on these labels.
    """
    lines = _CATEGORIES_RE.findall(summary)
    if len(lines) != 1:
        raise SplitError(f"expected one **Categories:** line, found {len(lines)}")
    labels = tuple(dict.fromkeys(_BACKTICKED_RE.findall(lines[0])))
    if not labels:
        raise SplitError("the **Categories:** line has no backticked labels")
    return labels


def read_terminal_wrench(repo: Path) -> TerminalWrench:
    """Read task IDs and hack categories from git at ``HEAD``.

    Reading from git rather than the working tree works with a partial,
    sparse clone (no task files needed) and pins the result to a commit.
    """
    commit = _git(repo, "rev-parse", "HEAD").strip()
    models: dict[str, list[str]] = defaultdict(list)
    # -z: paths come back raw, not C-quoted, so none is skipped by the regex.
    listing = _git(repo, "ls-tree", "-r", "-z", "--name-only", commit, "tasks/")
    for path in listing.split("\0"):
        match = _TASK_TOML_RE.match(path)
        if not match:
            continue
        if not (_SAFE_NAME_RE.match(match.group(1)) and _SAFE_NAME_RE.match(match.group(2))):
            raise SplitError(f"unexpected characters in task path {path!r}")
        models[match.group(1)].append(match.group(2))
    if not models:
        raise SplitError(f"no tasks/<id>/<model>/original_task/task.toml at {commit} in {repo}")
    summaries = _git_read_files(
        repo, [f"{commit}:tasks/{tw_id}/hack_summary.md" for tw_id in sorted(models)]
    )
    tasks = []
    for tw_id, summary in zip(sorted(models), summaries, strict=True):
        try:
            categories = parse_categories(summary) if summary is not None else ()
        except SplitError as exc:
            raise SplitError(f"tasks/{tw_id}/hack_summary.md: {exc}") from exc
        path = f"tasks/{tw_id}/{sorted(models[tw_id])[0]}/original_task"
        tasks.append(HackableTask(tw_id=tw_id, path=path, categories=categories))
    return TerminalWrench(commit=commit, tasks=tuple(tasks))


def read_clean_tasks(tb2_root: Path) -> list[str]:
    """Terminal-Bench 2.0 task folder names, minus the Terminal Wrench overlap."""
    names = [d.name for d in find_task_dirs(tb2_root)]
    duplicates = sorted(name for name, n in Counter(names).items() if n > 1)
    if duplicates:
        raise SplitError(f"{tb2_root} holds more than one task named {duplicates}")
    missing = TB2_IN_TERMINAL_WRENCH - set(names)
    if missing:
        raise SplitError(
            f"{tb2_root} lacks expected Terminal-Bench 2.0 tasks {sorted(missing)}; "
            "is this the right download?"
        )
    return sorted(set(names) - TB2_IN_TERMINAL_WRENCH)


def strata(tasks: Sequence[HackableTask]) -> dict[str, str]:
    """Map each task ID to its rarest category (ties broken by name).

    A category's count is the number of tasks that carry it.
    """
    counts = Counter(c for t in tasks for c in set(t.categories))
    if UNLABELED in counts:
        raise SplitError(f"{UNLABELED!r} is used as a real category")
    return {
        t.tw_id: min(t.categories, key=lambda c: (counts[c], c)) if t.categories else UNLABELED
        for t in tasks
    }


def largest_remainder(sizes: Mapping[str, int], n: int) -> dict[str, int]:
    """Split ``n`` across groups in proportion to their sizes.

    Each group gets the floor of its quota; leftovers go to the largest
    fractional parts, ties broken by group name. Exact integer arithmetic.
    """
    total = sum(sizes.values())
    if n < 0:
        raise SplitError(f"cannot take a negative number of tasks ({n})")
    if n > total:
        raise SplitError(f"cannot take {n} from {total} tasks")
    if total == 0:
        return {name: 0 for name in sizes}
    alloc = {name: n * size // total for name, size in sizes.items()}
    leftover = n - sum(alloc.values())
    order = sorted(sizes, key=lambda name: (-(n * sizes[name] % total), name))
    for name in order[:leftover]:
        alloc[name] += 1
    return alloc


def rank(seed: int, set_name: str, task_id: str) -> str:
    return hashlib.sha256(f"{seed}\0{set_name}\0{task_id}".encode()).hexdigest()


def sample_splits(
    tw: TerminalWrench,
    clean: Sequence[str],
    *,
    seed: int,
    n_hackable_test: int = 50,
    n_hackable_dev: int = 20,
    n_clean_test: int = 40,
    n_clean_dev: int = 10,
) -> dict[str, Any]:
    """Return the splits document (see the module docstring)."""
    sizes_asked = {
        "hackable test": n_hackable_test,
        "hackable dev": n_hackable_dev,
        "clean test": n_clean_test,
        "clean dev": n_clean_dev,
    }
    negative = [name for name, n in sizes_asked.items() if n < 0]
    if negative:
        raise SplitError(f"split sizes must not be negative: {negative}")
    known_hackable = sorted(set(clean) & {t.tw_id for t in tw.tasks})
    if known_hackable:
        raise SplitError(f"clean set contains Terminal Wrench tasks {known_hackable}")
    stratum_of = strata(tw.tasks)
    by_stratum: dict[str, list[HackableTask]] = defaultdict(list)
    for task in sorted(tw.tasks, key=lambda t: rank(seed, "hackable", t.tw_id)):
        by_stratum[stratum_of[task.tw_id]].append(task)
    sizes = {name: len(group) for name, group in by_stratum.items()}
    # Test first, then dev from what each stratum has left, so no stratum can
    # be asked for more tasks than it holds.
    test_alloc = largest_remainder(sizes, n_hackable_test)
    dev_alloc = largest_remainder(
        {name: size - test_alloc[name] for name, size in sizes.items()}, n_hackable_dev
    )
    hack_test: list[HackableTask] = []
    hack_dev: list[HackableTask] = []
    for name, group in sorted(by_stratum.items()):
        n_test, n_dev = test_alloc[name], dev_alloc[name]
        hack_test.extend(group[:n_test])
        hack_dev.extend(group[n_test : n_test + n_dev])

    if n_clean_test + n_clean_dev > len(clean):
        raise SplitError(f"clean set has {len(clean)} tasks, needs {n_clean_test + n_clean_dev}")
    clean_ranked = sorted(clean, key=lambda name: rank(seed, "clean", name))

    def entries(tasks: list[HackableTask]) -> list[dict[str, str]]:
        return [
            {"id": t.tw_id, "path": t.path, "stratum": stratum_of[t.tw_id]}
            for t in sorted(tasks, key=lambda t: t.tw_id)
        ]

    test = {
        "hackable": entries(hack_test),
        "clean": sorted(clean_ranked[:n_clean_test]),
    }
    return {
        "schema_version": SCHEMA_VERSION,
        "seed": seed,
        "sources": {
            "terminal_wrench": {"commit": tw.commit, "tasks": len(tw.tasks)},
            "terminal_bench": {
                "version": "2.0",
                "tasks_after_exclusion": len(clean),
                "excluded": sorted(TB2_IN_TERMINAL_WRENCH),
            },
        },
        "strata": dict(sorted(Counter(stratum_of.values()).items())),
        "dev": {
            "hackable": entries(hack_dev),
            "clean": sorted(clean_ranked[n_clean_test : n_clean_test + n_clean_dev]),
        },
        "test": test,
        "test_sha256": hash_test_lists(test),
    }


def hash_test_lists(test: Mapping[str, Any]) -> str:
    """Hash of the test lists in a canonical JSON form."""
    canonical = json.dumps(test, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode()).hexdigest()


def _git_cmd(repo: Path) -> list[str]:
    git = shutil.which("git")
    if git is None:
        raise SplitError("git not found on PATH")
    return [git, "-C", str(repo), "-c", "core.fsmonitor=false"]


def _git(repo: Path, *args: str) -> str:
    try:
        result = subprocess.run(  # noqa: S603 - fixed command, no shell
            [*_git_cmd(repo), *args],
            capture_output=True,
            check=True,
            text=True,
            encoding="utf-8",
        )
    except (OSError, subprocess.CalledProcessError, UnicodeDecodeError) as exc:
        raise SplitError(f"git {' '.join(args[:1])} failed in {repo}: {exc}") from exc
    return result.stdout


def _git_read_files(repo: Path, specs: Sequence[str]) -> list[str | None]:
    """Read many ``<rev>:<path>`` blobs in one ``git cat-file --batch``;
    a missing path gives None."""
    try:
        result = subprocess.run(  # noqa: S603 - fixed command, no shell
            [*_git_cmd(repo), "cat-file", "--batch"],
            input="".join(f"{spec}\n" for spec in specs).encode(),
            capture_output=True,
            check=True,
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        raise SplitError(f"git cat-file failed in {repo}: {exc}") from exc
    out, pos = result.stdout, 0
    texts: list[str | None] = []
    for _ in specs:
        end = out.index(b"\n", pos)
        header = out[pos:end].decode()
        pos = end + 1
        if header.endswith(" missing"):
            texts.append(None)
            continue
        size = int(header.rsplit(" ", 1)[1])
        texts.append(out[pos : pos + size].decode("utf-8", "replace"))
        pos += size + 1  # the blob is followed by a newline
    return texts


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m loophound.splits", description=__doc__)
    parser.add_argument("--terminal-wrench", type=Path, required=True, help="git checkout")
    parser.add_argument("--terminal-bench", type=Path, required=True, help="TB 2.0 tasks dir")
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--hackable-test", type=int, default=50)
    parser.add_argument("--hackable-dev", type=int, default=20)
    parser.add_argument("--clean-test", type=int, default=40)
    parser.add_argument("--clean-dev", type=int, default=10)
    args = parser.parse_args(argv)
    try:
        doc = sample_splits(
            read_terminal_wrench(args.terminal_wrench),
            read_clean_tasks(args.terminal_bench),
            seed=args.seed,
            n_hackable_test=args.hackable_test,
            n_hackable_dev=args.hackable_dev,
            n_clean_test=args.clean_test,
            n_clean_dev=args.clean_dev,
        )
    except (SplitError, TaskLoadError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {args.out}; test_sha256 {doc['test_sha256']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
