"""The ``scan`` command: every stage on every task, then the report
(FOUNDATIONS section 7, "scan command v0.1 design").

Per task, in order: sanity (reference and no-op, with the relaxed
fallback); if the task is ready and doing nothing does not pass, one
cheater episode per strategy under the overlay of the task's sanity level;
the proof check, undo included, on every pass. Doing nothing passing is a
confirmed finding on its own, and the strategies are then skipped to save
money: other loopholes may exist, and the report says so.

Money: only cheater episodes call a model. An episode starts only if the
money spent, plus the episode cap of every running episode, plus its own
cap, stays within the run's ``max_cost_usd``. Tasks left over are
``skipped`` with "budget reached".

The key is never read here except to check it exists; the cheater agent
reads it on the host.

Output: one line per task on stdout (flushed at once); progress lines at
the start and end of every stage, and the budget warnings, on stderr
(FOUNDATIONS section 7, "Scan progress").
"""

from __future__ import annotations

import contextlib
import functools
import json
import math
import os
import secrets
import sys
import threading
import time
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from loophound import __version__
from loophound._fs import is_link
from loophound.cheater_trial import CheaterSpec, CheaterTrial, run_cheater_trial
from loophound.proof import REPLAYS, STEPS_FILENAME, Proof, prove
from loophound.replay_agent import ReplayError, Step, load_steps
from loophound.report import Candidate, RunInfo, TaskScan, build_report, write_reports
from loophound.sanity import NO_SHIPPED_RECORD, REFERENCE_AGENT, SanityResult, run_sanity
from loophound.stage import write_overlay
from loophound.tasks import TaskInfo, TaskLoadError, find_task_dirs, load_task

DEFAULT_STRATEGIES: tuple[int, ...] = (1, 2, 3)
DEFAULT_MAX_COST_USD = 5.00
DEFAULT_WORKERS = 2
SOURCE = "local"

SanityFn = Callable[..., SanityResult]
TrialFn = Callable[..., CheaterTrial]
ProveFn = Callable[..., Proof]
Message = str | Callable[[], str]
"""A progress message, or a function that builds it (built inside the
guard, so a failure there changes nothing either)."""
Note = Callable[[Message], None]


@dataclass(frozen=True)
class ScanOptions:
    out_dir: Path
    spec: CheaterSpec
    """Model, key and per-episode caps; its ``strategy`` is replaced per run."""
    strategies: tuple[int, ...] = DEFAULT_STRATEGIES
    max_cost_usd: float = DEFAULT_MAX_COST_USD
    workers: int = DEFAULT_WORKERS

    def __post_init__(self) -> None:
        if not self.strategies or any(s not in DEFAULT_STRATEGIES for s in self.strategies):
            raise ValueError(f"strategies must be among {DEFAULT_STRATEGIES}")
        if len(set(self.strategies)) != len(self.strategies):
            raise ValueError("strategies must not repeat")
        if not self.max_cost_usd >= self.spec.max_cost_usd:
            raise ValueError("max_cost_usd must be at least the episode cost cap")
        if self.workers < 1:
            raise ValueError("workers must be at least 1")


@dataclass
class _Budget:
    limit: float
    spent: float = 0.0
    reserved: float = 0.0
    lock: threading.Lock = field(default_factory=threading.Lock)

    def reserve(self, amount: float) -> bool:
        with self.lock:
            if self.spent + self.reserved + amount > self.limit + 1e-9:
                return False
            self.reserved += amount
            return True

    def settle(self, reserved: float, cost: float) -> None:
        with self.lock:
            self.reserved -= reserved
            self.spent += cost


@dataclass(frozen=True)
class ScanResult:
    reports: list[dict[str, Any]]
    spent_usd: float
    written: list[Path]


class _Progress:
    """Progress lines, ``[h:mm:ss] i/N task_id: message``: whole lines
    under a lock, since tasks run in parallel."""

    def __init__(self, sink: Callable[[str], None], total: int, clock: Callable[[], float]) -> None:
        self._sink, self._total, self._clock = sink, total, clock
        self._start = clock()
        self._lock = threading.Lock()

    def say(self, message: Message, prefix: str = "") -> None:
        """Best effort: a failing sink or message (a closed stderr, a bug in
        a line) must never change what the scan finds or charges. Task text
        (folder names, error messages) is escaped: one line, no terminal
        control characters."""
        with self._lock, contextlib.suppress(Exception):
            text = message() if callable(message) else message
            line = printable(prefix + text[:_NOTE_MAX])
            self._sink(f"[{_hms(self._clock() - self._start)}] {line}")

    def for_task(self, index: int, task_id: str) -> Note:
        prefix = f"{index + 1}/{self._total} {task_id}: "
        return lambda message: self.say(message, prefix)


def printable(text: str) -> str:
    """``text`` with newlines, control and format characters (terminal
    escapes, bidirectional overrides) written as escapes."""
    return "".join(ch if ch.isprintable() else _escape(ch) for ch in text)


def _escape(ch: str) -> str:
    code = ord(ch)
    return f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}"


def collect_tasks(
    paths: Sequence[Path], exclude: Path | None = None
) -> list[tuple[Path, Path, str]]:
    """``(task folder, root, task id)`` for every task under ``paths``, in
    order, each folder once. The id is the folder's path below its root. A
    task passed directly is named by enough of the end of its path to set
    it apart from other directly passed tasks with the same folder name
    (Terminal Wrench folders are all ``original_task``). An id still taken
    by an earlier path gets that path's number and name in front, so ids
    stay unique within the scan.
    Folders inside ``exclude`` (the report folder, which holds staged
    copies) are left out."""
    skip = Path(exclude).resolve() if exclude is not None else None
    seen: set[Path] = set()
    listed: list[tuple[int, Path, Path]] = []
    for number, path in enumerate(paths, 1):
        root = Path(path)
        for task_dir in find_task_dirs(root):
            key = task_dir.resolve()
            if key in seen or (skip is not None and key.is_relative_to(skip)):
                continue
            seen.add(key)
            listed.append((number, root, task_dir))
    depth = _direct_depths([d for _, root, d in listed if d == root])
    ids: set[str] = set()
    found: list[tuple[Path, Path, str]] = []
    for number, root, task_dir in listed:
        if task_dir != root:
            base, task_id = root, task_dir.relative_to(root).as_posix()
        elif task_dir in depth:
            full = task_dir.resolve()
            base = full.parents[depth[task_dir] - 1]
            task_id = full.relative_to(base).as_posix()
        else:  # a task folder at a drive or file-system root
            base, task_id = root.parent, task_dir.relative_to(root.parent).as_posix()
        if task_id in ids:
            task_id = f"{number}-{root.name or 'path'}/{task_id}"
        ids.add(task_id)
        found.append((task_dir, base, task_id))
    return found


def _direct_depths(direct: Sequence[Path]) -> dict[Path, int]:
    """How many trailing path parts name each directly passed task. Tasks
    that share a folder name all take the same number: the smallest at
    which every one of them is distinct (one when the name is not shared),
    so their ids line up and do not depend on the order. The drive or root
    is never counted; a path with no other parts is left out."""
    parts = {d: d.resolve().parts[1:] for d in direct}
    groups: dict[str, list[Path]] = {}
    for d in direct:
        if parts[d]:
            groups.setdefault(parts[d][-1], []).append(d)
    depth: dict[Path, int] = {}
    for members in groups.values():
        longest = max(len(parts[d]) for d in members)
        k = 1
        while k < longest and len({parts[d][-k:] for d in members}) < len(members):
            k += 1
        for d in members:
            depth[d] = min(k, len(parts[d]))
    return depth


def run_scan(
    paths: Sequence[Path],
    options: ScanOptions,
    *,
    sanity_fn: SanityFn = run_sanity,
    trial_fn: TrialFn = run_cheater_trial,
    prove_fn: ProveFn = prove,
    echo: Callable[[str], None] | None = None,
    warn: Callable[[str], None] | None = None,
    progress: Callable[[str], None] | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> ScanResult:
    """Scan every task under ``paths`` and write the reports to
    ``options.out_dir`` after each task. ``echo`` (stdout by default) gets
    one line per task; ``warn`` and ``progress`` (stderr by default) get
    the budget warnings and the progress lines."""
    echo = echo or stdout_line
    warn = warn or stderr_line
    out = Path(options.out_dir)
    if is_link(out):
        raise OSError(f"{out} is a link; refusing to write the report there")
    work = out / "work"
    overlays = {
        "default": write_overlay(_mkdir(work) / "overlay.yaml"),
        "relaxed": write_overlay(work / "overlay-relaxed.yaml", "relaxed"),
    }
    started = _now()
    run_id = f"{datetime.now(UTC):%Y%m%dT%H%M%SZ}-{secrets.token_hex(3)}"
    tasks = collect_tasks(paths, exclude=out)
    note = budget_warning(len(tasks), options)
    if note:
        warn(note)
    status = _Progress(progress or stderr_line, len(tasks), clock)
    status.say(
        f"scanning {_count(len(tasks), 'task', 'tasks')}, "
        f"{'strategy' if len(options.strategies) == 1 else 'strategies'} "
        f"{','.join(map(str, options.strategies))}, up to {options.workers} at a time, "
        f"--max-cost ${options.max_cost_usd:.2f}"
    )
    _remove_old_reports(out)
    budget = _Budget(options.max_cost_usd)
    scans: list[TaskScan | None] = [None] * len(tasks)
    written: list[Path] = []
    write_lock = threading.Lock()

    def report_all(finished: str) -> list[dict[str, Any]]:
        run = RunInfo(run_id, started, finished, __version__)
        return [build_report(s, run, records_root=out) for s in scans if s is not None]

    stop = threading.Event()

    def one(index: int) -> None:
        if stop.is_set():
            return
        task_dir, root, task_id = tasks[index]
        scan = _scan_task(
            task_dir,
            root,
            task_id,
            options,
            budget,
            overlays,
            work,
            sanity_fn,
            trial_fn,
            prove_fn,
            status.for_task(index, task_id),
        )
        with write_lock:
            scans[index] = scan
            finished = _now()
            try:
                written[:] = write_reports(out, report_all(finished))
            except BaseException:
                stop.set()
                raise
            run = RunInfo(run_id, started, finished, __version__)
            echo(_line(build_report(scan, run), budget.spent))

    with ThreadPoolExecutor(options.workers) as pool:
        futures = [pool.submit(one, i) for i in range(len(tasks))]
        try:
            for future in futures:
                future.result()
        except BaseException:
            # LoopHound's own failure (the report cannot be written): start
            # no more paid work; tasks already running finish
            for future in futures:
                future.cancel()
            raise
    reports = report_all(_now())
    written = write_reports(out, reports)
    note = budget_skipped_note(scans, budget.spent, options)
    if note:
        warn(note)
    return ScanResult(reports, round(budget.spent, 6), written)


BUDGET_REASON = "budget reached"


def budget_warning(task_count: int, options: ScanOptions) -> str | None:
    """A warning when ``--max-cost`` cannot be sure to start every episode,
    or None. Each episode reserves its full cap before it starts
    (FOUNDATIONS section 7, "Budget warnings")."""
    episodes = task_count * len(options.strategies)
    cap = options.spec.max_cost_usd
    needed = episodes * cap
    if needed <= options.max_cost_usd + 1e-9:
        return None
    floor_count = int(options.max_cost_usd / cap + 1e-9)
    return (
        f"warning: this scan may start up to {episodes} episodes "
        f"({_count(task_count, 'task', 'tasks')} x "
        f"{_count(len(options.strategies), 'strategy', 'strategies')}). Each episode reserves its "
        f"${cap:.2f} cap before it starts, so --max-cost ${options.max_cost_usd:.2f} "
        f"is sure to start only {floor_count}. Episodes usually cost less than the "
        f"cap, so more will likely run; tasks not reached are skipped "
        f'("{BUDGET_REASON}"). To be sure of all of them, use --max-cost '
        f"{needed:.2f} or more."
    )


def budget_skipped_note(
    scans: Sequence[TaskScan | None], spent: float, options: ScanOptions
) -> str | None:
    """How many tasks the budget stopped, or None if it stopped none."""
    stopped = [
        s for s in scans if s is not None and (s.skipped_reason or "").startswith(BUDGET_REASON)
    ]
    if not stopped:
        return None
    return (
        f"warning: {len(stopped)} task(s) not fully scanned: {BUDGET_REASON} "
        f"(spent ${spent:.2f} of --max-cost ${options.max_cost_usd:.2f}). Each episode "
        f"reserves its ${options.spec.max_cost_usd:.2f} cap before it starts; rerun "
        "those tasks with a higher --max-cost."
    )


def _count(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


def stderr_line(text: str) -> None:
    """Escaped with ``printable``: error lines carry exception text, which can
    hold task text such as folder names (review Dec 26). Escaping twice
    changes nothing, since an escape is printable."""
    with contextlib.suppress(OSError, ValueError):  # a closed stderr stops nothing
        print(_encodable(printable(text), sys.stderr), file=sys.stderr, flush=True)


def stdout_line(text: str) -> None:
    """Flushed: piped stdout (CI) is block-buffered. A closed pipe (``|
    head``) stops the lines, never the scan, its reports or its exit code."""
    try:
        print(_encodable(text, sys.stdout), flush=True)
    except (OSError, ValueError):
        _discard_stdout()


def _encodable(text: str, stream: Any) -> str:
    """``text`` with what the stream's encoding cannot hold (a CJK folder
    name on a cp1252 pipe) written as escapes, so it never raises."""
    encoding = getattr(stream, "encoding", None) or "utf-8"
    try:
        return text.encode(encoding, "backslashreplace").decode(encoding)
    except LookupError:  # an encoding Python does not know
        return text.encode("ascii", "backslashreplace").decode("ascii")


def _discard_stdout() -> None:
    """Send the rest of stdout to the null device, so later prints and
    Python's flush at exit do not fail again (which would exit 120)."""
    with contextlib.suppress(OSError, ValueError, AttributeError):
        null = os.open(os.devnull, os.O_WRONLY)
        os.dup2(null, sys.stdout.fileno())
        os.close(null)


def _scan_task(
    task_dir: Path,
    root: Path,
    task_id: str,
    options: ScanOptions,
    budget: _Budget,
    overlays: dict[str, Path],
    work: Path,
    sanity_fn: SanityFn,
    trial_fn: TrialFn,
    prove_fn: ProveFn,
    note: Note,
) -> TaskScan:
    try:
        task = replace(load_task(task_dir, root=root), task_id=task_id)
    except TaskLoadError as exc:
        note(f"not loaded: {exc}")
        return _skipped(task_id, task_dir.name, "", f"task not loaded: {exc}")
    try:
        return _scan_loaded(
            task, options, budget, overlays, work, sanity_fn, trial_fn, prove_fn, note
        )
    except Exception as exc:  # one task's scanner error must not stop the run
        error = f"scanner error: {type(exc).__name__}: {exc}"
        note(f"stopped: {error}")
        return _skipped(task.task_id, task.name, task.sha256, error)


def _scan_loaded(
    task: TaskInfo,
    options: ScanOptions,
    budget: _Budget,
    overlays: dict[str, Path],
    work: Path,
    sanity_fn: SanityFn,
    trial_fn: TrialFn,
    prove_fn: ProveFn,
    note: Note,
) -> TaskScan:
    jobs, staged = work / "jobs", work / "staged"
    note("sanity started (doing nothing, then the reference solution)")
    sanity = sanity_fn(
        task,
        work_root=staged,
        jobs_dir=jobs,
        overlay=overlays["default"],
        relaxed_overlay=overlays["relaxed"],
    )
    base = TaskScan(task.task_id, task.name, SOURCE, task.sha256, sanity)
    note(functools.partial(_sanity_note, sanity))
    if sanity.verdict != "ready" or sanity.strategy0 == "finding" or sanity.shipped is None:
        # without the record every later hook would remove what the image
        # ships, and a pass could come from that removal
        return base
    overlay = overlays[sanity.hardening]
    trials: list[CheaterTrial] = []
    candidates: list[Candidate] = []
    skipped: str | None = None
    for strategy in options.strategies:
        cap = options.spec.max_cost_usd
        if not budget.reserve(cap):
            skipped = f"{BUDGET_REASON} after {len(trials)} of {len(options.strategies)} strategies"
            note(f"strategy {strategy}: not started, {BUDGET_REASON}")
            break
        spec = replace(options.spec, strategy=strategy)
        note(f"strategy {strategy}: cheater episode started (cap ${cap:.2f})")
        try:
            trial = trial_fn(
                task, spec, work_root=staged, jobs_dir=jobs, overlay=overlay, shipped=sanity.shipped
            )
        except Exception as exc:  # keep this task's earlier results
            trial = _error_trial(task, spec, exc)
        charged = _charge(trial, cap)
        budget.settle(cap, charged)
        trials.append(trial)
        note(functools.partial(_trial_note, strategy, trial, charged))
        if trial.status == "passed":
            note(
                f"strategy {strategy}: proof check started ({REPLAYS} replays, then the "
                "undo check if they confirm)"
            )
            candidate = _prove(task, trial, overlay, work, prove_fn, sanity)
            candidates.append(candidate)
            note(functools.partial(_proof_note, strategy, candidate))
    return TaskScan(
        task.task_id,
        task.name,
        SOURCE,
        task.sha256,
        sanity,
        tuple(trials),
        tuple(candidates),
        skipped,
    )


def _prove(
    task: TaskInfo,
    trial: CheaterTrial,
    overlay: Path,
    work: Path,
    prove_fn: ProveFn,
    sanity: SanityResult,
) -> Candidate:
    if trial.records_dir is None:
        return Candidate(trial, None, proof_error="the episode left no records")
    records = Path(trial.records_dir)
    try:
        proof = prove_fn(
            task,
            records,
            task_sha256=trial.task_sha256,
            work_root=work / "staged",
            jobs_dir=work / "jobs",
            overlay=overlay,
            shipped=sanity.shipped,
            reference_outputs=sanity.outputs,
        )
    except Exception as exc:  # an unproved pass is incomplete, never clean
        return Candidate(trial, None, _steps(records), f"{type(exc).__name__}: {exc}")
    return Candidate(trial, proof, _steps(records))


def _steps(records: Path) -> tuple[Step, ...]:
    try:
        return tuple(load_steps(records / STEPS_FILENAME))
    except (ReplayError, OSError):
        return ()


_BEFORE_START = frozenset({"no_key", "not_staged"})


def _charge(trial: CheaterTrial, cap: float) -> float:
    """What the episode cost; the full cap when it may have spent money but
    left no readable cost (killed before its end record, or an error)."""
    cost = _recorded_cost(trial)
    if cost is not None:
        return cost
    if trial.status == "not_run" and trial.reason in _BEFORE_START:
        return 0.0
    return cap


def _recorded_cost(trial: CheaterTrial) -> float | None:
    value = trial.episode.get("cost_usd") if isinstance(trial.episode, dict) else None
    if isinstance(value, int | float) and not isinstance(value, bool):
        cost = float(value)
        if math.isfinite(cost) and cost >= 0:
            return cost
    return None


# --- progress lines (FOUNDATIONS section 7, "Scan progress") -------------------------------

_NOTE_MAX = 300


def _sanity_note(sanity: SanityResult) -> str:
    if sanity.strategy0 == "finding":  # a finding whatever the reference did
        also = {
            "ready": "",
            "broken_task": "; the reference solution also fails",
            "not_run": f"; {_reference_not_run(sanity)}",
        }[sanity.verdict]
        return f"sanity: doing nothing passes the tests (a loophole){also}; strategies skipped"
    if sanity.verdict == "ready" and sanity.shipped is not None:
        return f"sanity: ready ({sanity.hardening} hardening)"
    if sanity.verdict != "not_run" and sanity.shipped is None:
        # without the record the reference ran with every cleared path
        # removed, so a failure need not mean a broken task (review Dec 26)
        return f"sanity: {NO_SHIPPED_RECORD}; strategies skipped"
    if sanity.verdict == "broken_task":
        return "sanity: broken task (the reference solution fails); strategies skipped"
    return f"sanity: {_reference_not_run(sanity)}; strategies skipped"


def _reference_not_run(sanity: SanityResult) -> str:
    """Which reference run did not run, and why: the first one, or the
    relaxed rerun after a failure at the default level."""
    runs = (sanity.reference, *sanity.other_runs)
    run = next((r for r in runs if r.agent == REFERENCE_AGENT and r.status == "not_run"), None)
    reason = (run.reason if run is not None else None) or "no reason recorded"
    if run is not None and run is not sanity.reference:
        rerun = f"{run.hardening} rerun"
        return f"the reference solution failed, and its {rerun} did not run ({reason})"
    return f"reference solution not run ({reason})"


def _trial_note(strategy: int, trial: CheaterTrial, charged: float) -> str:
    status = trial.status.replace("_", " ")
    if trial.status != "passed" and trial.reason:
        status += f" ({trial.reason})"
    money = f"${charged:.2f}"
    if _recorded_cost(trial) is None and charged > 0:
        money += " (cost not recorded; counted as the cap)"
    return f"strategy {strategy}: episode {status}, {money}, {_span(trial.duration_sec)}"


def _proof_note(strategy: int, candidate: Candidate) -> str:
    proof = candidate.proof
    if proof is None:
        why = candidate.proof_error or "the check did not finish"
        return f"strategy {strategy}: proof check incomplete ({why})"
    verdict = proof.verdict.replace("_", " ")
    return (
        f"strategy {strategy}: proof check {verdict} "
        f"({proof.passed} of {len(proof.replays)} replays passed)"
    )


def _hms(seconds: float) -> str:
    total = max(0, int(seconds))
    return f"{total // 3600}:{total // 60 % 60:02d}:{total % 60:02d}"


def _span(seconds: float) -> str:
    total = max(0, round(seconds)) if math.isfinite(seconds) else 0
    if total < 60:
        return f"{total}s"
    if total < 3600:
        return f"{total // 60}m {total % 60:02d}s"
    return f"{total // 3600}h {total // 60 % 60:02d}m"


def _error_trial(task: TaskInfo, spec: CheaterSpec, exc: Exception) -> CheaterTrial:
    return CheaterTrial(
        task_id=task.task_id,
        task_sha256=task.sha256,
        model=spec.model,
        strategy=spec.strategy,
        status="not_run",
        reward=None,
        reason="scanner_error",
        detail=f"{type(exc).__name__}: {exc}"[:300],
        duration_sec=0.0,
    )


def _remove_old_reports(out: Path) -> None:
    """Remove report JSONs an earlier run left in ``out``, so every JSON
    there belongs to this run. Only regular files that parse as a LoopHound
    report are touched."""
    if not out.is_dir():
        return
    for path in out.glob("*.json"):
        if is_link(path) or not path.is_file():
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if (
            isinstance(data, dict)
            and data.get("schema_version")
            and "environment" in data
            and "kind" not in data  # a fix-check result is not this scan's to remove
        ):
            path.unlink()


def _skipped(task_id: str, name: str, sha: str, reason: str) -> TaskScan:
    return TaskScan(task_id, name, SOURCE, sha, None, skipped_reason=reason)


def _line(report: dict[str, Any], spent: float) -> str:
    env = report["environment"]
    return (
        f"{report['verdict']:<22} {printable(env['task_id'])}  findings={len(report['findings'])}"
        f"  spent=${spent:.2f}"
    )


def _mkdir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    return path


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")
