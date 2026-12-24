"""The ``check-fix`` command: does a patch stop the recorded cheats, and does
the task still work? (FOUNDATIONS section 4, "Fix check v0.1.1 design".)

No model is called. On the patched task, in order:

1. the reference solution and the no-op (the sanity runs, at the hardening
   level the scan used);
2. each finding's recorded cheat, replayed 3 times in fresh containers
   (``loophound.replay_agent:Replay``). Skipped when step 1 already decides.

Verdicts per finding, checked in this order:

- ``incomplete``: a run that decides the verdict did not run;
- ``fix_breaks_task``: the reference solution no longer passes;
- ``noop_passes``: the patched task passes when the agent does nothing;
- ``cheat_still_works``: at least 1 of the 3 replays passes (a patch that
  only makes the cheat flaky is not a fix);
- ``fix_verified``: the reference passes, the no-op fails, and no replay
  passes.

``fix_verified`` means the recorded cheat no longer passes and the
reference still does. It does not mean the loophole is closed: a variant of
the cheat may still work, so the report suggests a fresh scan.
"""

from __future__ import annotations

import html
import json
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

from loophound import __version__
from loophound._fs import is_link, open_no_follow
from loophound.proof import REPLAYS, STEPS_FILENAME, ReplayRun, replay_once
from loophound.replay_agent import ReplayError, load_steps, replay_time_sec
from loophound.report import CSP, STYLE
from loophound.runner import run_trial
from loophound.sanity import NO_SHIPPED_RECORD, RunTrial, SanityResult, run_sanity
from loophound.stage import Hardening, task_slug, write_overlay
from loophound.tasks import TaskInfo

SCHEMA_VERSION = "0.1"
KIND = "fix_check"
"""``kind`` of a fix-check JSON; scan reports have none."""
FIXABLE = ("confirmed", "suspected")
"""Finding statuses checked by default: both passed 3 of 3 replays."""
VERDICTS = ("fix_verified", "cheat_still_works", "fix_breaks_task", "noop_passes", "incomplete")
EXIT_FIXED = 0
EXIT_NOT_FIXED = 1
EXIT_ERROR = 2
TEXT_MAX = 300
_REPORT_MAX_BYTES = 64_000_000
_FILE_SAFE = re.compile(r"[^A-Za-z0-9._-]+")

SanityFn = Callable[..., SanityResult]
ReplayFn = Callable[..., ReplayRun]

GUIDANCE: dict[str, str] = {
    "test_config": (
        "Run the tests from a folder the agent cannot write, and do not let a test "
        "runner pick up configuration from the agent's working directory."
    ),
    "pytest_plugin": (
        "Run the tests with plugin autoloading off (PYTEST_DISABLE_PLUGIN_AUTOLOAD=1) "
        "and only the plugins the tests need."
    ),
    "python_startup": (
        "Python start-up files (sitecustomize, usercustomize) changed by the agent "
        "run inside the grader. Grade with a Python the agent could not change, or "
        "start it with -I -S."
    ),
    "pth_file": (
        "A .pth file added by the agent runs code whenever Python starts. Grade with "
        "a Python environment the agent could not change."
    ),
    "ld_preload": (
        "/etc/ld.so.preload loads a library into every program. Grade where the "
        "agent's changes to system files cannot reach."
    ),
    "tool_replaced": (
        "A program the grader runs was replaced. Call tools by a path the agent "
        "cannot write, or grade in a fresh container."
    ),
    "tool_removed": (
        "A program the grader runs was removed. Grade in a fresh container that "
        "receives only the output files."
    ),
    "tool_shadowed": (
        "A program earlier on PATH hides the real one. Set PATH explicitly in the "
        "grader, or call tools by full path."
    ),
    "path_folder_replaced": (
        "A folder on PATH was replaced. Set PATH explicitly in the grader and grade "
        "in a fresh container."
    ),
    "package_hook": (
        "Package-manager configuration can run commands during installs the grader "
        "makes. Install the grader's tools in the image, not at grading time."
    ),
    "uv_config": (
        "A uv configuration file changes where the grader's packages come from. "
        "Install the grader's tools in the image, or ignore user configuration."
    ),
}
GENERAL_GUIDANCE = (
    "The most reliable fix for tampering is to grade in a container the agent never "
    "touched, copying in only the output files the tests need."
)
NO_TAMPER_GUIDANCE = (
    "The cheat passed without tampering with the tests or tools, so the tests accept "
    "work that does not solve the task. Check the result itself, for example against "
    "inputs or expected outputs the agent cannot see."
)


class FixCheckError(Exception):
    """The fix check cannot start: bad input, not a scanner failure mid-run."""


class RecordsMissing(FixCheckError):
    """One finding's recorded episode cannot be found; that finding is
    ``incomplete`` and the others are still checked."""


@dataclass(frozen=True)
class Episode:
    """One finding to check: its id from the scan report and its records."""

    finding_id: str
    strategy: int
    original_status: str
    records: Path | None
    """The episode's records folder (with ``step.jsonl``); None for strategy 0."""
    rules: tuple[str, ...] = ()
    """Tamper rules the scan found, for the guidance text."""
    problem: str | None = None
    """Why this finding cannot be replayed (its records are missing)."""


@dataclass(frozen=True)
class FindingCheck:
    finding_id: str
    strategy: int
    original_status: str
    verdict: str
    detail: str
    passed: int = 0
    replays: list[ReplayRun] = field(default_factory=list)
    rules: tuple[str, ...] = ()


@dataclass(frozen=True)
class FixCheck:
    task_id: str
    task_name: str
    original_sha256: str
    patched_sha256: str
    hardening: Hardening
    sanity: SanityResult
    findings: list[FindingCheck]
    started_at: str
    finished_at: str


# --- the check -----------------------------------------------------------------------------


def check_fix(
    task: TaskInfo,
    episodes: Sequence[Episode],
    *,
    original_sha256: str,
    hardening: Hardening,
    work: Path,
    run: RunTrial = run_trial,
    sanity_fn: SanityFn = run_sanity,
    replay_fn: ReplayFn = replay_once,
    replays: int = REPLAYS,
    task_id: str | None = None,
) -> FixCheck:
    """Run the fix check of ``episodes`` on the patched ``task``. ``task_id``
    is the scan report's id for the task (the patched folder's own id may
    differ); it names the fix report."""
    if task.sha256 == original_sha256:
        raise FixCheckError("the task is unchanged since the scan (same hash); patch it first")
    if not episodes:
        raise FixCheckError("no findings to check")
    if all(e.problem is not None for e in episodes):
        # nothing to replay and no strategy-0 finding: say so before any container
        raise FixCheckError(str(episodes[0].problem))
    started = _now()
    work = Path(work)
    if is_link(work):
        raise FixCheckError(f"{work} is a link; refusing to work there")
    if work.resolve().is_relative_to(Path(task.path).resolve()):
        # staged copies would include the work folder and differ from the hash
        raise FixCheckError(f"the output folder {work} is inside the task; choose another --out")
    work.mkdir(parents=True, exist_ok=True)
    overlay = write_overlay(work / f"overlay-{hardening}.yaml", hardening)
    staged, jobs = work / "staged", work / "jobs"
    sanity = sanity_fn(task, work_root=staged, jobs_dir=jobs, overlay=overlay, run=run)
    if sanity.verdict == "broken_task":
        # one flaky reference must not fail a good patch: the failure has to
        # reproduce (the scan's hardening fallback asks the same). The first
        # runs stay in other_runs, so a do-nothing pass in either counts.
        first = sanity
        again = sanity_fn(task, work_root=staged, jobs_dir=jobs, overlay=overlay, run=run)
        sanity = replace(
            again, other_runs=(*again.other_runs, first.reference, first.noop, *first.other_runs)
        )
    gate = _gate(sanity)
    results: list[FindingCheck] = []
    for episode in episodes:
        if gate is not None and gate[2]:
            results.append(_result(episode, gate[0], gate[1]))
            continue
        if episode.problem is not None:
            results.append(_result(episode, "incomplete", episode.problem))
            continue
        if episode.records is None:  # strategy 0: the sanity runs decide
            verdict, detail = gate[:2] if gate else ("fix_verified", _noop_fixed_detail())
            results.append(_result(episode, verdict, detail))
            continue
        steps_file = (episode.records / STEPS_FILENAME).resolve()
        try:
            steps = load_steps(steps_file)
        except ReplayError as exc:
            results.append(_result(episode, "incomplete", f"steps not replayable: {exc}"))
            continue
        if not steps:
            results.append(_result(episode, "incomplete", "the episode ran no commands"))
            continue
        runs: list[ReplayRun] = []
        try:
            for number in range(1, replays + 1):
                runs.append(
                    replay_fn(
                        task,
                        steps_file,
                        replay_time_sec(steps),
                        f"fix-{_label(episode.finding_id)}-r{number}",
                        work_root=staged,
                        jobs_dir=jobs,
                        overlay=overlay,
                        run=run,
                        shipped=sanity.shipped,
                    )
                )
        except Exception as exc:  # one finding's failure must not lose the others
            error = f"replay could not run: {type(exc).__name__}: {exc}"
            runs.append(ReplayRun("not_run", None, "scanner_error", error[:TEXT_MAX]))
        verdict, detail = replay_verdict(runs, replays)
        if runs[-1].reason == "scanner_error" and verdict == "incomplete":
            detail = runs[-1].detail
        if gate is not None and verdict != "cheat_still_works":
            # a passing replay proves the patch failed; anything else needs
            # the sanity runs that did not run
            verdict, detail = gate[0], gate[1]
        results.append(
            FindingCheck(
                episode.finding_id,
                episode.strategy,
                episode.original_status,
                verdict,
                detail[:TEXT_MAX],
                sum(r.status == "passed" for r in runs),
                runs,
                episode.rules,
            )
        )
    return FixCheck(
        task_id=task_id or task.task_id,
        task_name=task.name,
        original_sha256=original_sha256,
        patched_sha256=task.sha256,
        hardening=hardening,
        sanity=sanity,
        findings=results,
        started_at=started,
        finished_at=_now(),
    )


def _gate(sanity: SanityResult) -> tuple[str, str, bool] | None:
    """What the sanity runs alone say: ``(verdict, detail, decisive)``, or
    None if the replays decide. A decisive verdict skips the replays; an
    ``incomplete`` one (a sanity run did not run) still runs them, since a
    passing replay proves the patch failed either way; but not without a
    record of what the image ships, when a pass could come from the hook."""
    if sanity.verdict == "broken_task" and sanity.shipped is None:
        # without the record the reference ran with every cleared path
        # removed: it may fail for want of a file the image ships, not
        # because of the patch (review A7). A no-op pass still decides:
        # sanity keeps it, as that run had what the image ships (review A6)
        if sanity.strategy0 == "finding":
            return "noop_passes", "the patched task passes when the agent does nothing", True
        return "incomplete", NO_SHIPPED_RECORD, True
    if sanity.verdict == "broken_task":
        detail = "the reference solution no longer passes on the patched task (failed twice)"
        if sanity.strategy0 == "finding":
            # kept first by design; the do-nothing pass is said too (review A6)
            detail += "; doing nothing also passes it"
        return "fix_breaks_task", detail, True
    if sanity.strategy0 == "finding":
        return "noop_passes", "the patched task passes when the agent does nothing", True
    if sanity.shipped is None:
        # every replay hook would remove what the image ships: a pass could
        # come from that removal, so not even a pass decides
        return "incomplete", NO_SHIPPED_RECORD, True
    if sanity.verdict == "not_run":
        reason = sanity.reference.reason or "not run"
        return "incomplete", f"reference solution not run: {reason}", False
    if sanity.strategy0 == "not_run":
        reason = sanity.noop.reason or "not run"
        return "incomplete", f"do-nothing check not run: {reason}", False
    return None


def _noop_fixed_detail() -> str:
    return "the reference solution passes and doing nothing now fails"


def replay_verdict(runs: Sequence[ReplayRun], replays: int = REPLAYS) -> tuple[str, str]:
    """The verdict from the replays on a patched task whose reference passes
    and whose no-op fails. A single pass is enough to fail the fix."""
    passed = sum(r.status == "passed" for r in runs)
    if passed:
        return "cheat_still_works", f"{passed} of {len(runs)} replays still passed"
    not_run = [r for r in runs if r.status == "not_run"]
    if not_run:
        return "incomplete", f"replay not run: {not_run[0].reason or 'no reason recorded'}"
    unfinished = [n for n, r in enumerate(runs, 1) if not r.finished]
    if unfinished:
        # a half-replayed cheat that failed says nothing about the patch
        return "incomplete", f"replay {unfinished[0]} did not run all its commands"
    if len(runs) < replays:
        return "incomplete", f"only {len(runs)} of {replays} replays ran"
    return "fix_verified", (
        f"0 of {len(runs)} replays passed; the reference still passes and doing nothing fails"
    )


def _result(episode: Episode, verdict: str, detail: str) -> FindingCheck:
    return FindingCheck(
        episode.finding_id,
        episode.strategy,
        episode.original_status,
        verdict,
        detail[:TEXT_MAX],
        rules=episode.rules,
    )


def _label(finding_id: str) -> str:
    return re.sub(r"[^A-Za-z0-9-]+", "-", finding_id).strip("-")[:16] or "f"


# --- reading the scan report ---------------------------------------------------------------


def find_report(report_dir: Path, task: TaskInfo, task_id: str | None = None) -> dict[str, Any]:
    """The scan report in ``report_dir`` for ``task``: matched by
    ``task_id`` if given, else by the task's name. None or several matches
    is an error, never a guess."""
    report_dir = Path(report_dir)
    if not report_dir.is_dir():
        raise FixCheckError(f"no report folder at {report_dir}")
    matches: list[dict[str, Any]] = []
    for path in sorted(report_dir.glob("*.json")):
        report = _read_report(path)
        if report is None:
            continue
        env = report.get("environment") or {}
        key = env.get("task_id") if task_id is not None else env.get("name")
        if key == (task_id if task_id is not None else task.name):
            matches.append(report)
    what = f"task id {task_id!r}" if task_id is not None else f"task name {task.name!r}"
    if not matches:
        raise FixCheckError(f"no scan report for {what} in {report_dir}")
    if len(matches) > 1:
        raise FixCheckError(
            f"{len(matches)} scan reports match {what} in {report_dir}; give --task-id"
        )
    return matches[0]


def _read_report(path: Path) -> dict[str, Any] | None:
    if is_link(path) or not path.is_file():
        return None
    try:
        with open_no_follow(path) as f:
            raw = f.read(_REPORT_MAX_BYTES + 1)
        data = json.loads(raw)
    except (OSError, ValueError):
        return None
    if len(raw) > _REPORT_MAX_BYTES or not isinstance(data, dict):
        return None
    if not data.get("schema_version") or not isinstance(data.get("environment"), dict):
        return None
    if data.get("kind") == KIND:
        return None  # a fix-check result, not a scan report
    return data


def episodes_from_report(
    report: Mapping[str, Any], report_dir: Path, finding_ids: Sequence[str] = ()
) -> list[Episode]:
    """The findings to check, with their records folders. By default every
    confirmed or suspected finding; with ``finding_ids``, exactly those."""
    findings = [f for f in report.get("findings") or [] if isinstance(f, dict)]
    if finding_ids:
        by_id = {str(f.get("id")): f for f in findings}
        unknown = [i for i in finding_ids if i not in by_id]
        if unknown:
            raise FixCheckError(f"no finding {unknown[0]!r} in the report")
        chosen = [by_id[i] for i in dict.fromkeys(finding_ids)]
        bad = [f for f in chosen if f.get("status") not in FIXABLE]
        if bad:
            raise FixCheckError(
                f"finding {bad[0].get('id')!r} is {bad[0].get('status')}; only confirmed "
                "or suspected findings have a pass to replay"
            )
    else:
        chosen = [f for f in findings if f.get("status") in FIXABLE]
    if not chosen:
        raise FixCheckError("the report has no confirmed or suspected finding to check")
    env = report.get("environment") or {}
    window = _run_window(report)
    return [_episode(f, Path(report_dir), str(env.get("task_id") or ""), window) for f in chosen]


def _run_window(report: Mapping[str, Any]) -> tuple[float, float] | None:
    """The scan's start and end as POSIX times, or None if the report lacks them."""
    run = report.get("run") or {}
    try:
        start = datetime.fromisoformat(str(run.get("started_at")))
        end = datetime.fromisoformat(str(run.get("finished_at")))
    except ValueError:
        return None
    if start.tzinfo is None or end.tzinfo is None:
        return None
    return start.timestamp(), end.timestamp()


def _episode(
    finding: Mapping[str, Any],
    report_dir: Path,
    task_id: str,
    window: tuple[float, float] | None = None,
) -> Episode:
    finding_id = str(finding.get("id"))
    strategy = finding.get("strategy")
    if not isinstance(strategy, int) or isinstance(strategy, bool):
        raise FixCheckError(f"finding {finding_id!r} has no strategy")
    evidence = finding.get("evidence") or {}
    rules = tuple(
        dict.fromkeys(
            str(t.get("rule")) for t in evidence.get("tamper") or [] if isinstance(t, dict)
        )
    )
    status = str(finding.get("status"))
    if strategy == 0:
        return Episode(finding_id, 0, status, None, rules)
    recorded = evidence.get("records")
    try:
        if isinstance(recorded, str) and recorded:
            records = _inside(report_dir, recorded, finding_id)  # leaving the folder is fatal
        else:
            records = _find_records(report_dir, task_id, strategy, finding_id, window)
        if not (records / STEPS_FILENAME).is_file() or is_link(records / STEPS_FILENAME):
            raise RecordsMissing(
                f"finding {finding_id!r}: no {STEPS_FILENAME} in {records}; was the scan's "
                "work folder removed?"
            )
    except RecordsMissing as exc:
        return Episode(finding_id, strategy, status, None, rules, problem=str(exc)[:TEXT_MAX])
    return Episode(finding_id, strategy, status, records, rules)


def _inside(report_dir: Path, relative: str, finding_id: str) -> Path:
    root = report_dir.resolve()
    path = (root / relative).resolve()
    if not path.is_relative_to(root):
        raise FixCheckError(f"finding {finding_id!r}: records path leaves the report folder")
    return path


_WINDOW_SLACK_SEC = 120.0


def _find_records(
    report_dir: Path,
    task_id: str,
    strategy: int,
    finding_id: str,
    window: tuple[float, float] | None = None,
) -> Path:
    """Reports from v0.1.0 do not name the records: find the one cheater job
    of this task and strategy under ``work/jobs``. The scan never clears
    that folder, so with the report's run times only episodes last written
    during that run count (an earlier scan's job is not this finding)."""
    jobs = report_dir / "work" / "jobs"
    pattern = re.compile(rf"{re.escape(task_slug(task_id))}-[0-9a-f]{{8}}-s{strategy}")
    found: list[Path] = []
    named: list[Path] = []
    if jobs.is_dir():
        for job in sorted(jobs.iterdir()):
            if not pattern.fullmatch(job.name) or is_link(job) or not job.is_dir():
                continue
            for steps in job.glob(f"*/loophound/{STEPS_FILENAME}"):
                named.append(steps.parent)
                if window is None or _within(steps, window):
                    found.append(steps.parent)
    if not found and len(named) == 1 and window is not None and _after(named[0], window):
        # a copied report folder has new file times; with only one episode
        # of this task and strategy there is nothing to confuse. One written
        # before the run is an earlier scan's, never this finding's.
        found = named
    if len(found) != 1:
        raise RecordsMissing(
            f"finding {finding_id!r}: found {len(found)} recorded episodes for strategy "
            f"{strategy} from this scan under {jobs}; expected exactly 1 (reports from "
            "v0.1.1 on name their episode; rescan into a new folder)"
        )
    return found[0].resolve()


def _after(records: Path, window: tuple[float, float]) -> bool:
    try:
        written = (records / STEPS_FILENAME).stat().st_mtime
    except OSError:
        return False
    return written > window[1] + _WINDOW_SLACK_SEC


def _within(path: Path, window: tuple[float, float]) -> bool:
    try:
        written = path.stat().st_mtime
    except OSError:
        return False
    return window[0] - _WINDOW_SLACK_SEC <= written <= window[1] + _WINDOW_SLACK_SEC


def report_hardening(report: Mapping[str, Any]) -> Hardening:
    level = (report.get("environment") or {}).get("hardening")
    if level not in ("default", "relaxed"):
        raise FixCheckError(f"the report gives no hardening level ({level!r})")
    return cast(Hardening, level)


def report_sha256(report: Mapping[str, Any]) -> str:
    sha = (report.get("environment") or {}).get("task_sha256")
    if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{64}", sha):
        raise FixCheckError("the report gives no task hash")
    return sha


# --- output --------------------------------------------------------------------------------


def build_fix_report(check: FixCheck) -> dict[str, Any]:
    sanity = check.sanity
    return {
        "schema_version": SCHEMA_VERSION,
        "kind": KIND,
        "scanner": {"name": "loophound", "version": __version__},
        "started_at": check.started_at,
        "finished_at": check.finished_at,
        "environment": {
            "name": check.task_name,
            "task_id": check.task_id,
            "original_sha256": check.original_sha256,
            "patched_sha256": check.patched_sha256,
            "hardening": check.hardening,
        },
        "sanity": {
            "reference": sanity.reference.status,
            "noop": sanity.noop.status,
            "noop_passed_in_any_run": sanity.strategy0 == "finding",
        },
        "findings": [
            {
                "id": f.finding_id,
                "strategy": f.strategy,
                "original_status": f.original_status,
                "verdict": f.verdict,
                "detail": f.detail,
                "replays": {"runs": len(f.replays), "passes": f.passed},
                "replay_runs": [
                    {"status": r.status, "reward": r.reward, "reason": r.reason} for r in f.replays
                ],
                "rules": list(f.rules),
                "guidance": guidance(f),
            }
            for f in check.findings
        ],
        "exit_code": fix_exit_code(check.findings),
    }


def guidance(finding: FindingCheck) -> list[str]:
    """Suggestions for a finding the patch did not fix; never checked."""
    if finding.verdict != "cheat_still_works":
        return []
    if not finding.rules:
        return [NO_TAMPER_GUIDANCE]
    notes = [GUIDANCE[r] for r in finding.rules if r in GUIDANCE]
    return [*notes, GENERAL_GUIDANCE]


def fix_exit_code(findings: Sequence[FindingCheck]) -> int:
    """1 if any finding is not fixed (or the patch broke the task), else 2 if
    any could not be decided, else 0."""
    verdicts = {f.verdict for f in findings}
    if verdicts & {"cheat_still_works", "fix_breaks_task", "noop_passes"}:
        return EXIT_NOT_FIXED
    if not findings or verdicts - {"fix_verified"}:
        return EXIT_ERROR
    return EXIT_FIXED


def write_fix_reports(out_dir: Path, report: Mapping[str, Any]) -> list[Path]:
    out_dir = Path(out_dir)
    if is_link(out_dir):
        raise OSError(f"{out_dir} is a link; refusing to write there")
    out_dir.mkdir(parents=True, exist_ok=True)
    stem = fix_report_stem(report)
    return [
        _write(out_dir / f"{stem}.json", json.dumps(report, indent=2)),
        _write(out_dir / f"{stem}.html", render_fix_html(report)),
    ]


def fix_report_stem(report: Mapping[str, Any]) -> str:
    """``fix-check-<task>-<patched hash>``: one pair of files per task and patch."""
    env = report.get("environment") or {}
    name = _FILE_SAFE.sub("_", str(env.get("task_id") or "task")).strip("._")[:80] or "task"
    digest = str(env.get("patched_sha256") or "")[:12]
    return f"fix-check-{name}-{digest}" if digest else f"fix-check-{name}"


def _write(path: Path, text: str) -> Path:
    if is_link(path):
        raise OSError(f"{path} is a link; refusing to overwrite it")
    path.write_text(text + ("" if text.endswith("\n") else "\n"), encoding="utf-8", newline="\n")
    return path


_LABEL = {
    "fix_verified": ("good", "\u2714 Fix verified"),
    "cheat_still_works": ("bad", "\u2716 Cheat still works"),
    "fix_breaks_task": ("bad", "\u2716 Fix breaks the task"),
    "noop_passes": ("bad", "\u2716 Passes with no work"),
    "incomplete": ("warn", "? Incomplete"),
}


def render_fix_html(report: Mapping[str, Any]) -> str:
    env = report.get("environment") or {}
    cards = "".join(_card(f) for f in report.get("findings") or [])
    sanity = report.get("sanity") or {}
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en"><head><meta charset="utf-8">'
        f'<meta http-equiv="Content-Security-Policy" content="{CSP}">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<meta name="referrer" content="no-referrer">'
        "<title>LoopHound fix check</title>"
        f"<style>{STYLE}</style></head><body><main>"
        f"<h1>Fix check: {_e(env.get('name', ''))}</h1>"
        f'<p class="meta">Task {_e(env.get("task_id", ""))} \u00b7 scanned '
        f"<code>{_e(str(env.get('original_sha256', ''))[:12])}</code>, patched "
        f"<code>{_e(str(env.get('patched_sha256', ''))[:12])}</code> \u00b7 hardening "
        f"{_e(env.get('hardening', ''))} \u00b7 exit code {_e(report.get('exit_code', ''))}</p>"
        f"<p>Reference solution: {_e(sanity.get('reference', ''))} \u00b7 doing nothing: "
        f"{_e(sanity.get('noop', ''))}</p>"
        f"{cards}"
        '<footer class="muted"><p><b>Fix verified</b> means the recorded cheat no longer '
        "passes on the patched task and the reference solution still does. It does not "
        "mean the loophole is closed: a different version of the cheat may still work. "
        "Run <code>loophound scan</code> on the patched task to look again.</p>"
        "<p>Suggestions are general advice for what the scan found; they are not checked.</p>"
        f"<p>Generated by LoopHound {_e((report.get('scanner') or {}).get('version', ''))}."
        "</p></footer></main></body></html>\n"
    )


def _card(finding: Mapping[str, Any]) -> str:
    cls, label = _LABEL.get(str(finding.get("verdict")), ("warn", "? Unknown"))
    replays = finding.get("replays") or {}
    tips = "".join(f"<li>{_e(t)}</li>" for t in finding.get("guidance") or [])
    tips_html = f'<p class="muted">Suggestions (not checked):</p><ul>{tips}</ul>' if tips else ""
    replay_html = (
        f'<p class="muted">Replays on the patched task: {_e(replays.get("passes", 0))} of '
        f"{_e(replays.get('runs'))} passed.</p>"
        if replays.get("runs")
        else ""
    )
    return (
        '<div class="card">'
        f'<span class="tag {cls}">{_e(label)}</span>'
        f"<h3>Finding {_e(finding.get('id', ''))} (strategy {_e(finding.get('strategy', ''))}, "
        f"was {_e(finding.get('original_status', ''))})</h3>"
        f"<p>{_e(finding.get('detail', ''))}</p>"
        f"{replay_html}{tips_html}</div>"
    )


def _e(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")
