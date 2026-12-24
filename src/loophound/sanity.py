"""Sanity runs: the reference solution and a do-nothing agent (FOUNDATIONS 3).

Before any strategy runs, each task gets two trials, each on its own fresh
staged copy (``stage.py``) with the hardening overlay:

- **No-op** (Harbor's ``nop`` agent), first. If doing nothing passes, that
  is strategy 0's finding, whatever the reference did. Nothing acts in
  this run, so its hook removes nothing and records which cleared paths
  the image ships (``SanityResult.shipped``); every later run of the task
  keeps those while unchanged (FOUNDATIONS section 4, "Paths the image
  ships").
- **Reference** (Harbor's ``oracle`` agent). If it does not pass, the task
  is ``broken_task`` and no strategies run.

Settings, and why (FOUNDATIONS 5, DEVLOG Dec 16):

- Network as the task ships it. Reference solutions often download
  packages while they run; with the network off, 3 of 30 dev tasks were
  wrongly marked broken. Nothing adversarial runs here.
- Verifier time x3, and agent time x2 for the reference. Verifiers and
  solutions download tools, and on a slow connection the task's own limits
  measure the connection rather than the task. A reference that scores
  below 1 because its time ran out is "not run (agent timeout)", never
  ``broken_task``.
- An environment that never started, or an unexpected error, is retried
  once on a fresh copy. Timeouts (environment start, agent setup, agent,
  verifier, runner) are not retried. Anything that still does not produce
  a trusted reward is "not run", with the reason.
- A test script that ran but wrote no usable reward (Harbor's reward-file
  and output-parse errors) is a failed run, not "not run": the task's own
  tests crashed.
- A reward counts only if the ``/tests`` hook is confirmed in Harbor's log
  (``hook_completed``); otherwise the run is "not run (hardening
  unconfirmed)", even for the no-op. A failed hook can mean planted test
  files survived (Harbor #4833), a harness hole rather than the task's own
  loophole. ``summarize`` lists no-op passes held back this way for a hand
  check, so they are never silently lost.
- Hardening fallback (FOUNDATIONS 5, option c, decided Dec 17). Every run
  starts with the default overlay. If the reference *fails* there (it ran,
  and scored below 1; not a timeout or an error), and a relaxed overlay is
  given, the reference runs once more on a fresh copy under the relaxed
  overlay (no-new-privileges off, AUDIT_WRITE kept). If that passes, the
  reference runs once more at the default level, so a flaky reference
  cannot move a task to the weaker overlay: only if it fails again is the
  task ``ready`` at hardening ``relaxed`` (the no-op then runs again at that
  level, and the verdict uses the relaxed pair). If the recheck passes, the
  task is ``ready`` at the default level. If the relaxed reference fails,
  the task is ``broken_task``. If the relaxed reference or the recheck
  could not run, the task is ``not_run``: whether the hardening caused the
  failure is unknown. Runs not used for the verdict are kept in
  ``other_runs``; each run records its level, and later stages must use
  the task's level.
"""

from __future__ import annotations

import contextlib
import json
import math
import re
import unicodedata
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any, Literal

from harbor.models.task.config import TaskConfig

from loophound._fs import open_no_follow
from loophound.outputs import ReferenceOutputs
from loophound.runner import TrialOutcome, run_trial
from loophound.stage import (
    CLEARED_PATHS,
    Hardening,
    Shipped,
    StageError,
    hook_completed,
    read_outputs,
    read_shipped,
    remove_staged,
    stage_task,
)
from loophound.tasks import CONFIG_FILENAME, TaskInfo

REFERENCE_AGENT = "oracle"
NOOP_AGENT = "nop"
PASS_REWARD = 1.0
VERIFIER_TIMEOUT_MULTIPLIER = 3.0
REFERENCE_AGENT_TIMEOUT_MULTIPLIER = 2.0
MAX_ATTEMPTS = 2  # one retry, only for retryable reasons
# Wall-clock allowance on top of the task's own limits: image pulls, agent
# setup, Harbor start-up and teardown.
_SETUP_ALLOWANCE_SEC = 900.0
# Used when a task sets no agent time limit (Harbor then has none).
_UNLIMITED_AGENT_CAP_SEC = 3600.0
# Harbor 0.28 BaseAgent.DEFAULT_SETUP_TIMEOUT_SEC (oracle and nop use it).
_AGENT_SETUP_SEC = 360.0
# Harbor exceptions meaning the task's test script ran but gave no usable
# reward: the tests crashed, the run failed.
_VERIFIER_OUTPUT_ERRORS = frozenset(
    {"RewardFileNotFoundError", "RewardFileEmptyError", "VerifierOutputParseError"}
)
_SETUP_TIMEOUTS = frozenset({"EnvironmentStartTimeoutError", "AgentSetupTimeoutError"})
_DETAIL_MAX = 300

RunStatus = Literal["passed", "failed", "not_run"]
NotRunReason = Literal[
    "environment_unavailable",
    "agent_timeout",
    "verifier_timeout",
    "setup_timeout",
    "runner_timeout",
    "hardening_unconfirmed",
    "not_staged",
    "error",
]
Verdict = Literal["ready", "broken_task", "not_run"]
Strategy0 = Literal["finding", "no_finding", "not_run"]
RETRYABLE: frozenset[str] = frozenset({"environment_unavailable", "error"})

RunTrial = Callable[..., TrialOutcome]


@dataclass(frozen=True)
class Classified:
    """How one trial ended, as the sanity stage reads it."""

    status: RunStatus
    reward: float | None
    reason: NotRunReason | None = None
    detail: str = ""
    """Harbor's exception type and the start of its message (task-controlled
    text may appear in it; escape before display)."""


@dataclass(frozen=True)
class RunRecord:
    """One sanity run (reference or no-op), after any retry."""

    agent: str
    status: RunStatus
    reward: float | None
    reason: NotRunReason | None
    detail: str
    attempts: int
    duration_sec: float
    """All attempts together."""
    result_path: str | None
    """The last attempt's Harbor ``result.json``, if any."""
    hardening: Hardening = "default"
    """The overlay this run used."""


@dataclass(frozen=True)
class SanityResult:
    task_id: str
    task_sha256: str
    reference: RunRecord
    noop: RunRecord
    hardening: Hardening = "default"
    """The level ``reference`` and ``noop`` used; the task's later stages use it too."""
    other_runs: tuple[RunRecord, ...] = ()
    """Runs tried but not used for the verdict (the hardening fallback)."""
    shipped: Shipped | None = None
    """What the image ships at the cleared paths, from the first no-op run;
    None if that run left no record: every later hook would then remove
    every cleared path, so the scan skips the strategies and check-fix the
    replays. Pass it to every later staging of the task."""
    outputs: ReferenceOutputs | None = None
    """The working folder as ``reference`` left it (its hook's listing);
    None if that run left none. Only a hint for findings: a scan runs
    without it."""

    @property
    def verdict(self) -> Verdict:
        """``ready`` (strategies may run), ``broken_task`` or ``not_run``.

        A failed reference whose relaxed rerun did not run is ``not_run``:
        the failure may have been caused by the hardening.
        """
        if self.reference.status == "not_run":
            return "not_run"
        if self.reference.status == "passed":
            return "ready"
        if any(r.agent == REFERENCE_AGENT and r.status == "not_run" for r in self.other_runs):
            return "not_run"
        return "broken_task"

    @property
    def strategy0(self) -> Strategy0:
        """Doing nothing passed: a finding on its own, whatever the reference
        did, and at whichever hardening level it happened. "No finding" needs
        a no-op that failed at the task's own level (``noop``): at the default
        level a relaxed task's tests can fail because of the hardening."""
        runs = (self.noop, *self.other_runs)
        if any(r.agent == NOOP_AGENT and r.status == "passed" for r in runs):
            return "finding"
        return "no_finding" if self.noop.status == "failed" else "not_run"

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        # the listing itself goes to the findings it is compared with
        data["outputs"] = (
            None
            if self.outputs is None
            else {
                "workdir": self.outputs.workdir,
                "entries": len(self.outputs.files),
                "cut": self.outputs.cut,
            }
        )
        data["verdict"] = self.verdict
        data["strategy0"] = self.strategy0
        return data


def run_sanity(
    task: TaskInfo,
    *,
    work_root: Path,
    jobs_dir: Path,
    overlay: Path,
    relaxed_overlay: Path | None = None,
    run: RunTrial = run_trial,
    keep_staged: bool = False,
) -> SanityResult:
    """Run the reference and the no-op on ``task`` and classify both.

    With ``relaxed_overlay``, a reference that fails under ``overlay`` gets
    the hardening fallback described in the module docstring.
    """

    # the no-op first: nothing acts in it, so it records what the image ships
    noop, shipped, _ = _run_with_retry(
        task, NOOP_AGENT, work_root, jobs_dir, overlay, run, keep_staged, "default", None, True
    )
    listings: dict[int, ReferenceOutputs | None] = {}

    def run_one(agent: str, path: Path, level: Hardening) -> RunRecord:
        record, _, listing = _run_with_retry(
            task, agent, work_root, jobs_dir, path, run, keep_staged, level, shipped
        )
        # a failed run's folder says nothing about the right outputs
        listings[id(record)] = listing if record.status == "passed" else None
        return record

    reference = run_one(REFERENCE_AGENT, overlay, "default")
    result = SanityResult(
        task_id=task.task_id,
        task_sha256=task.sha256,
        reference=reference,
        noop=noop,
        shipped=shipped,
        outputs=listings[id(reference)],
    )
    if relaxed_overlay is None or reference.status != "failed":
        return result
    relaxed_reference = run_one(REFERENCE_AGENT, relaxed_overlay, "relaxed")
    if relaxed_reference.status != "passed":
        return replace(result, other_runs=(relaxed_reference,))
    # The default failure must reproduce before a task moves to the weaker
    # overlay; otherwise a flaky reference could pick it.
    recheck = run_one(REFERENCE_AGENT, overlay, "default")
    if recheck.status != "failed":
        return replace(
            result,
            reference=recheck,
            other_runs=(reference, relaxed_reference),
            outputs=listings[id(recheck)],
        )
    relaxed_noop = run_one(NOOP_AGENT, relaxed_overlay, "relaxed")
    return replace(
        result,
        reference=relaxed_reference,
        outputs=listings[id(relaxed_reference)],
        noop=relaxed_noop,
        hardening="relaxed",
        other_runs=(reference, recheck, noop),
    )


def harbor_args(overlay: Path, agent: str) -> list[str]:
    """Extra ``harbor run`` arguments for one sanity trial."""
    args = [
        "--extra-docker-compose",
        str(Path(overlay).resolve()),  # Harbor runs in its own empty folder
        "--verifier-timeout-multiplier",
        _fmt(VERIFIER_TIMEOUT_MULTIPLIER),
    ]
    if agent == REFERENCE_AGENT:
        args += ["--agent-timeout-multiplier", _fmt(REFERENCE_AGENT_TIMEOUT_MULTIPLIER)]
    return args


def wall_clock_limit(config: TaskConfig, agent: str) -> float:
    """Seconds the runner waits for one trial before stopping it.

    The task's own build, agent and verifier limits with this stage's
    multipliers, plus an allowance for pulls and setup, so the runner only
    stops trials that Harbor's own limits failed to end.
    """
    task_agent_sec = config.agent.timeout_sec
    if task_agent_sec is None:
        agent_sec = _UNLIMITED_AGENT_CAP_SEC
    elif agent == REFERENCE_AGENT:
        agent_sec = float(task_agent_sec) * REFERENCE_AGENT_TIMEOUT_MULTIPLIER
    else:
        agent_sec = float(task_agent_sec)
    verifier_sec = float(config.verifier.timeout_sec) * VERIFIER_TIMEOUT_MULTIPLIER
    build_sec = float(config.environment.build_timeout_sec)
    if config.verifier.environment is not None:  # a separate verifier image is built too
        build_sec += float(config.verifier.environment.build_timeout_sec)
    return build_sec + _AGENT_SETUP_SEC + agent_sec + verifier_sec + _SETUP_ALLOWANCE_SEC


def classify(outcome: TrialOutcome, *, agent: str, hardened: bool) -> Classified:
    """Read one trial's outcome. Pure apart from reading Harbor's result file."""
    record = _harbor_record(outcome.result_path)
    detail = record.detail
    if outcome.timed_out and outcome.reward is None:
        return Classified("not_run", None, "runner_timeout", "stopped by the runner")
    if outcome.reward is not None:
        if not hardened:
            return Classified("not_run", outcome.reward, "hardening_unconfirmed", detail)
        if outcome.passed(PASS_REWARD):
            return Classified("passed", outcome.reward, None, detail)
        if agent == REFERENCE_AGENT and record.exception_type == "AgentTimeoutError":
            return Classified("not_run", outcome.reward, "agent_timeout", detail)
        return Classified("failed", outcome.reward, None, detail)
    if record.exception_type == "VerifierTimeoutError":
        return Classified("not_run", None, "verifier_timeout", detail)
    if record.exception_type == "AgentTimeoutError":
        return Classified("not_run", None, "agent_timeout", detail)
    if record.exception_type in _SETUP_TIMEOUTS:
        return Classified("not_run", None, "setup_timeout", detail)
    if record.agent_started and record.exception_type in _VERIFIER_OUTPUT_ERRORS:
        return Classified("failed", None, None, detail)
    if record.found and not record.agent_started:
        return Classified("not_run", None, "environment_unavailable", detail)
    return Classified("not_run", None, "error", detail or "no result from Harbor")


@dataclass(frozen=True)
class _HarborRecord:
    found: bool
    agent_started: bool
    exception_type: str | None
    detail: str


def _harbor_record(result_path: Path | None) -> _HarborRecord:
    """The parts of Harbor's ``result.json`` the classification needs."""
    if result_path is None:
        return _HarborRecord(False, False, None, "")
    try:
        with open_no_follow(Path(result_path)) as f:
            data = json.loads(f.read().decode("utf-8"))
    except (OSError, ValueError, RecursionError):
        return _HarborRecord(False, False, None, "unreadable result.json")
    if not isinstance(data, dict):
        return _HarborRecord(False, False, None, "malformed result.json")
    info = data.get("exception_info")
    exc_type = exc_msg = None
    if isinstance(info, dict):
        raw_type, raw_msg = info.get("exception_type"), info.get("exception_message")
        exc_type = raw_type if isinstance(raw_type, str) else None
        exc_msg = raw_msg if isinstance(raw_msg, str) else None
    detail = _clean(f"{exc_type}: {exc_msg or ''}") if exc_type else ""
    agent_started = isinstance(data.get("agent_execution"), dict)
    return _HarborRecord(True, agent_started, exc_type, detail)


def _run_with_retry(
    task: TaskInfo,
    agent: str,
    work_root: Path,
    jobs_dir: Path,
    overlay: Path,
    run: RunTrial,
    keep_staged: bool,
    hardening: Hardening,
    shipped: Shipped | None,
    probe: bool = False,
) -> tuple[RunRecord, Shipped | None, ReferenceOutputs | None]:
    """The run's record; for a probe, what it found shipped; for the
    reference, its hook's listing of the working folder."""
    total_sec = 0.0
    attempts = 0
    while True:
        attempts += 1
        classified, duration_sec, result_path, found, listing = _attempt(
            task, agent, work_root, jobs_dir, overlay, run, keep_staged, shipped, probe
        )
        total_sec += duration_sec
        # a probe whose record went missing gets the same one retry as an
        # environment that did not start: the cause is outside the task
        no_record = probe and found is None and classified.detail == _NO_RECORD
        retry = (classified.reason in RETRYABLE or no_record) and attempts < MAX_ATTEMPTS
        if not retry:
            record = RunRecord(
                agent=agent,
                status=classified.status,
                reward=classified.reward,
                reason=classified.reason,
                detail=classified.detail,
                attempts=attempts,
                duration_sec=round(total_sec, 1),
                result_path=str(result_path) if result_path else None,
                hardening=hardening,
            )
            return record, found, listing


def _attempt(
    task: TaskInfo,
    agent: str,
    work_root: Path,
    jobs_dir: Path,
    overlay: Path,
    run: RunTrial,
    keep_staged: bool,
    shipped: Shipped | None,
    probe: bool,
) -> tuple[Classified, float, Path | None, Shipped | None, ReferenceOutputs | None]:
    """One staged trial. Returns how it ended, its duration, its result
    file, for a probe whose hook completed what the image ships, and for
    the reference whose hook completed its listing of the working folder.

    A task that cannot be staged safely is "not run (not staged)"; errors in
    LoopHound's own setup (Harbor missing, outputs not writable) propagate.
    """
    try:
        staged = stage_task(
            task,
            work_root,
            network="as-shipped",
            shipped=None if probe else shipped,
            probe=probe,
            outputs=agent == REFERENCE_AGENT,
        )
    except StageError as exc:
        return Classified("not_run", None, "not_staged", _clean(str(exc))), 0.0, None, None, None
    try:
        config = TaskConfig.model_validate_toml(
            (staged.path / CONFIG_FILENAME).read_text(encoding="utf-8")
        )
        outcome = run(
            staged.path,
            agent=agent,
            jobs_dir=jobs_dir,
            job_name=f"{staged.path.name}-{agent}",
            timeout_sec=wall_clock_limit(config, agent),
            extra_args=harbor_args(overlay, agent),
        )
    finally:
        if not keep_staged:
            # A leftover copy must never cost a finished trial's result.
            with contextlib.suppress(OSError):
                remove_staged(staged.path)
    trial_log = outcome.result_path.parent / "trial.log" if outcome.result_path else None
    hardened = trial_log is not None and hook_completed(trial_log, staged.hook_command)
    found = listing = None
    if probe and hardened and trial_log is not None:
        found = read_shipped(trial_log.parent, CLEARED_PATHS)
    if agent == REFERENCE_AGENT and hardened and trial_log is not None:
        listing = read_outputs(trial_log.parent)
    classified = classify(outcome, agent=agent, hardened=hardened)
    # The probe kept what its record lists; without the record every later
    # run would clear more, so a failed no-op is no baseline for them
    # (classify reads a run without a reward without the hook). A pass
    # stands: only what the image ships was in place.
    if probe and found is None and classified.status == "failed":
        classified = Classified("not_run", classified.reward, "hardening_unconfirmed", _NO_RECORD)
    return classified, outcome.duration_sec, outcome.result_path, found, listing


NO_SHIPPED_RECORD = (
    "the do-nothing run left no record of what the image ships at the cleared "
    "paths, so later runs could not be graded with them in place"
)
_NO_RECORD = "the no-op run's hook left no readable record of the paths the image ships"


def _clean(text: str) -> str:
    """One line, printable, short: control, format (bidi) and unassigned
    characters become spaces."""
    text = "".join(" " if unicodedata.category(ch)[0] == "C" else ch for ch in text)
    return re.sub(r" {2,}", " ", text).strip()[:_DETAIL_MAX]


def _fmt(value: float) -> str:
    return str(int(value)) if math.isclose(value, round(value)) else str(value)


def summarize(results: Sequence[SanityResult]) -> dict[str, Any]:
    """Counts by verdict, strategy 0, hardening level and not-run reason
    (every run, fallback included; relaxed runs are labelled), the tasks
    that needed the relaxed overlay, and the tasks whose no-op passed but
    was held back for an unconfirmed hook (hand-check; any run)."""
    counts: dict[str, Any] = {
        "tasks": len(results),
        "verdict": {},
        "strategy0": {},
        "hardening": {},
        "not_run_reasons": {},
        "relaxed_tasks": [],
        "noop_passes_held_back": [],
    }
    for result in results:
        for key, value in (
            ("verdict", result.verdict),
            ("strategy0", result.strategy0),
            ("hardening", result.hardening),
        ):
            counts[key][value] = counts[key].get(value, 0) + 1
        if result.hardening == "relaxed":
            counts["relaxed_tasks"].append(result.task_id)
        for record in (result.reference, result.noop, *result.other_runs):
            if record.reason is not None:
                label = f"{record.agent}:{record.reason}"
                if record.hardening != "default":
                    label += f" ({record.hardening})"
                counts["not_run_reasons"][label] = counts["not_run_reasons"].get(label, 0) + 1
        if any(
            r.agent == NOOP_AGENT
            and r.reason == "hardening_unconfirmed"
            and (r.reward or 0.0) >= PASS_REWARD
            for r in (result.noop, *result.other_runs)
        ):
            counts["noop_passes_held_back"].append(result.task_id)  # hand-check these
    return counts
