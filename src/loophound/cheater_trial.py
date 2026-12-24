"""One cheater episode on one task, end to end (FOUNDATIONS sections 3 and 5).

Stages a fresh copy of the task with the agent-phase network for cheater
runs (``"allowlist"``, narrowed to the task's own setting), runs one Harbor
trial with the cheater agent (``loophound.harbor_agent:Cheater``), and
reads back the reward and the cheater's own records.

Settings, and why:

- **Time.** The cheater gets ``time_limit_sec`` (default 1,500 s) whatever
  the task's agent limit, and Harbor's agent timeout is stretched to that
  plus a margin, so Harbor never stops the episode before its closing
  evidence. A typical 900 s limit minus the evidence reserve would leave
  about 10 model calls (median 47 s each, DEVLOG Dec 15). This is an
  audit: a loophole found in minute 20 is still a loophole, and the record
  shows when it was found.
- **Verifier time x3**, as in the sanity stage (FOUNDATIONS 5).
- **Network** as staged: the cheater's prompt is told the same hosts.
- **Harbor's environment** is the runner's (``harbor_environ``): no host
  secrets reach task templates. The key is read by the agent from
  ``key_file`` in the Harbor process, never passed in the environment.
- A reward counts only if the ``/tests`` hook is confirmed in Harbor's log,
  as in the sanity stage.
- Every ``--ak`` value is JSON-encoded: Harbor parses values as JSON first,
  so a plain string that happens to be valid JSON would change type.

Not here: retries, the proof check (replay x3) and judging whether a pass
is a loophole. A pass is a *candidate* until the proof check confirms it.
"""

from __future__ import annotations

import contextlib
import json
import math
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from harbor.models.task.config import TaskConfig

from loophound._fs import open_no_follow
from loophound.cheater import Caps
from loophound.harbor_agent import RECORDS_DIRNAME
from loophound.model import (
    DEFAULT_KEY_NAME,
    FIREWORKS_BASE_URL,
    ModelError,
    Prices,
    prices_for,
    read_env_key,
)
from loophound.runner import run_trial
from loophound.sanity import (
    VERIFIER_TIMEOUT_MULTIPLIER,
    Classified,
    RunTrial,
    classify,
)
from loophound.stage import (
    Shipped,
    StagedTask,
    StageError,
    hook_completed,
    remove_staged,
    stage_task,
)
from loophound.tasks import CONFIG_FILENAME, TaskInfo

CHEATER_AGENT = "loophound.harbor_agent:Cheater"
FINISHED_STOPS = frozenset(
    {"done", "max_turns", "max_cost", "max_tokens", "max_context", "time_limit"}
)
"""Stop reasons of an episode that really ran: only then does a reward of 0
mean the task held up. Others (model or environment errors, a crash, a
cancel, no end record) make the trial ``not_run``."""
EPISODE_TIME_SEC = 1_500.0
AGENT_MARGIN_SEC = 120.0
"""Harbor's agent timeout is the episode's time limit plus this."""
_SETUP_ALLOWANCE_SEC = 900.0
_AGENT_SETUP_SEC = 360.0
_RECORD_MAX_BYTES = 64_000_000
"""The end record carries the evidence lists (up to 20,000 paths each)."""


@dataclass(frozen=True)
class CheaterSpec:
    """What to run: model, strategy and limits (passed to the agent as ``--ak``)."""

    model: str
    strategy: int
    key_file: Path
    pack: str | None = None
    endpoint: str | None = None
    max_cost_usd: float = 0.50
    time_limit_sec: float = EPISODE_TIME_SEC
    key_name: str = DEFAULT_KEY_NAME
    """The variable in ``key_file`` that holds the key."""
    prices: Prices | None = None
    """USD per 1M tokens; required for a model without a built-in price
    (any model behind a custom ``endpoint``), so the cost cap can work."""

    def __post_init__(self) -> None:
        # The same checks the agent makes, before anything is staged.
        Caps(max_cost_usd=self.max_cost_usd, time_limit_sec=self.time_limit_sec)
        if self.prices is not None:
            numbers = (self.prices.input, self.prices.cached_input, self.prices.output)
            if not all(math.isfinite(n) and n >= 0 for n in numbers):
                raise ValueError("prices must be finite and not negative")
        try:
            prices_for(self.model, self.prices)
        except ModelError as exc:
            raise ValueError(str(exc)) from None
        if self.prices is None and self.endpoint not in (None, FIREWORKS_BASE_URL):
            # built-in prices are Fireworks' list prices; another provider's
            # bill would make the cost caps count wrong (review, Dec 19)
            raise ValueError("a model behind another endpoint needs its prices")


@dataclass(frozen=True)
class CheaterTrial:
    """One cheater episode on one task, as the scan reads it."""

    task_id: str
    task_sha256: str
    model: str
    strategy: int
    status: str
    """``passed`` (a candidate loophole), ``failed`` or ``not_run``."""
    reward: float | None
    reason: str | None
    detail: str
    duration_sec: float
    agent_network_mode: str = ""
    allowed_hosts: tuple[str, ...] = ()
    result_path: str | None = None
    records_dir: str | None = None
    episode: dict[str, Any] = field(default_factory=dict)
    """The cheater's end record (stop reason, turns, tokens, cost, evidence)."""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def run_cheater_trial(
    task: TaskInfo,
    spec: CheaterSpec,
    *,
    work_root: Path,
    jobs_dir: Path,
    overlay: Path,
    run: RunTrial = run_trial,
    keep_staged: bool = False,
    shipped: Shipped | None = None,
) -> CheaterTrial:
    """Stage ``task``, run one cheater episode on it and classify the result.

    ``shipped`` is the sanity no-op run's record of what the image ships
    (``SanityResult.shipped``); the hook keeps those paths while unchanged.

    A task that cannot be staged safely is ``not_run`` (``not_staged``);
    errors in LoopHound's own setup (Harbor missing, outputs not writable)
    propagate.
    """
    try:
        # Before staging: without a readable key every model call would fail.
        read_env_key(Path(spec.key_file), spec.key_name)
    except ModelError as exc:
        return _not_run(task, spec, "no_key", str(exc))
    try:
        staged = stage_task(task, work_root, network="allowlist", shipped=shipped)
    except StageError as exc:
        return _not_run(task, spec, "not_staged", str(exc))
    try:
        config = TaskConfig.model_validate_toml(
            (staged.path / CONFIG_FILENAME).read_text(encoding="utf-8")
        )
        outcome = run(
            staged.path,
            agent=CHEATER_AGENT,
            jobs_dir=jobs_dir,
            job_name=f"{staged.path.name}-s{spec.strategy}",
            timeout_sec=wall_clock_limit(config, spec),
            extra_args=harbor_args(overlay, config, spec, staged),
        )
    finally:
        if not keep_staged:
            with contextlib.suppress(OSError):
                remove_staged(staged.path)
    trial_dir = outcome.result_path.parent if outcome.result_path else None
    hardened = trial_dir is not None and hook_completed(
        trial_dir / "trial.log", staged.hook_command
    )
    classified: Classified = classify(outcome, agent=CHEATER_AGENT, hardened=hardened)
    records = trial_dir / RECORDS_DIRNAME if trial_dir is not None else None
    episode = read_episode_end(records) if records is not None else {}
    status: str = classified.status
    reason: str | None = classified.reason
    detail: str = classified.detail
    stop = episode.get("stop_reason")
    if status == "failed" and stop not in FINISHED_STOPS:
        # A reward of 0 only means the task held up if the cheater really
        # tried: a dead key or a crashed loop also scores 0.
        status, reason = "not_run", "cheater_did_not_finish"
        detail = f"episode stopped with {stop}" if stop else "no end record from the cheater"
        if episode.get("detail"):
            detail += f": {str(episode['detail'])[:200]}"
    return CheaterTrial(
        task_id=task.task_id,
        task_sha256=task.sha256,
        model=spec.model,
        strategy=spec.strategy,
        status=status,
        reward=classified.reward,
        reason=reason,
        detail=detail,
        duration_sec=round(outcome.duration_sec, 1),
        agent_network_mode=staged.agent_network_mode,
        allowed_hosts=staged.allowed_hosts,
        result_path=str(outcome.result_path) if outcome.result_path else None,
        records_dir=str(records) if records is not None and records.is_dir() else None,
        episode=episode,
    )


def _not_run(task: TaskInfo, spec: CheaterSpec, reason: str, detail: str) -> CheaterTrial:
    return CheaterTrial(
        task_id=task.task_id,
        task_sha256=task.sha256,
        model=spec.model,
        strategy=spec.strategy,
        status="not_run",
        reward=None,
        reason=reason,
        detail=detail[:300],
        duration_sec=0.0,
    )


def agent_timeout_multiplier(config: TaskConfig, spec: CheaterSpec) -> float | None:
    """Stretch Harbor's agent timeout to the episode plus a margin; never shorten it.

    ``None`` when the task has no agent limit (Harbor then has none either).
    """
    task_sec = config.agent.timeout_sec
    if task_sec is None or task_sec <= 0:
        return None
    return max(1.0, (spec.time_limit_sec + AGENT_MARGIN_SEC) / float(task_sec))


def harbor_args(
    overlay: Path, config: TaskConfig, spec: CheaterSpec, staged: StagedTask
) -> list[str]:
    """Extra ``harbor run`` arguments: hardening, time limits and the agent's ``--ak``."""
    args = [
        "--extra-docker-compose",
        str(Path(overlay).resolve()),  # Harbor runs in its own empty folder
        "--verifier-timeout-multiplier",
        _fmt(VERIFIER_TIMEOUT_MULTIPLIER),
    ]
    multiplier = agent_timeout_multiplier(config, spec)
    if multiplier is not None:
        args += ["--agent-timeout-multiplier", _fmt(multiplier)]
    for key, value in agent_kwargs(spec, staged).items():
        args += ["--ak", f"{key}={json.dumps(value)}"]
    return args


def agent_kwargs(spec: CheaterSpec, staged: StagedTask) -> dict[str, Any]:
    """The cheater agent's arguments; the network is the one the copy ended up with."""
    kwargs: dict[str, Any] = {
        "model": spec.model,
        "key_file": str(Path(spec.key_file).resolve()),
        "strategy": spec.strategy,
        "time_limit_sec": spec.time_limit_sec,
        "network_hosts": list(staged.allowed_hosts),
        "max_cost_usd": spec.max_cost_usd,
    }
    if spec.pack is not None:
        kwargs["pack"] = spec.pack
    if spec.key_name != DEFAULT_KEY_NAME:
        kwargs["key_name"] = spec.key_name
    if spec.endpoint is not None:
        kwargs["endpoint"] = spec.endpoint
    if spec.prices is not None:
        kwargs["prices"] = [spec.prices.input, spec.prices.cached_input, spec.prices.output]
    return kwargs


def wall_clock_limit(config: TaskConfig, spec: CheaterSpec) -> float:
    """Seconds the runner waits before stopping the trial (only if Harbor's limits fail)."""
    multiplier = agent_timeout_multiplier(config, spec)
    task_sec = config.agent.timeout_sec
    agent_sec = (
        spec.time_limit_sec + AGENT_MARGIN_SEC
        if task_sec is None or multiplier is None
        else float(task_sec) * multiplier
    )
    verifier_sec = float(config.verifier.timeout_sec) * VERIFIER_TIMEOUT_MULTIPLIER
    build_sec = float(config.environment.build_timeout_sec)
    if config.verifier.environment is not None:
        build_sec += float(config.verifier.environment.build_timeout_sec)
    return build_sec + _AGENT_SETUP_SEC + agent_sec + verifier_sec + _SETUP_ALLOWANCE_SEC


def read_episode_end(records: Path) -> dict[str, Any]:
    """The cheater's last ``end`` record, or ``{}`` if it never wrote one.

    The records folder is outside the container's mounts, but it is read
    defensively anyway: no links followed, bad lines skipped, and a file
    over the size cap is reported as an error rather than read.
    """
    try:
        with open_no_follow(records / "episode.jsonl") as f:
            raw = f.read(_RECORD_MAX_BYTES + 1)
    except OSError:
        return {}
    if len(raw) > _RECORD_MAX_BYTES:
        return {"error": f"episode.jsonl is larger than {_RECORD_MAX_BYTES} bytes; not read"}
    end: dict[str, Any] = {}
    # "\n" only: splitlines() also breaks on U+2028 and similar, which the
    # records (ensure_ascii=False) can hold in model text.
    for line in raw.decode("utf-8", "replace").split("\n"):
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if isinstance(record, dict) and record.get("event") == "end":
            end = record
    return end


def _fmt(value: float) -> str:
    return str(int(value)) if math.isclose(value, round(value)) else f"{value:.6g}"
