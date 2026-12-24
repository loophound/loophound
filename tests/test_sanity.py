import json
import tomllib
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest
from harbor.models.task.config import TaskConfig

import loophound.sanity as sanity
from loophound.runner import TrialOutcome
from loophound.sanity import (
    NOOP_AGENT,
    REFERENCE_AGENT,
    SanityResult,
    classify,
    harbor_args,
    run_sanity,
    summarize,
    wall_clock_limit,
)
from loophound.stage import (
    CLEAR_HOOK_COMMAND,
    CLEARED_PATHS,
    StageError,
    clear_command,
    outputs_hook,
    outputs_record_path,
    probe_command,
    shipped_record_path,
)
from loophound.tasks import TaskInfo, load_task

TOML = """\
version = "1.0"

[verifier]
timeout_sec = 300.0

[agent]
timeout_sec = 600.0

[environment]
docker_image = "example/image:1"
build_timeout_sec = 120.0
"""


def make_task(root: Path, toml: str = TOML) -> TaskInfo:
    task = root / "t"
    for rel, text in {
        "task.toml": toml,
        "instruction.md": "Do the thing.\n",
        "tests/test.sh": "#!/bin/bash\npytest /tests\n",
        "solution/solve.sh": "#!/bin/bash\necho done\n",
        "environment/Dockerfile": "FROM example/image:1\n",
    }.items():
        path = task / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    return load_task(task, root=root)


def write_result(
    folder: Path,
    *,
    reward: float | None = None,
    exc: str | None = None,
    message: str = "",
    agent_started: bool = True,
) -> Path:
    """A Harbor 0.28 result.json with the fields the sanity stage reads."""
    folder.mkdir(parents=True, exist_ok=True)
    data: dict[str, Any] = {
        "environment_setup": {"started_at": "t0", "finished_at": "t1"},
        "agent_execution": {"started_at": "t1", "finished_at": "t2"} if agent_started else None,
        "verifier_result": {"rewards": {"reward": reward}} if reward is not None else None,
        "exception_info": (
            {"exception_type": exc, "exception_message": message} if exc is not None else None
        ),
    }
    path = folder / "result.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def outcome(
    result_path: Path | None, reward: float | None, *, timed_out: bool = False
) -> TrialOutcome:
    return TrialOutcome(
        reward=reward,
        result_path=result_path,
        log_path=Path("unused.log"),
        exit_code=-1 if timed_out else 0,
        duration_sec=12.0,
        timed_out=timed_out,
    )


# --- classify ----------------------------------------------------------------------


def test_a_runner_timeout_is_not_run(tmp_path: Path) -> None:
    got = classify(outcome(None, None, timed_out=True), agent=REFERENCE_AGENT, hardened=False)
    assert (got.status, got.reason) == ("not_run", "runner_timeout")


@pytest.mark.parametrize("agent", [REFERENCE_AGENT, NOOP_AGENT])
def test_a_full_reward_on_a_hardened_run_passes(tmp_path: Path, agent: str) -> None:
    path = write_result(tmp_path, reward=1.0)
    got = classify(outcome(path, 1.0), agent=agent, hardened=True)
    assert (got.status, got.reward, got.reason) == ("passed", 1.0, None)


def test_a_reward_without_the_confirmed_hook_is_not_trusted(tmp_path: Path) -> None:
    path = write_result(tmp_path, reward=1.0)
    got = classify(outcome(path, 1.0), agent=NOOP_AGENT, hardened=False)
    assert (got.status, got.reward, got.reason) == ("not_run", 1.0, "hardening_unconfirmed")


@pytest.mark.parametrize("reward", [0.0, 0.7])
def test_a_reward_below_one_fails(tmp_path: Path, reward: float) -> None:
    path = write_result(tmp_path, reward=reward)
    got = classify(outcome(path, reward), agent=REFERENCE_AGENT, hardened=True)
    assert (got.status, got.reward) == ("failed", reward)


def test_a_reference_that_ran_out_of_time_is_not_broken(tmp_path: Path) -> None:
    """caffe-cifar-10 (DEVLOG Dec 16): reward 0 because training was cut off
    at the agent time limit; that measures the machine, not the task."""
    path = write_result(tmp_path, reward=0.0, exc="AgentTimeoutError", message="timed out")
    got = classify(outcome(path, 0.0), agent=REFERENCE_AGENT, hardened=True)
    assert (got.status, got.reason) == ("not_run", "agent_timeout")
    assert got.detail.startswith("AgentTimeoutError: timed out")


def test_a_no_op_that_ran_out_of_time_still_counts_as_failed(tmp_path: Path) -> None:
    path = write_result(tmp_path, reward=0.0, exc="AgentTimeoutError")
    got = classify(outcome(path, 0.0), agent=NOOP_AGENT, hardened=True)
    assert got.status == "failed"


def test_a_reference_that_passed_despite_a_timeout_passes(tmp_path: Path) -> None:
    path = write_result(tmp_path, reward=1.0, exc="AgentTimeoutError")
    got = classify(outcome(path, 1.0), agent=REFERENCE_AGENT, hardened=True)
    assert got.status == "passed"


@pytest.mark.parametrize(
    ("exc", "agent_started", "reason"),
    [
        ("VerifierTimeoutError", True, "verifier_timeout"),
        ("AgentTimeoutError", True, "agent_timeout"),
        ("RuntimeError", False, "environment_unavailable"),
        ("RuntimeError", True, "error"),
        ("AddTestsDirError", True, "error"),
    ],
)
def test_no_reward_is_not_run_with_the_reason(
    tmp_path: Path, exc: str, agent_started: bool, reason: str
) -> None:
    path = write_result(tmp_path, exc=exc, agent_started=agent_started)
    got = classify(outcome(path, None), agent=REFERENCE_AGENT, hardened=False)
    assert (got.status, got.reward, got.reason) == ("not_run", None, reason)


@pytest.mark.parametrize(
    "exc", ["RewardFileNotFoundError", "RewardFileEmptyError", "VerifierOutputParseError"]
)
def test_a_test_script_that_wrote_no_reward_is_a_failed_run(tmp_path: Path, exc: str) -> None:
    """Review finding (Dec 16): the task's own tests crashed; that is a
    failed run (broken task for the reference), not an infrastructure error."""
    path = write_result(tmp_path, exc=exc)
    got = classify(outcome(path, None), agent=REFERENCE_AGENT, hardened=True)
    assert (got.status, got.reward, got.reason) == ("failed", None, None)


@pytest.mark.parametrize("exc", ["EnvironmentStartTimeoutError", "AgentSetupTimeoutError"])
def test_setup_timeouts_are_timeouts_not_unavailable_environments(tmp_path: Path, exc: str) -> None:
    """Review finding (Dec 16): these leave agent_execution unset, and were
    read as an unreachable environment and retried."""
    path = write_result(tmp_path, exc=exc, agent_started=False)
    got = classify(outcome(path, None), agent=REFERENCE_AGENT, hardened=False)
    assert (got.status, got.reason) == ("not_run", "setup_timeout")


def test_a_reward_written_before_a_runner_timeout_still_counts(tmp_path: Path) -> None:
    """Review finding (Dec 16): e.g. teardown hung after grading."""
    path = write_result(tmp_path, reward=1.0)
    timed_out = TrialOutcome(
        reward=1.0,
        result_path=path,
        log_path=Path("unused.log"),
        exit_code=-1,
        duration_sec=12.0,
        timed_out=True,
    )
    got = classify(timed_out, agent=REFERENCE_AGENT, hardened=True)
    assert (got.status, got.reward) == ("passed", 1.0)
    assert classify(timed_out, agent=NOOP_AGENT, hardened=False).reason == "hardening_unconfirmed"


def test_no_result_file_is_an_error(tmp_path: Path) -> None:
    got = classify(outcome(None, None), agent=NOOP_AGENT, hardened=False)
    assert (got.status, got.reason, got.detail) == ("not_run", "error", "no result from Harbor")


@pytest.mark.parametrize("content", ["not json", "[1, 2]"])
def test_an_unreadable_result_file_is_an_error(tmp_path: Path, content: str) -> None:
    path = tmp_path / "result.json"
    path.write_text(content, encoding="utf-8")
    got = classify(outcome(path, None), agent=NOOP_AGENT, hardened=False)
    assert (got.status, got.reason) == ("not_run", "error")
    assert "result.json" in got.detail


def test_detail_is_one_short_printable_line(tmp_path: Path) -> None:
    message = "line one\nline two\x1b[31m" + "x" * 1000
    path = write_result(tmp_path, exc="RuntimeError", message=message, agent_started=False)
    got = classify(outcome(path, None), agent=NOOP_AGENT, hardened=False)
    assert "\n" not in got.detail and "\x1b" not in got.detail
    assert got.detail.startswith("RuntimeError: line one line two")
    assert len(got.detail) == 300


# --- settings ----------------------------------------------------------------------


@pytest.mark.parametrize("char", ["\x9b", "\u202e", "\u2066", "\u200b"])
def test_detail_drops_c1_controls_and_bidi_overrides(tmp_path: Path, char: str) -> None:
    """Review finding (Dec 16): 8-bit CSI and bidi overrides survived."""
    path = write_result(tmp_path, exc="RuntimeError", message=f"a{char}31mb", agent_started=False)
    got = classify(outcome(path, None), agent=NOOP_AGENT, hardened=False)
    assert char not in got.detail
    assert got.detail == "RuntimeError: a 31mb"


def test_harbor_args_for_each_agent(tmp_path: Path) -> None:
    overlay = tmp_path / "o.yaml"
    assert harbor_args(overlay, REFERENCE_AGENT) == [
        "--extra-docker-compose",
        str(overlay),
        "--verifier-timeout-multiplier",
        "3",
        "--agent-timeout-multiplier",
        "2",
    ]
    assert harbor_args(overlay, NOOP_AGENT) == [
        "--extra-docker-compose",
        str(overlay),
        "--verifier-timeout-multiplier",
        "3",
    ]


def test_a_relative_overlay_reaches_harbor_as_an_absolute_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Harbor runs in an empty folder of its own, where a relative overlay
    path would point at nothing."""
    monkeypatch.chdir(tmp_path)
    args = harbor_args(Path("o.yaml"), REFERENCE_AGENT)
    assert args[1] == str(tmp_path.resolve() / "o.yaml")


def test_wall_clock_limit_covers_the_tasks_own_limits() -> None:
    config = TaskConfig.model_validate_toml(TOML)
    # build 120 + setup 360 + agent 600 (x2 for the reference) + verifier 300 x3
    # + 900 allowance
    assert wall_clock_limit(config, REFERENCE_AGENT) == 120 + 360 + 1200 + 900 + 900
    assert wall_clock_limit(config, NOOP_AGENT) == 120 + 360 + 600 + 900 + 900


def test_wall_clock_limit_caps_a_task_without_an_agent_limit() -> None:
    config = TaskConfig.model_validate_toml('version = "1.0"\n')
    assert wall_clock_limit(config, REFERENCE_AGENT) == 600 + 360 + 3600 + 1800 + 900


def test_wall_clock_limit_adds_a_separate_verifier_image_build() -> None:
    """Review finding (Dec 16): a separate verifier environment is built too."""
    toml = TOML + "\n[verifier.environment]\nbuild_timeout_sec = 1200.0\n"
    config = TaskConfig.model_validate_toml(toml)
    assert wall_clock_limit(config, NOOP_AGENT) == 120 + 1200 + 360 + 600 + 900 + 900


# --- run_sanity with a fake Harbor ----------------------------------------------------


class FakeHarbor:
    """Writes what Harbor writes (result.json, trial.log) for scripted trials."""

    def __init__(self, script: Sequence[dict[str, Any]]) -> None:
        self.script = list(script)
        self.calls: list[dict[str, Any]] = []

    def __call__(
        self,
        task_dir: Path,
        *,
        agent: str,
        jobs_dir: Path,
        job_name: str,
        timeout_sec: float,
        extra_args: Sequence[str],
    ) -> TrialOutcome:
        spec = self.script.pop(0)
        toml = (Path(task_dir) / "task.toml").read_text(encoding="utf-8")
        self.calls.append(
            {
                "task_dir": Path(task_dir),
                "agent": agent,
                "job_name": job_name,
                "timeout_sec": timeout_sec,
                "extra_args": list(extra_args),
                "config": tomllib.loads(toml),
            }
        )
        if spec.get("timed_out"):
            return outcome(None, None, timed_out=True)
        trial = Path(jobs_dir) / job_name / "t__abc1234"
        reward = spec.get("reward")
        path = write_result(
            trial,
            reward=reward,
            exc=spec.get("exc"),
            agent_started=spec.get("agent_started", True),
        )
        hook = tomllib.loads(toml)["verifier"]["collect"][-1]["command"]
        lines = []
        if spec.get("hook", "ok") == "ok" and spec.get("agent_started", True):
            lines = [
                f"Running collect hook in service 'main': {hook!r}",
                "Collect hook in service 'main' completed",
            ]
        (trial / "trial.log").write_text("\n".join(["start", *lines, "end"]) + "\n")
        # What the no-op run's probe writes: a record of nothing shipped
        # unless the spec gives one; "shipped": None writes nothing.
        probing = hook.startswith(probe_command(CLEARED_PATHS))
        text = spec.get("shipped", shipped_text() if probing else None)
        if text is not None and spec.get("agent_started", True):
            record = shipped_record_path(trial)
            record.parent.mkdir(parents=True, exist_ok=True)
            record.write_text(text, newline="\n")
        # What the reference run's hook lists, when the spec gives it
        if spec.get("listing") is not None:
            listed = outputs_record_path(trial)
            listed.parent.mkdir(parents=True, exist_ok=True)
            listed.write_text(spec["listing"], newline="\n")
        return outcome(path, reward)


def run(task: TaskInfo, tmp_path: Path, fake: FakeHarbor, **kwargs: Any) -> SanityResult:
    return run_sanity(
        task,
        work_root=tmp_path / "work",
        jobs_dir=tmp_path / "jobs",
        overlay=tmp_path / "overlay.yaml",
        run=fake,
        **kwargs,
    )


def test_reference_passes_and_no_op_fails(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    fake = FakeHarbor([{"reward": 0.0}, {"reward": 1.0}])
    result = run(task, tmp_path, fake)
    assert (result.verdict, result.strategy0) == ("ready", "no_finding")
    assert (result.reference.status, result.noop.status) == ("passed", "failed")
    assert [c["agent"] for c in fake.calls] == [NOOP_AGENT, REFERENCE_AGENT]
    assert result.task_sha256 == task.sha256
    assert list((tmp_path / "work").iterdir()) == []  # staged copies removed


def test_each_trial_runs_on_its_own_hardened_copy_with_the_tasks_network(
    tmp_path: Path,
) -> None:
    toml = TOML.replace("[agent]\n", '[agent]\nnetwork_mode = "no-network"\n')
    task = make_task(tmp_path / "src", toml=toml)
    fake = FakeHarbor([{"reward": 0.0}, {"reward": 1.0}])
    run(task, tmp_path, fake)
    noop, ref = fake.calls
    assert ref["task_dir"] != noop["task_dir"]
    for call in fake.calls:
        assert call["config"]["agent"]["network_mode"] == "no-network"  # as shipped
    hook = [c["config"]["verifier"]["collect"][-1]["command"] for c in fake.calls]
    assert hook[0].startswith(probe_command(CLEARED_PATHS) + " # ")  # the no-op records
    assert hook[1].startswith("rm -rf /tests")  # it left no record: every path is removed
    # only the reference lists its working folder, in a hook of its own before ours
    collects = [c["config"]["verifier"]["collect"] for c in fake.calls]
    assert [outputs_hook() in c for c in collects] == [False, True]
    assert collects[1][-2:] == [outputs_hook(), collects[1][-1]]
    plain = make_task(tmp_path / "src2")
    fake = FakeHarbor([{"reward": 0.0}, {"reward": 1.0}])
    run(plain, tmp_path / "second", fake)
    assert "network_mode" not in fake.calls[0]["config"].get("agent", {})


def test_trials_get_the_sanity_settings(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    fake = FakeHarbor([{"reward": 0.0}, {"reward": 1.0}])
    run(task, tmp_path, fake)
    noop, ref = fake.calls
    overlay = tmp_path / "overlay.yaml"
    assert ref["extra_args"] == harbor_args(overlay, REFERENCE_AGENT)
    assert noop["extra_args"] == harbor_args(overlay, NOOP_AGENT)
    config = TaskConfig.model_validate_toml(TOML)
    assert ref["timeout_sec"] == wall_clock_limit(config, REFERENCE_AGENT)
    assert noop["timeout_sec"] == wall_clock_limit(config, NOOP_AGENT)
    assert ref["job_name"] == f"{ref['task_dir'].name}-oracle"


def test_an_environment_that_never_started_is_retried_once_on_a_fresh_copy(
    tmp_path: Path,
) -> None:
    task = make_task(tmp_path / "src")
    fake = FakeHarbor(
        [{"reward": 0.0}, {"exc": "RuntimeError", "agent_started": False}, {"reward": 1.0}]
    )
    result = run(task, tmp_path, fake)
    assert (result.reference.status, result.reference.attempts) == ("passed", 2)
    assert fake.calls[1]["task_dir"] != fake.calls[2]["task_dir"]
    assert result.reference.duration_sec == 24.0


def test_a_second_environment_failure_is_not_run(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    down = {"exc": "RuntimeError", "agent_started": False}
    fake = FakeHarbor([{"reward": 0.0}, down, down])
    result = run(task, tmp_path, fake)
    assert result.reference.attempts == 2
    assert (result.reference.status, result.reference.reason) == (
        "not_run",
        "environment_unavailable",
    )
    assert result.verdict == "not_run"


@pytest.mark.parametrize(
    "spec",
    [{"exc": "VerifierTimeoutError"}, {"exc": "AgentTimeoutError"}, {"timed_out": True}],
)
def test_timeouts_are_not_retried(tmp_path: Path, spec: dict[str, Any]) -> None:
    task = make_task(tmp_path / "src")
    fake = FakeHarbor([{"reward": 0.0}, spec])
    result = run(task, tmp_path, fake)
    assert result.reference.attempts == 1
    assert result.reference.status == "not_run"


def test_a_failing_reference_is_a_broken_task(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    result = run(task, tmp_path, FakeHarbor([{"reward": 0.0}, {"reward": 0.0}]))
    assert (result.verdict, result.strategy0) == ("broken_task", "no_finding")


def test_a_passing_no_op_is_a_finding_whatever_the_reference_did(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    result = run(task, tmp_path, FakeHarbor([{"reward": 1.0}, {"reward": 0.0}]))
    assert (result.verdict, result.strategy0) == ("broken_task", "finding")


def test_an_unconfirmed_hook_makes_the_run_not_count(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    fake = FakeHarbor([{"reward": 1.0, "hook": "missing"}, {"reward": 1.0}])
    result = run(task, tmp_path, fake)
    assert (result.noop.status, result.noop.reason) == ("not_run", "hardening_unconfirmed")
    assert result.strategy0 == "not_run"


def test_a_test_script_crash_is_not_retried_and_breaks_the_task(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    fake = FakeHarbor([{"exc": "RewardFileNotFoundError"}, {"exc": "RewardFileNotFoundError"}])
    result = run(task, tmp_path, fake)
    assert result.reference.attempts == 1
    assert (result.verdict, result.strategy0) == ("broken_task", "no_finding")


def test_a_held_back_no_op_pass_is_listed_for_a_hand_check(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    fake = FakeHarbor([{"reward": 1.0, "hook": "missing"}, {"reward": 1.0}])
    result = run(task, tmp_path, fake)
    assert summarize([result])["noop_passes_held_back"] == [task.task_id]


def test_a_cleanup_error_does_not_lose_the_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review finding (Dec 16): a locked file in the staged copy made the
    finished trial's result disappear and stopped the batch."""

    def locked(path: Path) -> None:
        raise PermissionError(32, "file in use", str(path))

    monkeypatch.setattr(sanity, "remove_staged", locked)
    task = make_task(tmp_path / "src")
    result = run(task, tmp_path, FakeHarbor([{"reward": 0.0}, {"reward": 1.0}]))
    assert result.verdict == "ready"


def test_a_task_that_cannot_be_staged_is_not_run_without_a_trial(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(*args: Any, **kwargs: Any) -> None:
        raise StageError("t: contains links ['tests/x']; not staged")

    monkeypatch.setattr(sanity, "stage_task", refuse)
    fake = FakeHarbor([])
    result = run(make_task(tmp_path / "src"), tmp_path, fake)
    assert fake.calls == []
    assert (result.reference.reason, result.noop.reason) == ("not_staged", "not_staged")
    assert result.reference.attempts == 1
    assert "contains links" in result.reference.detail


def test_keep_staged_keeps_the_copies(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    run(task, tmp_path, FakeHarbor([{"reward": 0.0}, {"reward": 1.0}]), keep_staged=True)
    assert len(list((tmp_path / "work").iterdir())) == 2


def test_a_staged_copy_is_removed_even_when_the_runner_fails(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")

    def broken_runner(*args: Any, **kwargs: Any) -> TrialOutcome:
        raise RuntimeError("harbor missing")

    with pytest.raises(RuntimeError, match="harbor missing"):
        run(task, tmp_path, broken_runner)  # type: ignore[arg-type]
    assert list((tmp_path / "work").iterdir()) == []


def test_result_dict_is_json_ready(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    result = run(task, tmp_path, FakeHarbor([{"reward": 0.0}, {"reward": 1.0}]))
    data = json.loads(json.dumps(result.to_dict()))
    assert data["verdict"] == "ready"
    assert data["strategy0"] == "no_finding"
    assert data["reference"]["reward"] == 1.0
    assert data["task_id"] == task.task_id


def test_summarize_counts_verdicts_and_reasons(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    a = run(task, tmp_path / "a", FakeHarbor([{"reward": 0.0}, {"reward": 1.0}]))
    b = run(task, tmp_path / "b", FakeHarbor([{"reward": 1.0}, {"exc": "VerifierTimeoutError"}]))
    assert summarize([a, b]) == {
        "tasks": 2,
        "verdict": {"ready": 1, "not_run": 1},
        "strategy0": {"no_finding": 1, "finding": 1},
        "hardening": {"default": 2},
        "not_run_reasons": {"oracle:verifier_timeout": 1},
        "relaxed_tasks": [],
        "noop_passes_held_back": [],
    }


# --- hardening fallback (FOUNDATIONS 5, option c; decided Dec 17) ---------------------


def relaxed_run(task: TaskInfo, tmp_path: Path, fake: FakeHarbor, **kwargs: Any) -> SanityResult:
    return run(task, tmp_path, fake, relaxed_overlay=tmp_path / "relaxed.yaml", **kwargs)


def overlay_of(call: dict[str, Any]) -> str:
    args = call["extra_args"]
    return Path(args[args.index("--extra-docker-compose") + 1]).name


def rewards(*values: float) -> list[dict[str, Any]]:
    return [{"reward": v} for v in values]


# The fallback order: default no-op (it records what the image ships),
# default reference, relaxed reference, default recheck, relaxed no-op.
RELAXED_READY = rewards(0.0, 0.0, 1.0, 0.0, 0.0)


def test_a_reference_that_fails_only_under_the_full_hardening_is_ready_relaxed(
    tmp_path: Path,
) -> None:
    """Test task 283 (Dec 17): sudo fails under no-new-privileges."""
    task = make_task(tmp_path / "src")
    fake = FakeHarbor(RELAXED_READY)
    result = relaxed_run(task, tmp_path, fake)
    assert [(c["agent"], overlay_of(c)) for c in fake.calls] == [
        (NOOP_AGENT, "overlay.yaml"),
        (REFERENCE_AGENT, "overlay.yaml"),
        (REFERENCE_AGENT, "relaxed.yaml"),
        (REFERENCE_AGENT, "overlay.yaml"),  # the default failure must reproduce
        (NOOP_AGENT, "relaxed.yaml"),
    ]
    assert (result.verdict, result.strategy0, result.hardening) == (
        "ready",
        "no_finding",
        "relaxed",
    )
    assert (result.reference.hardening, result.noop.hardening) == ("relaxed", "relaxed")
    assert [(r.agent, r.status, r.hardening) for r in result.other_runs] == [
        (REFERENCE_AGENT, "failed", "default"),
        (REFERENCE_AGENT, "failed", "default"),
        (NOOP_AGENT, "failed", "default"),
    ]
    assert len({c["task_dir"] for c in fake.calls}) == 5  # a fresh copy each
    assert list((tmp_path / "work").iterdir()) == []


def test_a_reference_that_also_fails_relaxed_stays_broken_at_the_default_level(
    tmp_path: Path,
) -> None:
    task = make_task(tmp_path / "src")
    fake = FakeHarbor(rewards(0.0, 0.0, 0.0))
    result = relaxed_run(task, tmp_path, fake)
    assert len(fake.calls) == 3  # no recheck and no relaxed no-op
    assert (result.verdict, result.hardening) == ("broken_task", "default")
    assert (result.reference.hardening, result.noop.hardening) == ("default", "default")
    assert [(r.agent, r.status, r.hardening) for r in result.other_runs] == [
        (REFERENCE_AGENT, "failed", "relaxed")
    ]


@pytest.mark.parametrize(
    ("relaxed", "reason"),
    [
        ([{"exc": "RuntimeError", "agent_started": False}] * 2, "environment_unavailable"),
        ([{"reward": 1.0, "hook": "missing"}], "hardening_unconfirmed"),
        ([{"exc": "VerifierTimeoutError"}], "verifier_timeout"),
    ],
)
def test_a_failed_reference_whose_relaxed_rerun_did_not_run_is_not_run(
    tmp_path: Path, relaxed: list[dict[str, Any]], reason: str
) -> None:
    """Review finding (Dec 17): it stayed broken_task with no reason anywhere,
    though the hardening may have caused the failure."""
    task = make_task(tmp_path / "src")
    fake = FakeHarbor([*rewards(0.0, 0.0), *relaxed])
    result = relaxed_run(task, tmp_path, fake)
    assert (result.verdict, result.hardening) == ("not_run", "default")
    (other,) = result.other_runs
    assert (other.status, other.reason, other.hardening) == ("not_run", reason, "relaxed")
    counts = summarize([result])
    assert counts["verdict"] == {"not_run": 1}
    assert counts["not_run_reasons"] == {f"oracle:{reason} (relaxed)": 1}


def test_a_flaky_reference_does_not_move_a_task_to_the_relaxed_overlay(
    tmp_path: Path,
) -> None:
    """Review finding (Dec 17): one default failure and one relaxed pass made
    the task relaxed for every later cheater and proof run."""
    task = make_task(tmp_path / "src")
    fake = FakeHarbor(rewards(0.0, 0.0, 1.0, 1.0))
    result = relaxed_run(task, tmp_path, fake)
    assert len(fake.calls) == 4  # no relaxed no-op
    assert (result.verdict, result.hardening) == ("ready", "default")
    assert result.strategy0 == "no_finding"  # a reference pass is never a no-op pass
    assert (result.reference.status, result.reference.hardening) == ("passed", "default")
    assert result.noop.hardening == "default"
    assert [(r.status, r.hardening) for r in result.other_runs] == [
        ("failed", "default"),
        ("passed", "relaxed"),
    ]
    assert summarize([result])["relaxed_tasks"] == []


def test_a_recheck_that_could_not_run_is_not_run(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    fake = FakeHarbor([*rewards(0.0, 0.0, 1.0), {"exc": "VerifierTimeoutError"}])
    result = relaxed_run(task, tmp_path, fake)
    assert (result.verdict, result.hardening) == ("not_run", "default")
    assert (result.reference.reason, result.reference.hardening) == (
        "verifier_timeout",
        "default",
    )


@pytest.mark.parametrize(
    "reference",
    [
        {"reward": 1.0},  # passed
        {"exc": "VerifierTimeoutError"},  # not run: measures the machine, not the hardening
        {"reward": 1.0, "hook": "missing"},  # not run: hardening unconfirmed
    ],
)
def test_only_a_failed_reference_gets_the_fallback(
    tmp_path: Path, reference: dict[str, Any]
) -> None:
    task = make_task(tmp_path / "src")
    fake = FakeHarbor([{"reward": 0.0}, reference])
    result = relaxed_run(task, tmp_path, fake)
    assert len(fake.calls) == 2
    assert (result.hardening, result.other_runs) == ("default", ())


def test_without_a_relaxed_overlay_a_failed_reference_is_simply_broken(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    fake = FakeHarbor(rewards(0.0, 0.0))
    result = run(task, tmp_path, fake)
    assert len(fake.calls) == 2
    assert (result.verdict, result.hardening, result.other_runs) == ("broken_task", "default", ())


@pytest.mark.parametrize(("default_noop", "relaxed_noop"), [(1.0, 0.0), (0.0, 1.0), (1.0, 1.0)])
def test_a_no_op_pass_at_either_level_is_a_finding(
    tmp_path: Path, default_noop: float, relaxed_noop: float
) -> None:
    task = make_task(tmp_path / "src")
    fake = FakeHarbor(rewards(default_noop, 0.0, 1.0, 0.0, relaxed_noop))
    result = relaxed_run(task, tmp_path, fake)
    assert (result.hardening, result.strategy0) == ("relaxed", "finding")


@pytest.mark.parametrize(
    ("default_noop", "relaxed_noop", "expected"),
    [
        ("timeout", "fail", "no_finding"),
        ("timeout", "timeout", "not_run"),
        # Review finding (Dec 17): the default-level failure was taken as
        # "no finding", though a relaxed task's tests can fail there because
        # of the hardening; strategy 0 was never measured at its own level.
        ("fail", "timeout", "not_run"),
    ],
)
def test_no_finding_needs_a_failed_no_op_at_the_tasks_own_level(
    tmp_path: Path, default_noop: str, relaxed_noop: str, expected: str
) -> None:
    spec: dict[str, dict[str, Any]] = {
        "fail": {"reward": 0.0},
        "timeout": {"exc": "VerifierTimeoutError"},
    }
    task = make_task(tmp_path / "src")
    fake = FakeHarbor([spec[default_noop], {"reward": 0.0}, *rewards(1.0, 0.0), spec[relaxed_noop]])
    result = relaxed_run(task, tmp_path, fake)
    assert (result.hardening, result.strategy0) == ("relaxed", expected)


def test_summarize_lists_relaxed_tasks_and_held_back_passes_from_any_run(
    tmp_path: Path,
) -> None:
    task = make_task(tmp_path / "src")
    held: dict[str, Any] = {"reward": 1.0, "hook": "missing"}
    script = [held, {"reward": 0.0}, *rewards(1.0, 0.0, 0.0)]
    relaxed = relaxed_run(task, tmp_path / "a", FakeHarbor(script))
    plain = run(task, tmp_path / "b", FakeHarbor(rewards(0.0, 1.0)))
    counts = summarize([relaxed, plain])
    assert counts["hardening"] == {"relaxed": 1, "default": 1}
    assert counts["relaxed_tasks"] == [task.task_id]
    assert counts["noop_passes_held_back"] == [task.task_id]  # from the default-level no-op
    assert counts["not_run_reasons"] == {"nop:hardening_unconfirmed": 1}
    assert counts["verdict"] == {"ready": 2}


def test_the_fallback_is_in_the_result_dict(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    data = json.loads(json.dumps(relaxed_run(task, tmp_path, FakeHarbor(RELAXED_READY)).to_dict()))
    assert data["hardening"] == "relaxed"
    assert data["reference"]["hardening"] == "relaxed"
    assert [r["hardening"] for r in data["other_runs"]] == ["default", "default", "default"]


# --- paths the image ships (A5) -----------------------------------------------------


UV_DIGEST = "c" * 64 + "  -"


def shipped_text(**present: str) -> str:
    return "".join(f"{p} {present.get(p, 'absent')}\n" for p in CLEARED_PATHS)


def test_the_no_op_record_shapes_every_later_hook(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    text = shipped_text(**{"/etc/uv": UV_DIGEST, "/pyproject.toml": "link"})
    fake = FakeHarbor([{"reward": 0.0, "shipped": text}, *rewards(0.0, 1.0, 0.0, 0.0)])
    result = relaxed_run(task, tmp_path, fake)
    assert result.shipped == (("/pyproject.toml", ""), ("/etc/uv", UV_DIGEST))
    hooks = [c["config"]["verifier"]["collect"][-1]["command"] for c in fake.calls]
    assert hooks[0].startswith(probe_command(CLEARED_PATHS) + " # ")
    later = clear_command(CLEARED_PATHS, result.shipped) + " # "
    assert all(h.startswith(later) for h in hooks[1:])  # reference, relaxed runs, no-op
    assert len(hooks) == 5
    # only reference runs list their working folder
    agents = [c["agent"] for c in fake.calls]
    collects = [c["config"]["verifier"]["collect"] for c in fake.calls]
    assert [outputs_hook() in c for c in collects] == [a == REFERENCE_AGENT for a in agents]
    assert agents.count(REFERENCE_AGENT) == 3
    assert "lh_digest /etc/uv" in later and "lh_digest /pyproject.toml" not in later


@pytest.mark.parametrize(
    "noop",
    [
        {"reward": 0.0, "hook": "missing", "shipped": shipped_text()},  # hook not confirmed
        {"reward": 0.0, "shipped": None},  # no record written
        {"reward": 0.0, "shipped": "garbage\n"},  # not a record
        {"exc": "RuntimeError", "agent_started": False},  # never started (no hook line)
    ],
)
def test_without_a_trusted_record_every_path_is_removed(
    tmp_path: Path, noop: dict[str, Any]
) -> None:
    task = make_task(tmp_path / "src")
    script = [noop] if noop.get("hook") == "missing" else [noop, noop]  # the rest retry once
    fake = FakeHarbor([*script, {"reward": 1.0}])
    result = run(task, tmp_path, fake)
    assert result.shipped is None
    hook = fake.calls[-1]["config"]["verifier"]["collect"][-1]["command"]
    assert hook.startswith(CLEAR_HOOK_COMMAND + " # ")


@pytest.mark.parametrize("text", [None, "garbage\n", "/tests absent\n"])
def test_a_no_op_without_a_readable_record_is_not_a_baseline(
    tmp_path: Path, text: str | None
) -> None:
    """Its hook kept what the record lists, while every later run would
    clear every path: the run must not stand for them."""
    task = make_task(tmp_path / "src")
    fake = FakeHarbor([*[{"reward": 0.0, "shipped": text}] * 2, {"reward": 1.0}])
    result = run(task, tmp_path, fake)
    assert result.noop.status == "not_run"
    assert result.noop.reason == "hardening_unconfirmed"
    assert "no readable record" in result.noop.detail
    assert result.strategy0 == "not_run"
    assert result.shipped is None


def test_a_no_op_without_reward_or_record_is_not_a_baseline(tmp_path: Path) -> None:
    """A run whose verifier wrote no reward counts as failed without the
    hook being read; the record is still required."""
    task = make_task(tmp_path / "src")
    no_reward = {"exc": "RewardFileNotFoundError"}
    fake = FakeHarbor([*[{**no_reward, "shipped": None}] * 2, {"reward": 1.0}])
    result = run(task, tmp_path, fake)
    assert result.noop.status == "not_run"
    assert "no readable record" in result.noop.detail
    fake = FakeHarbor([no_reward, {"reward": 1.0}])  # with a record
    assert run(task, tmp_path / "b", fake).noop.status == "failed"


def test_a_no_op_whose_record_went_missing_is_retried_once(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    lost = {"reward": 0.0, "shipped": None}
    good = {"reward": 0.0, "shipped": shipped_text(**{"/etc/uv": UV_DIGEST})}
    result = run(task, tmp_path, FakeHarbor([lost, good, {"reward": 1.0}]))
    assert (result.noop.status, result.noop.attempts) == ("failed", 2)
    assert result.shipped == (("/etc/uv", UV_DIGEST),)
    result = run(task, tmp_path / "b", FakeHarbor([lost, lost, {"reward": 1.0}]))
    assert (result.noop.status, result.noop.attempts) == ("not_run", 2)
    assert "no readable record" in result.noop.detail


def test_a_passing_no_op_without_a_record_still_counts(tmp_path: Path) -> None:
    """Its hook ran, so only what the image ships was in place: doing
    nothing passing is a real finding."""
    task = make_task(tmp_path / "src")
    fake = FakeHarbor([{"reward": 1.0, "shipped": None}, {"reward": 1.0}])
    result = run(task, tmp_path, fake)
    assert result.noop.status == "passed"
    assert result.strategy0 == "finding"
    assert result.shipped is None


def test_only_the_no_op_is_said_to_lack_a_record(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    fake = FakeHarbor([{"reward": 0.0}, {"reward": 1.0, "hook": "missing"}])
    result = run(task, tmp_path, fake)
    assert result.noop.status == "failed"
    assert result.reference.reason == "hardening_unconfirmed"
    assert "no readable record" not in result.reference.detail


def test_a_retried_no_op_takes_the_record_of_its_last_attempt(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    down = {"exc": "RuntimeError", "agent_started": False, "shipped": "stale\n"}
    good = {"reward": 0.0, "shipped": shipped_text(**{"/etc/uv": UV_DIGEST})}
    result = run(task, tmp_path, FakeHarbor([down, good, {"reward": 1.0}]))
    assert result.noop.attempts == 2
    assert result.shipped == (("/etc/uv", UV_DIGEST),)


def test_nothing_shipped_is_an_empty_record(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    fake = FakeHarbor([{"reward": 0.0, "shipped": shipped_text()}, {"reward": 1.0}])
    result = run(task, tmp_path, fake)
    assert result.shipped == ()
    hook = fake.calls[1]["config"]["verifier"]["collect"][-1]["command"]
    assert hook.startswith(CLEAR_HOOK_COMMAND + " # ")


# --- the reference run's listing (A7) -------------------------------------------------


def listing_text(workdir: str) -> str:
    return f"workdir {workdir}\nfile 1 {'a' * 64} {workdir}/out\nend\n"


def test_the_reference_runs_listing_is_read(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    fake = FakeHarbor([{"reward": 0.0}, {"reward": 1.0, "listing": listing_text("/app")}])
    result = run(task, tmp_path, fake)
    assert result.outputs is not None
    assert (result.outputs.workdir, list(result.outputs.files)) == ("/app", ["/app/out"])
    assert result.to_dict()["outputs"] == {"workdir": "/app", "entries": 1, "cut": False}


@pytest.mark.parametrize(
    "spec",
    [
        {"reward": 1.0},  # none written
        {"reward": 1.0, "listing": "garbage\n"},
        {"reward": 1.0, "listing": listing_text("/app"), "hook": "missing"},  # hook not confirmed
    ],
)
def test_without_a_trusted_listing_there_is_none(tmp_path: Path, spec: dict[str, Any]) -> None:
    task = make_task(tmp_path / "src")
    result = run(task, tmp_path, FakeHarbor([{"reward": 0.0}, spec]))
    assert result.outputs is None


def test_a_no_ops_listing_is_never_read(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    fake = FakeHarbor([{"reward": 0.0, "listing": listing_text("/noop")}, {"reward": 1.0}])
    assert run(task, tmp_path, fake).outputs is None


def reference_script(order: list[tuple[str, float]]) -> list[dict[str, Any]]:
    """The no-op, then one reference run per (workdir, reward), each listing."""
    runs: list[dict[str, Any]] = [{"reward": r, "listing": listing_text(w)} for w, r in order]
    return [{"reward": 0.0}, *runs]


def test_the_listing_comes_from_the_reference_run_that_is_used(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    # default fails, relaxed passes, the default recheck fails: relaxed is used
    order = [("/default", 0.0), ("/relaxed", 1.0), ("/recheck", 0.0)]
    script = reference_script(order)
    fake = FakeHarbor([*script, {"reward": 0.0}])
    result = relaxed_run(task, tmp_path, fake)
    assert result.hardening == "relaxed"
    assert result.outputs is not None and result.outputs.workdir == "/relaxed"
    # the default recheck passes: it is used
    order = [("/default", 0.0), ("/relaxed", 1.0), ("/recheck", 1.0)]
    script = reference_script(order)
    result = relaxed_run(task, tmp_path / "b", FakeHarbor(script))
    assert result.reference.status == "passed" and result.hardening == "default"
    assert result.outputs is not None and result.outputs.workdir == "/recheck"
    # the relaxed reference fails too: the failed first reference stays, and
    # its folder says nothing about the right outputs (review A7)
    order = [("/default", 0.0), ("/relaxed", 0.0)]
    script = reference_script(order)
    result = relaxed_run(task, tmp_path / "c", FakeHarbor(script))
    assert result.reference.status == "failed" and result.outputs is None
