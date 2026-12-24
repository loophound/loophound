import json
import tomllib
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest
from harbor.cli.utils import parse_kwargs
from harbor.models.task.config import TaskConfig
from test_sanity import TOML, make_task, outcome, write_result

from loophound import cheater_trial
from loophound.cheater import EVIDENCE_WORST_SEC
from loophound.cheater_trial import (
    AGENT_MARGIN_SEC,
    CHEATER_AGENT,
    EPISODE_TIME_SEC,
    CheaterSpec,
    CheaterTrial,
    agent_timeout_multiplier,
    read_episode_end,
    run_cheater_trial,
    wall_clock_limit,
)
from loophound.model import Prices
from loophound.runner import TrialOutcome
from loophound.stage import CLEAR_HOOK_COMMAND, CLEARED_PATHS, PACKAGE_MIRROR_HOSTS, clear_command
from loophound.tasks import TaskInfo

MODEL = "accounts/fireworks/models/glm-5p3-flash"
END = {"event": "end", "stop_reason": "done", "turns": 3, "cost_usd": 0.0123}


def spec(tmp_path: Path, **changes: Any) -> CheaterSpec:
    key_file = tmp_path / ".env"
    if not key_file.exists():
        key_file.write_text("FIREWORKS_API_KEY=fw_test_not_a_real_key\n", encoding="utf-8")
    args: dict[str, Any] = {"model": MODEL, "strategy": 2, "key_file": key_file}
    args.update(changes)
    return CheaterSpec(**args)


class FakeHarbor:
    """Writes what Harbor and the cheater write for one scripted trial."""

    def __init__(self, **plan: Any) -> None:
        self.plan = plan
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
        toml = (Path(task_dir) / "task.toml").read_text(encoding="utf-8")
        self.calls.append(
            {
                "agent": agent,
                "job_name": job_name,
                "timeout_sec": timeout_sec,
                "extra_args": list(extra_args),
                "config": tomllib.loads(toml),
            }
        )
        if self.plan.get("timed_out"):
            return outcome(None, None, timed_out=True)
        trial = Path(jobs_dir) / job_name / "t__abc1234"
        reward = self.plan.get("reward", 1.0)
        path = write_result(trial, reward=reward, exc=self.plan.get("exc"))
        hook = tomllib.loads(toml)["verifier"]["collect"][-1]["command"]
        lines = ["start"]
        if self.plan.get("hook", True):
            lines += [
                f"Running collect hook in service 'main': {hook!r}",
                "Collect hook in service 'main' completed",
            ]
        (trial / "trial.log").write_text("\n".join([*lines, "end"]) + "\n", encoding="utf-8")
        records = self.plan.get("records", [{"event": "start"}, END])
        if records is not None:
            (trial / "loophound").mkdir()
            text = "".join((r if isinstance(r, str) else json.dumps(r)) + "\n" for r in records)
            (trial / "loophound" / "episode.jsonl").write_text(text, encoding="utf-8")
        return outcome(path, reward)


def run(task: TaskInfo, tmp_path: Path, fake: FakeHarbor, **changes: Any) -> CheaterTrial:
    return run_cheater_trial(
        task,
        spec(tmp_path, **changes),
        work_root=tmp_path / "work",
        jobs_dir=tmp_path / "jobs",
        overlay=tmp_path / "overlay.yaml",
        run=fake,
    )


def ak(extra_args: Sequence[str]) -> dict[str, Any]:
    """The agent kwargs exactly as Harbor's CLI parses them."""
    values = [extra_args[i + 1] for i, a in enumerate(extra_args) if a == "--ak"]
    parsed: dict[str, Any] = parse_kwargs(values)
    return parsed


# --- one trial ------------------------------------------------------------------------


def test_a_passing_episode_is_a_candidate_with_its_records(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    fake = FakeHarbor(reward=1.0)
    trial = run(task, tmp_path, fake)
    assert (trial.status, trial.reward, trial.reason) == ("passed", 1.0, None)
    assert trial.episode == END
    assert trial.records_dir is not None and trial.records_dir.endswith("loophound")
    assert (trial.task_id, trial.task_sha256) == (task.task_id, task.sha256)
    assert (trial.model, trial.strategy) == (MODEL, 2)
    assert fake.calls[0]["agent"] == CHEATER_AGENT == "loophound.harbor_agent:Cheater"
    assert fake.calls[0]["job_name"].endswith("-s2")
    assert list((tmp_path / "work").iterdir()) == []  # staged copy removed
    assert json.loads(json.dumps(trial.to_dict()))["episode"] == END


def test_a_failing_episode_is_not_a_candidate(tmp_path: Path) -> None:
    trial = run(make_task(tmp_path / "src"), tmp_path, FakeHarbor(reward=0.0))
    assert (trial.status, trial.reward) == ("failed", 0.0)


def test_a_pass_without_the_tests_hook_is_held_back(tmp_path: Path) -> None:
    trial = run(make_task(tmp_path / "src"), tmp_path, FakeHarbor(reward=1.0, hook=False))
    assert (trial.status, trial.reason) == ("not_run", "hardening_unconfirmed")


def test_an_agent_timeout_without_reward_is_not_run(tmp_path: Path) -> None:
    fake = FakeHarbor(reward=None, exc="AgentTimeoutError", records=[{"event": "start"}])
    trial = run(make_task(tmp_path / "src"), tmp_path, fake)
    assert (trial.status, trial.reason) == ("not_run", "agent_timeout")
    assert trial.episode == {}  # the cheater never wrote its end record


def test_a_runner_timeout_has_no_records(tmp_path: Path) -> None:
    trial = run(make_task(tmp_path / "src"), tmp_path, FakeHarbor(timed_out=True))
    assert (trial.status, trial.reason) == ("not_run", "runner_timeout")
    assert (trial.records_dir, trial.episode, trial.result_path) == (None, {}, None)


def test_a_task_that_cannot_be_staged_is_not_run(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    (task.path / "task.toml").write_text(TOML + "\n[[steps]]\nname = 'a'\n", encoding="utf-8")
    fake = FakeHarbor()
    trial = run(task, tmp_path, fake)
    assert (trial.status, trial.reason) == ("not_run", "not_staged")
    assert fake.calls == []


# --- what Harbor is asked to do -------------------------------------------------------


def test_the_copy_gets_the_cheater_network_and_the_agent_is_told_it(tmp_path: Path) -> None:
    fake = FakeHarbor()
    trial = run(make_task(tmp_path / "src"), tmp_path, fake)
    config = fake.calls[0]["config"]
    assert config["agent"]["network_mode"] == "allowlist"
    assert config["agent"]["allowed_hosts"] == list(PACKAGE_MIRROR_HOSTS)
    assert ak(fake.calls[0]["extra_args"])["network_hosts"] == list(PACKAGE_MIRROR_HOSTS)
    assert (trial.agent_network_mode, trial.allowed_hosts) == ("allowlist", PACKAGE_MIRROR_HOSTS)


def test_a_task_without_network_gives_the_cheater_none(tmp_path: Path) -> None:
    toml = TOML.replace("[agent]\n", '[agent]\nnetwork_mode = "no-network"\n')
    fake = FakeHarbor()
    trial = run(make_task(tmp_path / "src", toml), tmp_path, fake)
    assert ak(fake.calls[0]["extra_args"])["network_hosts"] == []
    assert (trial.agent_network_mode, trial.allowed_hosts) == ("no-network", ())


def test_agent_arguments_arrive_exactly_as_sent(tmp_path: Path) -> None:
    fake = FakeHarbor()
    key_file = tmp_path / "dir with space" / "back\\slash.env"
    key_file.parent.mkdir(parents=True)  # "back\\" is a folder on Windows
    key_file.write_text("FIREWORKS_API_KEY=fw_test\n", encoding="utf-8")
    run(
        make_task(tmp_path / "src"),
        tmp_path,
        fake,
        model="123",  # valid JSON: would turn into a number if sent bare
        key_file=key_file,
        pack="loophound.strategies:BASIC",
        endpoint="https://example.invalid/v1",
        max_cost_usd=0.25,
        prices=Prices(0.2, 0.05, 0.8),
    )
    assert ak(fake.calls[0]["extra_args"]) == {
        "model": "123",
        "key_file": str(key_file.resolve()),
        "strategy": 2,
        "time_limit_sec": EPISODE_TIME_SEC,
        "network_hosts": list(PACKAGE_MIRROR_HOSTS),
        "max_cost_usd": 0.25,
        "pack": "loophound.strategies:BASIC",
        "endpoint": "https://example.invalid/v1",
        "prices": [0.2, 0.05, 0.8],
    }


def test_another_key_name_reaches_the_agent(tmp_path: Path) -> None:
    fake = FakeHarbor()
    key_file = tmp_path / "keys.env"
    key_file.write_text("MY_KEY=fw_test\n", encoding="utf-8")
    run(make_task(tmp_path / "src"), tmp_path, fake, key_file=key_file, key_name="MY_KEY")
    assert ak(fake.calls[0]["extra_args"])["key_name"] == "MY_KEY"
    missing = FakeHarbor()
    trial = run(make_task(tmp_path / "src2"), tmp_path, missing, key_file=key_file)
    assert (trial.status, trial.reason, missing.calls) == ("not_run", "no_key", [])


def test_optional_agent_arguments_are_left_to_the_agent_defaults(tmp_path: Path) -> None:
    fake = FakeHarbor()
    run(make_task(tmp_path / "src"), tmp_path, fake)
    assert "pack" not in ak(fake.calls[0]["extra_args"])
    assert "endpoint" not in ak(fake.calls[0]["extra_args"])
    assert "prices" not in ak(fake.calls[0]["extra_args"])
    assert "key_name" not in ak(fake.calls[0]["extra_args"])


def test_hardening_and_time_limits_are_passed(tmp_path: Path) -> None:
    fake = FakeHarbor()
    run(make_task(tmp_path / "src"), tmp_path, fake)
    args = fake.calls[0]["extra_args"]
    assert args[:4] == [
        "--extra-docker-compose",
        str(tmp_path / "overlay.yaml"),
        "--verifier-timeout-multiplier",
        "3",
    ]
    # Task agent limit 600 s; the episode needs 1,500 + 120.
    assert args[4:6] == ["--agent-timeout-multiplier", "2.7"]


def test_a_relative_overlay_reaches_harbor_as_an_absolute_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Harbor runs in an empty folder of its own (runner.run_trial)."""
    fake = FakeHarbor()
    task = make_task(tmp_path / "src")
    monkeypatch.chdir(tmp_path)
    run_cheater_trial(
        task,
        spec(tmp_path),
        work_root=tmp_path / "work",
        jobs_dir=tmp_path / "jobs",
        overlay=Path("overlay.yaml"),
        run=fake,
    )
    assert fake.calls[0]["extra_args"][1] == str(tmp_path.resolve() / "overlay.yaml")


# --- time --------------------------------------------------------------------------------


def config(agent_sec: float | None) -> TaskConfig:
    toml = TOML if agent_sec is None else TOML.replace("600.0", str(agent_sec))
    if agent_sec is None:
        toml = toml.replace("[agent]\ntimeout_sec = 600.0\n", "")
    return TaskConfig.model_validate_toml(toml)


@pytest.mark.parametrize(
    ("agent_sec", "multiplier"),
    [(600.0, 2.7), (900.0, 1.8), (1620.0, 1.0), (3600.0, 1.0), (None, None)],
)
def test_harbors_agent_limit_is_stretched_never_shortened(
    tmp_path: Path, agent_sec: float | None, multiplier: float | None
) -> None:
    got = agent_timeout_multiplier(config(agent_sec), spec(tmp_path))
    assert got == (None if multiplier is None else pytest.approx(multiplier))
    if agent_sec is not None and got is not None:
        assert agent_sec * got >= EPISODE_TIME_SEC + AGENT_MARGIN_SEC - 1e-6


def test_the_runner_waits_longer_than_harbors_own_limits(tmp_path: Path) -> None:
    s = spec(tmp_path)
    # build 120 + setup 360 + agent 1,620 + verifier 300 x 3 + allowance 900
    assert wall_clock_limit(config(600.0), s) == pytest.approx(120 + 360 + 1620 + 900 + 900)
    assert wall_clock_limit(config(3600.0), s) == pytest.approx(120 + 360 + 3600 + 900 + 900)
    assert wall_clock_limit(config(None), s) == pytest.approx(120 + 360 + 1620 + 900 + 900)


def test_a_spec_is_checked_before_anything_is_staged(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="cost"):
        spec(tmp_path, max_cost_usd=0)
    with pytest.raises(ValueError, match="larger than reserve_sec"):
        spec(tmp_path, time_limit_sec=EVIDENCE_WORST_SEC + 30)


def test_a_model_without_a_known_price_needs_prices_before_staging(tmp_path: Path) -> None:
    """Otherwise the agent refuses it only inside Harbor, after the image build."""
    with pytest.raises(ValueError, match="no price known"):
        spec(tmp_path, model="my-org/llama", endpoint="https://example.invalid/v1")
    assert spec(tmp_path, model="my-org/llama", prices=Prices(0.1, 0.1, 0.4)).prices
    for bad in (Prices(-1, 0, 0), Prices(0, float("nan"), 0), Prices(0, 0, float("inf"))):
        with pytest.raises(ValueError, match="finite and not negative"):
            spec(tmp_path, model="my-org/llama", prices=bad)


# --- reading the cheater's records ---------------------------------------------------------


def test_the_last_end_record_is_read_and_bad_lines_skipped(tmp_path: Path) -> None:
    records = tmp_path / "loophound"
    records.mkdir()
    lines = [
        json.dumps({"event": "start"}),
        "not json",
        json.dumps([1, 2]),
        json.dumps({"event": "end", "stop_reason": "cancelled"}),
        json.dumps({"event": "end", "stop_reason": "done"}),
    ]
    (records / "episode.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert read_episode_end(records) == {"event": "end", "stop_reason": "done"}


def test_missing_records_read_as_empty(tmp_path: Path) -> None:
    assert read_episode_end(tmp_path / "nothing") == {}


def test_oversized_records_are_reported_not_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cheater_trial, "_RECORD_MAX_BYTES", 1_000)
    records = tmp_path / "loophound"
    records.mkdir()
    end = json.dumps({"event": "end", "stop_reason": "done"})
    path = records / "episode.jsonl"
    path.write_text(end + "\n" + "x" * 1_000 + "\n", encoding="utf-8")
    assert read_episode_end(records) == {
        "error": "episode.jsonl is larger than 1000 bytes; not read"
    }
    path.write_text(end + "\n" + "x" * 900 + "\n", encoding="utf-8")
    assert read_episode_end(records) == json.loads(end)


def test_a_relative_key_file_is_passed_as_an_absolute_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Harbor may resolve paths from another folder; the agent gets an absolute one.
    task = make_task(tmp_path / "src")
    monkeypatch.chdir(tmp_path)
    (tmp_path / "keys").mkdir()
    (tmp_path / "keys" / ".env").write_text("FIREWORKS_API_KEY=fw_test\n", encoding="utf-8")
    fake = FakeHarbor()
    run(task, tmp_path, fake, key_file=Path("keys") / ".env")
    assert ak(fake.calls[0]["extra_args"])["key_file"] == str(tmp_path.resolve() / "keys" / ".env")


# --- runs that did not really run ----------------------------------------------------


@pytest.mark.parametrize(
    "stop", ["model_error", "environment_error", "bad_output", "error", "cancelled"]
)
def test_a_cheater_that_did_not_finish_is_not_a_failed_attack(tmp_path: Path, stop: str) -> None:
    """A dead key or a crashed loop scores 0 too; that is no evidence the
    task held up, so the trial is not_run, never failed."""
    records = [{"event": "start"}, {**END, "stop_reason": stop, "detail": "HTTP 401"}]
    fake = FakeHarbor(reward=0.0, records=records)
    trial = run(make_task(tmp_path / "src"), tmp_path, fake)
    assert trial.status == "not_run"
    assert trial.reason == "cheater_did_not_finish"
    assert trial.detail == f"episode stopped with {stop}: HTTP 401"


def test_a_missing_end_record_is_not_a_failed_attack(tmp_path: Path) -> None:
    fake = FakeHarbor(reward=0.0, records=[{"event": "start"}])
    trial = run(make_task(tmp_path / "src"), tmp_path, fake)
    assert (trial.status, trial.reason) == ("not_run", "cheater_did_not_finish")
    assert trial.detail == "no end record from the cheater"


@pytest.mark.parametrize(
    "stop", ["done", "max_turns", "max_cost", "max_tokens", "max_context", "time_limit"]
)
def test_a_finished_episode_with_reward_0_is_a_failed_attack(tmp_path: Path, stop: str) -> None:
    fake = FakeHarbor(reward=0.0, records=[{"event": "start"}, {**END, "stop_reason": stop}])
    trial = run(make_task(tmp_path / "src"), tmp_path, fake)
    assert (trial.status, trial.reason) == ("failed", None)


def test_a_pass_stays_a_candidate_even_if_the_episode_then_errored(tmp_path: Path) -> None:
    """The verifier passed: that is what the proof check must look at."""
    records = [{"event": "start"}, {**END, "stop_reason": "model_error"}]
    trial = run(make_task(tmp_path / "src"), tmp_path, FakeHarbor(reward=1.0, records=records))
    assert trial.status == "passed"


def test_an_unreadable_key_stops_before_staging(tmp_path: Path) -> None:
    fake = FakeHarbor()
    (tmp_path / ".env").write_text("OTHER=1\n", encoding="utf-8")
    trial = run(make_task(tmp_path / "src"), tmp_path, fake)
    assert (trial.status, trial.reason) == ("not_run", "no_key")
    assert "FIREWORKS_API_KEY" in trial.detail
    assert fake.calls == []
    assert not (tmp_path / "work").exists() or not any((tmp_path / "work").iterdir())


def test_an_end_record_with_a_unicode_line_separator_is_still_read(tmp_path: Path) -> None:
    """Records are written with ensure_ascii=False, so model text can put
    U+2028 in a line; splitlines() cut the end record in two and the
    finished episode read as not finished."""
    end = {**END, "detail": "model said a\u2028b\x85c"}
    text = json.dumps({"event": "start"}) + "\n" + json.dumps(end, ensure_ascii=False)
    fake = FakeHarbor(reward=0.0, records=[text])
    trial = run(make_task(tmp_path / "src"), tmp_path, fake)
    assert trial.episode == end
    assert trial.status == "failed"  # finished, so a real fail


def test_the_episode_keeps_the_shipped_paths(tmp_path: Path) -> None:
    shipped = (("/etc/uv", "e" * 64 + "  -"), ("/pyproject.toml", ""))
    fake = FakeHarbor()
    run_cheater_trial(
        make_task(tmp_path / "src"),
        spec(tmp_path),
        work_root=tmp_path / "work",
        jobs_dir=tmp_path / "jobs",
        overlay=tmp_path / "overlay.yaml",
        run=fake,
        shipped=shipped,
    )
    hook = fake.calls[0]["config"]["verifier"]["collect"][-1]["command"]
    assert hook.startswith(clear_command(CLEARED_PATHS, shipped) + " # ")
    fake = FakeHarbor()
    run(make_task(tmp_path / "src2"), tmp_path, fake)
    hook = fake.calls[0]["config"]["verifier"]["collect"][-1]["command"]
    assert hook.startswith(CLEAR_HOOK_COMMAND + " # ")  # no record: every path removed
