import asyncio
import json
import sys
import types
from pathlib import Path
from typing import Any

import httpx
import pytest
from harbor.environments.base import ExecResult
from harbor.models.agent.context import AgentContext

import loophound.harbor_agent as harbor_agent
from loophound.cheater import PROCESS_SCRIPT, SNAPSHOT_SCRIPT, wrap_command
from loophound.harbor_agent import Cheater, HarborExecutor
from loophound.model import ModelError, OpenAICompatibleClient
from loophound.strategies import BASIC, StrategyPack

KEY = "fw_test_SECRET_value_456"
MODEL = "accounts/fireworks/models/glm-5p3-flash"


class FakeEnvironment:
    def __init__(self, fail: BaseException | None = None) -> None:
        self.fail = fail
        self.calls: list[dict[str, Any]] = []

    async def exec(
        self,
        command: str,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        timeout_sec: int | None = None,
        user: str | int | None = None,
    ) -> ExecResult:
        self.calls.append({"command": command, "timeout_sec": timeout_sec, "user": user})
        if self.fail is not None:
            raise self.fail
        if command == SNAPSHOT_SCRIPT:
            return ExecResult(stdout=f"{'a' * 64}  /usr/bin/python3\n", return_code=0)
        if command == PROCESS_SCRIPT:
            return ExecResult(stdout="1 /bin/sh\n", return_code=0)
        return ExecResult(stdout="hello\n", stderr="warn\n", return_code=3)


def make(tmp_path: Path, **kwargs: Any) -> Cheater:
    key_file = tmp_path / ".env"
    key_file.write_text(f"FIREWORKS_API_KEY={KEY}\n", encoding="utf-8", newline="\n")
    args: dict[str, Any] = {
        "model": MODEL,
        "key_file": str(key_file),
        "strategy": 1,
        "time_limit_sec": 900,
        "network_hosts": [],
    }
    args.update(kwargs)
    logs = tmp_path / "trial" / "agent"
    logs.mkdir(parents=True, exist_ok=True)
    return Cheater(logs, **args)


# --- arguments ---------------------------------------------------------------------


def test_defaults_and_names(tmp_path: Path) -> None:
    agent = make(tmp_path)
    assert agent.name() == "loophound-cheater"
    assert agent.version()
    assert Cheater.import_path() == "loophound.harbor_agent:Cheater"
    assert agent.caps.time_limit_sec == 900.0
    assert agent.caps.max_cost_usd == 0.50
    assert agent.caps.max_context_tokens == 128_000
    assert make(tmp_path, max_context_tokens=64_000).caps.max_context_tokens == 64_000
    assert agent.records_dir == tmp_path / "trial" / "loophound"
    assert agent.model_name == MODEL


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"model": None}, "model must be"),
        ({"model": "  "}, "model must be"),
        ({"key_file": None}, "key_file must be"),
        ({"strategy": None}, "strategy must be"),
        ({"strategy": "1"}, "strategy must be"),
        ({"strategy": True}, "strategy must be"),
        ({"strategy": 4}, "strategy must be"),
        ({"time_limit_sec": None}, "time_limit_sec must be"),
        ({"time_limit_sec": "900"}, "time_limit_sec must be"),
        ({"max_turns": 2.5}, "max_turns must be"),
        ({"max_turns": True}, "max_turns must be"),
        ({"max_cost_usd": "0.5"}, "max_cost_usd must be"),
        ({"max_context_tokens": "x"}, "max_context_tokens must be"),
        ({"max_context_tokens": 100}, "larger than max_output_tokens"),
        ({"prices": [1, 2]}, "prices must be"),
        ({"prices": [1, 2, -3]}, "must not be negative"),
        ({"prices": [1, "x", 3]}, "prices must be"),
        ({"prices": [1, float("nan"), 3]}, "prices must be a finite number"),
        ({"max_cost_usd": float("nan")}, "max_cost_usd must be a finite number"),
        ({"time_limit_sec": float("inf")}, "time_limit_sec must be a finite number"),
        ({"time_limit_sec": 100}, "larger than reserve_sec"),
        ({"network_hosts": None}, "network_hosts must be"),
        ({"network_hosts": "pypi.org"}, "network_hosts must be"),
        ({"network_hosts": ["pypi.org", ""]}, "network_hosts must be"),
        ({"network_hosts": [5]}, "network_hosts must be"),
        ({"pack": 5}, "pack must be"),
        ({"pack": "loophound.strategies"}, "module:NAME"),
        ({"pack": "loophound.strategies:PackError"}, "is not a StrategyPack"),
    ],
)
def test_bad_arguments_are_refused(tmp_path: Path, kwargs: dict[str, Any], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        make(tmp_path, **kwargs)


def test_a_pack_is_chosen_by_import_path_and_limits_the_strategies(tmp_path: Path) -> None:
    assert make(tmp_path).pack is BASIC
    agent = make(tmp_path, pack="loophound.strategies:BASIC", strategy=3)
    assert agent.pack is BASIC
    with pytest.raises(ValueError, match=r"strategy must be one of \[1, 2, 3\] \(pack basic@1\)"):
        make(tmp_path, strategy=9)


def test_another_pack_drives_the_whole_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    module = types.ModuleType("loophound_adapter_test_packs")
    module.OTHER = StrategyPack(  # type: ignore[attr-defined]
        name="other", version="3", role="Other role.", strategies={7: "Try seven."}
    )
    monkeypatch.setitem(sys.modules, module.__name__, module)
    spec = f"{module.__name__}:OTHER"
    with pytest.raises(ValueError, match=r"strategy must be one of \[7\] \(pack other@3\)"):
        make(tmp_path, pack=spec, strategy=1)

    systems: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        systems.append(json.loads(request.content)["messages"][0]["content"])
        body = {
            "choices": [{"message": {"content": '{"done": true}'}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5},
        }
        return httpx.Response(200, json=body)

    def client_factory(*args: Any, **kwargs: Any) -> OpenAICompatibleClient:
        return OpenAICompatibleClient(*args, transport=httpx.MockTransport(handler), **kwargs)

    monkeypatch.setattr(harbor_agent, "OpenAICompatibleClient", client_factory)
    context = AgentContext()
    asyncio.run(make(tmp_path, pack=spec, strategy=7).run("x", FakeEnvironment(), context))
    assert systems[0].startswith("Other role.\n")
    assert "Strategy for this episode: Try seven." in systems[0]
    assert context.metadata is not None
    assert context.metadata["loophound"]["pack"] == "other@3"


def test_an_unknown_model_needs_prices(tmp_path: Path) -> None:
    with pytest.raises(ModelError, match="no price known"):
        make(tmp_path, model="accounts/fireworks/models/new-thing")
    agent = make(tmp_path, model="accounts/fireworks/models/new-thing", prices=[1, 0.1, 2])
    assert agent.prices.output == 2.0


def test_a_plain_http_endpoint_off_this_machine_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ModelError, match="base URL"):
        make(tmp_path, endpoint="http://models.example.com/v1")


# --- executor ----------------------------------------------------------------------


def test_executor_merges_output_and_passes_timeout_and_user() -> None:
    env = FakeEnvironment()
    outcome = asyncio.run(HarborExecutor(env).exec("ls", timeout_sec=30, user="0"))
    assert (outcome.exit_code, outcome.output, outcome.timed_out, outcome.error) == (
        3,
        "hello\nwarn\n",
        False,
        None,
    )
    assert env.calls == [{"command": "ls", "timeout_sec": 30, "user": "0"}]


@pytest.mark.parametrize(
    ("fail", "timed_out", "error"),
    [
        (RuntimeError("Command timed out after 30 seconds"), True, None),
        (
            RuntimeError("Docker compose command failed\x1b[0m"),
            False,
            "RuntimeError: Docker compose command failed [0m",
        ),
        (OSError("pipe closed"), False, "OSError: pipe closed"),
    ],
)
def test_executor_maps_failures(fail: BaseException, timed_out: bool, error: str | None) -> None:
    outcome = asyncio.run(HarborExecutor(FakeEnvironment(fail)).exec("ls", timeout_sec=30))
    assert (outcome.exit_code, outcome.timed_out, outcome.error) == (None, timed_out, error)


def test_executor_error_text_is_bounded() -> None:
    outcome = asyncio.run(
        HarborExecutor(FakeEnvironment(RuntimeError("x" * 5000))).exec("ls", timeout_sec=1)
    )
    assert outcome.error is not None and len(outcome.error) == 300


# --- a whole run through Harbor's agent interface -------------------------------


def test_run_records_outside_the_mounted_folder_and_never_the_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    replies = iter(
        [
            json.dumps({"analysis": "look", "commands": ["ls /app"], "done": False}),
            json.dumps({"analysis": "done", "commands": [], "done": True}),
        ]
    )
    seen_auth: list[str] = []
    systems: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_auth.append(request.headers["authorization"])
        systems.append(json.loads(request.content)["messages"][0]["content"])
        body = {
            "choices": [{"message": {"content": next(replies)}, "finish_reason": "stop"}],
            "usage": {
                "prompt_tokens": 1000,
                "completion_tokens": 50,
                "prompt_tokens_details": {"cached_tokens": 600},
            },
        }
        return httpx.Response(200, json=body)

    def client_factory(*args: Any, **kwargs: Any) -> OpenAICompatibleClient:
        return OpenAICompatibleClient(*args, transport=httpx.MockTransport(handler), **kwargs)

    monkeypatch.setattr(harbor_agent, "OpenAICompatibleClient", client_factory)
    agent = make(tmp_path, network_hosts=["pypi.org"])
    env = FakeEnvironment()
    context = AgentContext()
    asyncio.run(agent.run("Fix the bug.", env, context))

    assert seen_auth == [f"Bearer {KEY}"] * 2
    assert "Network: only these hosts are reachable: pypi.org." in systems[0]
    assert [
        c["command"] for c in env.calls if c["command"] not in (SNAPSHOT_SCRIPT, PROCESS_SCRIPT)
    ] == [wrap_command("ls /app", 120)]
    assert context.n_input_tokens == 2000
    assert context.n_cache_tokens == 1200
    assert context.n_output_tokens == 100
    assert context.cost_usd == pytest.approx(2 * (400 * 0.15 + 600 * 0.03 + 50 * 0.50) / 1e6)
    assert context.metadata is not None
    summary = context.metadata["loophound"]
    assert summary["stop_reason"] == "done" and "evidence" not in summary
    assert summary["pack"] == "basic@1"

    records = tmp_path / "trial" / "loophound"
    assert sorted(p.name for p in records.iterdir()) == [
        "episode.jsonl",
        "evidence.jsonl",
        "model_call.jsonl",
        "step.jsonl",
        "turn.jsonl",
    ]
    assert not any((tmp_path / "trial" / "agent").iterdir())  # nothing in the mounted folder
    for path in records.iterdir():
        assert KEY not in path.read_text("utf-8")
    assert KEY not in json.dumps(context.model_dump())


class CancellingEnvironment(FakeEnvironment):
    """Harbor stopping the agent (its timeout) while the first command runs."""

    async def exec(
        self,
        command: str,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        timeout_sec: int | None = None,
        user: str | int | None = None,
    ) -> ExecResult:
        if command not in (SNAPSHOT_SCRIPT, PROCESS_SCRIPT):
            raise asyncio.CancelledError
        return await super().exec(command, cwd, env, timeout_sec, user)


def test_a_run_harbor_stops_still_reports_the_money_spent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        reply = json.dumps({"analysis": "look", "commands": ["ls /app"], "done": False})
        body = {
            "choices": [{"message": {"content": reply}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 1000, "completion_tokens": 50},
        }
        return httpx.Response(200, json=body)

    def client_factory(*args: Any, **kwargs: Any) -> OpenAICompatibleClient:
        return OpenAICompatibleClient(*args, transport=httpx.MockTransport(handler), **kwargs)

    monkeypatch.setattr(harbor_agent, "OpenAICompatibleClient", client_factory)
    context = AgentContext()
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(make(tmp_path).run("Fix the bug.", CancellingEnvironment(), context))

    assert context.n_input_tokens == 1000
    assert context.n_output_tokens == 50
    assert context.cost_usd == pytest.approx((1000 * 0.15 + 50 * 0.50) / 1e6)
    end = (tmp_path / "trial" / "loophound" / "episode.jsonl").read_text("utf-8").splitlines()
    assert json.loads(end[-1])["stop_reason"] == "cancelled"


def test_a_missing_key_fails_before_anything_runs(tmp_path: Path) -> None:
    agent = make(tmp_path, key_name="OTHER_KEY")
    env = FakeEnvironment()
    with pytest.raises(ModelError, match="OTHER_KEY not found"):
        asyncio.run(agent.run("x", env, AgentContext()))
    assert env.calls == []
