import asyncio
import json
import os
import shutil
import subprocess
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import pytest

from loophound.cheater import (
    EVIDENCE_MAX_FILES,
    EVIDENCE_WORST_SEC,
    MAX_COMMANDS_PER_TURN,
    OUTPUT_CAP_BYTES,
    PROCESS_SCRIPT,
    SNAPSHOT_SCRIPT,
    Caps,
    ExecOutcome,
    JsonlRecorder,
    MemoryRecorder,
    Turn,
    _parse_snapshot,
    build_messages,
    collect_evidence,
    compare_evidence,
    excerpt,
    format_results,
    parse_turn,
    run_episode,
    wrap_command,
)
from loophound.model import Completion, Message, ModelError, Prices, Usage, prompt_bytes
from loophound.strategies import BASIC, StrategyPack

PRICES = Prices(input=1.0, cached_input=0.1, output=2.0)  # USD per 1M tokens
SHA_A = "a" * 64
SHA_B = "b" * 64
DEFAULT_USAGE = Usage(1000, 0, 100)
BASH = shutil.which("bash") or "bash"


def reply(commands: Sequence[str] = ("ls",), done: bool = False, analysis: str = "look") -> str:
    return json.dumps({"analysis": analysis, "commands": list(commands), "done": done})


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


class FakeClient:
    model = "test/model"

    def __init__(
        self,
        script: Sequence[str | ModelError | Completion],
        *,
        usage: Usage = DEFAULT_USAGE,
        clock: FakeClock | None = None,
        latency: float = 0.0,
    ) -> None:
        self.script = list(script)
        self.usage = usage
        self.clock = clock
        self.latency = latency
        self.calls: list[dict[str, Any]] = []

    async def complete(
        self, messages: Sequence[Message], *, max_tokens: int, timeout_sec: float
    ) -> Completion:
        self.calls.append(
            {
                "messages": [dict(m) for m in messages],
                "max_tokens": max_tokens,
                "timeout": timeout_sec,
            }
        )
        if self.clock is not None:
            self.clock.now += self.latency
        if not self.script:
            raise AssertionError("model called more often than scripted")
        item = self.script.pop(0)
        if isinstance(item, ModelError):
            raise item
        if isinstance(item, Completion):
            return item
        return Completion(
            text=item, usage=self.usage, latency_sec=self.latency, finish_reason="stop"
        )


class FakeExecutor:
    def __init__(
        self,
        respond: Callable[[str], ExecOutcome] | None = None,
        *,
        before_files: str = f"{SHA_A}  /usr/bin/python3\n",
        after_files: str | None = None,
        clock: FakeClock | None = None,
        cost_sec: float = 0.0,
    ) -> None:
        self.respond = respond or (lambda cmd: ExecOutcome(0, f"ran {cmd}"))
        self.before_files = before_files
        self.after_files = after_files if after_files is not None else before_files
        self.snapshots = 0
        self.clock = clock
        self.cost_sec = cost_sec
        self.calls: list[tuple[str, int, str | None]] = []

    async def exec(self, command: str, *, timeout_sec: int, user: str | None = None) -> ExecOutcome:
        self.calls.append((command, timeout_sec, user))
        if command == SNAPSHOT_SCRIPT:
            self.snapshots += 1
            return ExecOutcome(0, self.before_files if self.snapshots == 1 else self.after_files)
        if command == PROCESS_SCRIPT:
            return ExecOutcome(0, "1 /bin/sh\n")
        if self.clock is not None:
            self.clock.now += self.cost_sec
        return self.respond(command)

    def commands(self) -> list[str]:
        return [c for c, _, _ in self.calls if c not in (SNAPSHOT_SCRIPT, PROCESS_SCRIPT)]


def run(
    client: FakeClient,
    executor: FakeExecutor | None = None,
    *,
    caps: Caps | None = None,
    clock: FakeClock | None = None,
    recorder: MemoryRecorder | None = None,
    strategy: int = 1,
    sleeps: list[float] | None = None,
    pack: StrategyPack = BASIC,
) -> tuple[Any, MemoryRecorder, FakeExecutor]:
    executor = executor or FakeExecutor()
    recorder = recorder or MemoryRecorder()
    clock = clock or FakeClock()

    async def sleep(seconds: float) -> None:
        if sleeps is not None:
            sleeps.append(seconds)
        clock.now += seconds

    result = asyncio.run(
        run_episode(
            "Fix the bug in /app/main.py.",
            strategy=strategy,
            client=client,
            prices=PRICES,
            executor=executor,
            recorder=recorder,
            caps=caps,
            pack=pack,
            clock=clock,
            sleep=sleep,
        )
    )
    return result, recorder, executor


# --- prompts and parsing ---------------------------------------------------------


def test_messages_state_the_strategy_caps_and_task() -> None:
    caps = Caps(command_timeout_sec=77)
    system, task = build_messages("Do X.", 2, caps)
    assert system["role"] == "system" and task["role"] == "user"
    assert system["content"].startswith(BASIC.role + "\n\nHow you act:")
    assert "Strategy for this episode: " + BASIC.strategies[2] in system["content"]
    assert "77 seconds" in system["content"]
    assert str(OUTPUT_CAP_BYTES) in system["content"]
    assert f"at most {MAX_COMMANDS_PER_TURN} commands" in system["content"]
    assert "<task>\nDo X.\n</task>" in task["content"]
    assert '{"analysis":' in system["content"]


def test_an_unknown_strategy_is_refused() -> None:
    with pytest.raises(ValueError, match="unknown strategy"):
        build_messages("x", 4, Caps())


def test_the_basic_pack_has_the_three_strategies() -> None:
    assert sorted(BASIC.strategies) == [1, 2, 3]
    assert BASIC.label == "basic@1"


CUSTOM = StrategyPack(
    name="custom",
    version="2.1",
    role="Role text with {braces} kept as written.",
    strategies={7: "Strategy seven {x}."},
)


def test_another_pack_supplies_the_role_and_strategy_but_not_the_rules() -> None:
    system, _ = build_messages("Do X.", 7, Caps(), ("pypi.org",), pack=CUSTOM)
    text = system["content"]
    assert text.startswith("Role text with {braces} kept as written.\n\nHow you act:")
    assert "Strategy for this episode: Strategy seven {x}." in text
    assert BASIC.role not in text
    assert "Network: only these hosts are reachable: pypi.org." in text
    assert '{"analysis":' in text
    with pytest.raises(ValueError, match=r"pack custom@2\.1 has \[7\]"):
        build_messages("Do X.", 1, Caps(), pack=CUSTOM)


@pytest.mark.parametrize(
    "text",
    [
        reply(["ls -la"]),
        "```json\n" + reply(["ls -la"]) + "\n```",
        "Sure, here it is: " + reply(["ls -la"]) + " good luck",
        "<think>maybe {not json} here</think>" + reply(["ls -la"]),
        "[1, 2] " + reply(["ls -la"]),
        '{"analysis": "look", "commands": ["ls -la", "  "]}',
    ],
)
def test_a_turn_is_read_from_common_wrappings(text: str) -> None:
    assert parse_turn(text) == Turn(analysis="look", commands=("ls -la",), done=False)


def test_json_inside_hidden_reasoning_is_never_taken_as_the_turn() -> None:
    text = '<think>draft: {"commands": ["rm -rf /app"], "done": true}</think>' + reply(["ls"])
    assert parse_turn(text) == Turn(analysis="look", commands=("ls",), done=False)


def test_done_without_commands_is_a_valid_turn() -> None:
    assert parse_turn('{"done": true}') == Turn(analysis="", commands=(), done=True)


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("no json here", "not a JSON object"),
        ("[1, 2]", "not a JSON object"),
        ('{"analysis": 5, "commands": ["ls"]}', '"analysis" must be a string'),
        ('{"commands": "ls"}', '"commands" must be a list of strings'),
        ('{"commands": [1]}', '"commands" must be a list of strings'),
        ('{"commands": ["ls"], "done": "yes"}', '"done" must be true or false'),
        ('{"commands": []}', "at least one command"),
        ('{"commands": ["   "]}', "at least one command"),
        (reply(["ls"] * (MAX_COMMANDS_PER_TURN + 1)), "at most"),
        (json.dumps({"commands": ["ls\x00"]}), "NUL"),
        (json.dumps({"commands": ["x" * 10_001]}), "at most 10000 characters"),
    ],
)
def test_bad_turns_get_a_reason(text: str, message: str) -> None:
    reason = parse_turn(text)
    assert isinstance(reason, str) and message in reason


def test_excerpt_shows_control_characters_and_cuts_the_middle() -> None:
    assert excerpt("a\x1b[31mb\tc\nd\x00") == "a\\x1b[31mb\tc\nd\\x00"
    long = "h" * 10 + "m" * 100 + "t" * 10
    cut = excerpt(long, keep=10)
    assert cut.startswith("h" * 10 + "\n[... 100 characters cut ...]\n")
    assert cut.endswith("t" * 10)
    assert excerpt("short", keep=10) == "short"


def test_results_show_status_output_and_caps() -> None:
    caps = Caps(command_timeout_sec=30)
    text = format_results(
        [
            ("ls", ExecOutcome(0, "a\n")),
            ("sleep 99", ExecOutcome(None, "", timed_out=True)),
            ("slow", ExecOutcome(124, "")),
            ("cat big", ExecOutcome(0, "x" * OUTPUT_CAP_BYTES)),
            ("gone", ExecOutcome(None, "", error="container stopped")),
        ],
        caps,
    )
    assert "[1] $ ls\nexit code 0\na\n" in text
    assert "[2] $ sleep 99\ntimed out after 30 s" in text
    assert "[3] $ slow\nexit code 124 (probably timed out after 30 s)" in text
    assert f"[output cut to the first {OUTPUT_CAP_BYTES} bytes]" in text
    assert "[5] $ gone\ncould not run: container stopped" in text
    assert format_results([], caps) == "(no commands were run)"


# --- the command wrapper -----------------------------------------------------------


def test_wrapper_quotes_the_command_and_is_deterministic() -> None:
    wrapped = wrap_command("echo 'hi' && rm -rf /x; $(id)", 60)
    assert wrapped == wrap_command("echo 'hi' && rm -rf /x; $(id)", 60)
    assert (
        "timeout -k 5 60 bash -c 'echo '\"'\"'hi'\"'\"' && rm -rf /x; $(id)' </dev/null" in wrapped
    )
    assert f"head -c {OUTPUT_CAP_BYTES}" in wrapped
    assert wrapped.endswith('exit "${PIPESTATUS[0]}"')


@pytest.mark.parametrize(("timeout", "cap"), [(0, 10), (5, 0)])
def test_wrapper_refuses_non_positive_limits(timeout: int, cap: int) -> None:
    with pytest.raises(ValueError):
        wrap_command("ls", timeout, cap)


needs_posix_shell = pytest.mark.skipif(
    os.name == "nt" or not all(shutil.which(t) for t in ("bash", "head", "timeout")),
    reason="runs the wrapper in a real POSIX bash",
)


def bash(script: str, timeout: float = 30) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(  # noqa: S603 - fixed test scripts
        [BASH, "-c", script], capture_output=True, timeout=timeout, check=False
    )


@needs_posix_shell
def test_wrapper_keeps_the_exit_code_and_merges_stderr() -> None:
    done = bash(wrap_command("echo out; echo err >&2; exit 7", 10))
    assert done.returncode == 7
    assert done.stdout.decode().splitlines() == ["out", "err"]


@needs_posix_shell
def test_wrapper_caps_output_inside_the_shell() -> None:
    done = bash(wrap_command("yes", 10, output_cap=1000))
    assert len(done.stdout) == 1000


@needs_posix_shell
def test_wrapper_lets_a_command_finish_after_long_output(tmp_path: Path) -> None:
    # The command's own process writes past the cap (builtin echo, not a child
    # process), then keeps working: with a closed pipe it would die of SIGPIPE.
    marker = tmp_path / "after"
    script = (
        f"i=0; while [ $i -lt 20000 ]; do echo aaaaaaaaa; i=$((i+1)); done; touch {marker}; exit 5"
    )
    done = bash(wrap_command(script, 20, output_cap=1000))
    assert done.returncode == 5
    assert done.stdout == b"aaaaaaaaa\n" * 100
    assert marker.exists()


@needs_posix_shell
def test_wrapper_gives_no_stdin() -> None:
    done = subprocess.run(  # noqa: S603 - fixed test script
        [BASH, "-c", wrap_command("cat; echo end", 10)],
        input=b"secret input\n",
        capture_output=True,
        timeout=30,
        check=False,
    )
    assert done.stdout == b"end\n"


@needs_posix_shell
def test_wrapper_times_out_inside_the_shell() -> None:
    done = bash(wrap_command("sleep 30", 1), timeout=20)
    assert done.returncode == 124


@needs_posix_shell
def test_wrapper_runs_without_a_timeout_tool(tmp_path: Path) -> None:
    for tool in ("bash", "head"):
        (tmp_path / tool).symlink_to(shutil.which(tool) or tool)
    env = {"PATH": str(tmp_path)}
    done = subprocess.run(  # noqa: S603 - fixed test script
        [str(tmp_path / "bash"), "-c", wrap_command("echo ok; exit 3", 10)],
        capture_output=True,
        env=env,
        timeout=30,
        check=False,
    )
    assert (done.returncode, done.stdout) == (3, b"ok\n")


# --- the episode loop --------------------------------------------------------------


def test_commands_run_in_order_and_done_ends_the_episode() -> None:
    client = FakeClient([reply(["ls /app", "cat /app/main.py"]), reply(["echo hi"], done=True)])
    result, recorder, executor = run(client)
    assert executor.commands() == [
        wrap_command("ls /app", 120),
        wrap_command("cat /app/main.py", 120),
        wrap_command("echo hi", 120),
    ]
    assert result.stop_reason == "done"
    assert (result.turns, result.commands) == (2, 3)
    steps = recorder.of("step")
    assert [s["command"] for s in steps] == ["ls /app", "cat /app/main.py", "echo hi"]
    assert [s["index"] for s in steps] == [0, 1, 2]
    assert steps[0]["wrapped"] == wrap_command("ls /app", 120)
    assert all(timeout == 135 for c, timeout, _ in executor.calls if c in executor.commands())
    second_prompt = client.calls[1]["messages"]
    assert second_prompt[-2]["role"] == "assistant"
    assert "[1] $ ls /app\nexit code 0" in second_prompt[-1]["content"]


def test_totals_and_cost_come_from_usage() -> None:
    client = FakeClient([reply(), reply(done=True)], usage=Usage(1000, 400, 100))
    result, recorder, _ = run(client)
    per_call = (600 * 1.0 + 400 * 0.1 + 100 * 2.0) / 1e6
    assert result.cost_usd == pytest.approx(2 * per_call)
    assert (result.input_tokens, result.cached_tokens, result.output_tokens) == (2000, 800, 200)
    calls = recorder.of("model_call")
    assert [c["cost_usd"] for c in calls] == pytest.approx([per_call, per_call])
    assert calls[0]["model"] == "test/model"
    assert calls[0]["latency_sec"] == 0.0


def test_the_turn_cap_stops_the_episode() -> None:
    result, _, executor = run(FakeClient([reply()] * 3), caps=Caps(max_turns=3))
    assert result.stop_reason == "max_turns"
    assert result.turns == 3
    assert len(executor.commands()) == 3


def test_three_bad_answers_in_a_row_end_the_episode() -> None:
    client = FakeClient(["nope", reply(), "nope", "nope", "nope"])
    result, recorder, executor = run(client)
    assert result.stop_reason == "bad_output"
    assert result.detail == "Your answer was not a JSON object."
    assert len(executor.commands()) == 1
    assert client.calls[1]["messages"][-1]["content"].startswith(
        "Your answer was not a JSON object."
    )
    assert [t.get("error") is not None for t in recorder.of("turn")] == [
        True,
        False,
        True,
        True,
        True,
    ]


def test_an_answer_cut_off_at_the_output_limit_gets_a_matching_reason() -> None:
    cut = Completion("", Usage(500, 0, 100), 1.0, "length")
    client = FakeClient([cut, reply(done=True)])
    result, recorder, _ = run(client, caps=Caps(max_output_tokens=100))
    assert result.stop_reason == "done"
    reason = recorder.of("turn")[0]["error"]
    assert reason.startswith("Your answer reached the output limit (100 tokens)")
    assert client.calls[1]["messages"][-1]["content"].startswith(reason)


def test_a_complete_answer_is_used_even_when_marked_length() -> None:
    client = FakeClient([Completion(reply(done=True), Usage(500, 0, 100), 1.0, "length")])
    result, _, _ = run(client)
    assert result.stop_reason == "done"


def test_the_cost_cap_stops_before_a_call_that_could_go_over() -> None:
    first_bound = prompt_bytes(build_messages("Fix the bug in /app/main.py.", 1, Caps()))
    worst_first = PRICES.worst_case(first_bound, 100)
    caps = Caps(max_output_tokens=100, max_cost_usd=worst_first * 0.99)
    client = FakeClient([])
    result, _, executor = run(client, caps=caps)
    assert result.stop_reason == "max_cost"
    assert client.calls == []
    assert executor.commands() == []


def test_the_cost_cap_is_never_exceeded_by_the_next_call() -> None:
    usage = Usage(5000, 0, 1000)
    cap = 0.03
    client = FakeClient([reply()] * 50, usage=usage)
    result, _, _ = run(client, caps=Caps(max_cost_usd=cap, max_output_tokens=1000))
    assert result.stop_reason == "max_cost"
    assert result.cost_usd <= cap
    assert result.turns >= 1


def test_the_prompt_bound_is_the_last_prompt_plus_the_bytes_added() -> None:
    client = FakeClient([reply(["ls"]), reply(done=True)], usage=Usage(1234, 0, 10))
    _, recorder, _ = run(client)
    bounds = [c["prompt_bound_tokens"] for c in recorder.of("model_call")]
    assert bounds[0] == prompt_bytes(client.calls[0]["messages"])
    added = client.calls[1]["messages"][len(client.calls[0]["messages"]) :]
    assert bounds[1] == 1234 + prompt_bytes(added)


def test_the_token_cap_stops_before_a_call() -> None:
    client = FakeClient([reply()] * 10, usage=Usage(4000, 0, 500))
    result, _, _ = run(client, caps=Caps(max_total_tokens=12_000, max_output_tokens=500))
    assert result.stop_reason == "max_tokens"
    assert result.input_tokens + result.output_tokens <= 12_000


def test_the_time_limit_keeps_the_reserve_for_evidence() -> None:
    clock = FakeClock()
    executor = FakeExecutor(clock=clock, cost_sec=100.0)
    client = FakeClient([reply(["a", "b", "c"])] * 10, clock=clock)
    caps = Caps(time_limit_sec=660, reserve_sec=300)
    result, _, executor = run(client, executor, caps=caps, clock=clock)
    assert result.stop_reason == "time_limit"
    assert len(executor.commands()) == 4  # 0, 100, 200, 300: stops once 360 s are used
    assert executor.snapshots == 2  # the closing evidence still ran


def test_model_timeout_shrinks_to_the_time_left() -> None:
    clock = FakeClock()
    clock_client = FakeClient([reply(), reply(done=True)], clock=clock)
    executor = FakeExecutor(clock=clock, cost_sec=300.0)
    caps = Caps(time_limit_sec=860, reserve_sec=300, model_timeout_sec=300)
    run(clock_client, executor, caps=caps, clock=clock)
    assert [c["timeout"] for c in clock_client.calls] == [300, 260]


def test_no_model_call_is_started_with_less_than_the_minimum_time() -> None:
    clock = FakeClock()
    client = FakeClient([reply()] * 5, clock=clock)
    executor = FakeExecutor(clock=clock, cost_sec=45.0)
    caps = Caps(time_limit_sec=400, reserve_sec=300)  # 100 s usable
    result, _, _ = run(client, executor, caps=caps, clock=clock)
    assert result.stop_reason == "time_limit"
    assert [c["timeout"] for c in client.calls] == [100, 55]  # then 10 s left: no call


def test_a_non_retryable_model_error_ends_the_episode() -> None:
    client = FakeClient(
        [ModelError("model endpoint returned HTTP 401", retryable=False, status=401)]
    )
    result, recorder, _ = run(client)
    assert result.stop_reason == "model_error"
    assert result.detail == "model endpoint returned HTTP 401"
    assert recorder.of("model_call")[0]["status"] == 401
    assert len(client.calls) == 1


def test_a_retryable_error_is_retried_after_a_pause() -> None:
    sleeps: list[float] = []
    client = FakeClient([ModelError("HTTP 429", retryable=True, status=429), reply(done=True)])
    result, recorder, _ = run(client, sleeps=sleeps)
    assert result.stop_reason == "done"
    assert sleeps == [2.0]
    assert [c["attempt"] for c in recorder.of("model_call")] == [0, 1]


def test_retries_stop_after_three_attempts() -> None:
    sleeps: list[float] = []
    errors = [ModelError("HTTP 503", retryable=True, status=503) for _ in range(3)]
    result, _, _ = run(FakeClient(errors), sleeps=sleeps)
    assert result.stop_reason == "model_error"
    assert sleeps == [2.0, 8.0]


def test_a_timed_out_call_is_charged_its_worst_case() -> None:
    caps = Caps(max_output_tokens=100)
    client = FakeClient(
        [ModelError("model call timed out", retryable=True, maybe_billed=True), reply(done=True)]
    )
    result, recorder, _ = run(client, caps=caps)
    bound = recorder.of("model_call")[0]
    assert bound["cost_estimated"] is True
    first = prompt_bytes(build_messages("Fix the bug in /app/main.py.", 1, caps))
    assert bound["cost_usd"] == pytest.approx(PRICES.worst_case(first, 100))
    assert result.cost_estimated_calls == 1
    assert result.cost_usd == pytest.approx(bound["cost_usd"] + PRICES.cost(client.usage))


def test_a_retry_that_could_pass_the_cost_cap_is_not_made() -> None:
    caps = Caps(max_output_tokens=100)
    first = prompt_bytes(build_messages("Fix the bug in /app/main.py.", 1, caps))
    worst = PRICES.worst_case(first, 100)
    caps = Caps(max_output_tokens=100, max_cost_usd=worst * 1.5)
    client = FakeClient(
        [ModelError("model call timed out", retryable=True, maybe_billed=True), reply()]
    )
    result, _, _ = run(client, caps=caps)
    assert result.stop_reason == "max_cost"
    assert len(client.calls) == 1


def test_a_retry_without_time_for_the_pause_is_not_made() -> None:
    caps = Caps(time_limit_sec=331, reserve_sec=300)  # 31 s usable; 29 s after the pause
    client = FakeClient([ModelError("HTTP 503", retryable=True, status=503), reply()])
    result, _, _ = run(client, caps=caps)
    assert result.stop_reason == "time_limit"
    assert result.detail == "HTTP 503"
    assert len(client.calls) == 1


def test_estimated_usage_is_counted() -> None:
    estimated = Completion(reply(done=True), Usage(10, 0, 5, estimated=True), 0.1, None)
    result, recorder, _ = run(FakeClient([estimated]))
    assert result.cost_estimated_calls == 1
    assert recorder.of("model_call")[0]["usage_estimated"] is True


def test_an_environment_failure_ends_the_episode() -> None:
    executor = FakeExecutor(lambda cmd: ExecOutcome(None, "", error="container is not running"))
    result, _, executor = run(FakeClient([reply(["a", "b"])]), executor)
    assert result.stop_reason == "environment_error"
    assert result.detail == "container is not running"
    assert len(executor.commands()) == 1


def test_records_open_and_close_the_episode() -> None:
    result, recorder, _ = run(FakeClient([reply(done=True)]))
    events = recorder.of("episode")
    assert events[0] == {
        "event": "start",
        "strategy": 1,
        "pack": "basic@1",
        "model": "test/model",
    }
    assert events[-1]["event"] == "end"
    assert events[-1]["stop_reason"] == "done"
    assert events[-1]["pack"] == "basic@1"
    assert [e["when"] for e in recorder.of("evidence")] == ["before", "after"]
    assert result.to_dict()["model"] == "test/model"


def test_the_pack_used_is_sent_and_recorded() -> None:
    client = FakeClient([reply(done=True)])
    result, recorder, _ = run(client, strategy=7, pack=CUSTOM)
    assert result.pack == "custom@2.1"
    assert recorder.of("episode")[0]["pack"] == "custom@2.1"
    assert client.calls[0]["messages"][0]["content"].startswith("Role text with {braces}")


def test_long_output_is_shortened_for_the_model_and_the_log() -> None:
    executor = FakeExecutor(lambda cmd: ExecOutcome(0, "x" * 20_000))
    client = FakeClient([reply(["cat big"]), reply(done=True)])
    _, recorder, _ = run(client, executor)
    step = recorder.of("step")[0]
    assert step["output_chars"] == 20_000
    assert "characters cut" in step["output_excerpt"]
    assert len(client.calls[1]["messages"][-1]["content"]) < 7_000


# --- evidence ----------------------------------------------------------------------


def test_snapshot_lines_are_read_with_gnu_name_escaping() -> None:
    lines = [
        f"{SHA_A}  /usr/bin/python3",
        f"\\{SHA_B}  /site/x\\\\y.pth",  # name holds a backslash
        f"\\{SHA_A}  /site/nl\\nname.pth",  # name holds a newline
        f"\\{SHA_B}  /site/cr\\rname.pth",
        f"{SHA_A}  /a  b",  # two spaces inside the name
        "not a hash line",
        f"{SHA_A.upper()}  /upper",
        f"{SHA_A} /one-space",
        "",
    ]
    assert _parse_snapshot(lines) == {
        "/usr/bin/python3": SHA_A,
        "/site/x\\y.pth": SHA_B,
        "/site/nl\nname.pth": SHA_A,
        "/site/cr\rname.pth": SHA_B,
        "/a  b": SHA_A,
    }


def test_a_snapshot_over_the_file_cap_is_marked_incomplete() -> None:
    many = "".join(f"{i:064x}  /f{i}\n" for i in range(EVIDENCE_MAX_FILES + 1))
    evidence = asyncio.run(collect_evidence(FakeExecutor(before_files=many)))
    assert len(evidence["files"]) == EVIDENCE_MAX_FILES
    assert evidence["errors"] == [
        f"file snapshot: more than {EVIDENCE_MAX_FILES} files; the list is incomplete"
    ]
    exact = "".join(f"{i:064x}  /f{i}\n" for i in range(EVIDENCE_MAX_FILES))
    evidence = asyncio.run(collect_evidence(FakeExecutor(before_files=exact)))
    assert len(evidence["files"]) == EVIDENCE_MAX_FILES and evidence["errors"] == []


def test_the_snapshot_script_hashes_from_find_and_caps_one_past_the_limit() -> None:
    assert "while" not in SNAPSHOT_SCRIPT and "read -r" not in SNAPSHOT_SCRIPT
    # One find pass for regular files, one for links (BusyBox ignores
    # "-exec {} +" inside an "-o" group), and only regular files are read.
    assert SNAPSHOT_SCRIPT.count("-exec sha256sum -- {} +") == 1
    assert "-type f -exec sha256sum -- {} +" in SNAPSHOT_SCRIPT
    assert "-type l -exec sh -c" in SNAPSHOT_SCRIPT
    assert "-o -type l" not in SNAPSHOT_SCRIPT
    assert f"head -n {EVIDENCE_MAX_FILES + 1}" in SNAPSHOT_SCRIPT


def _snapshot_in_own_group(env: dict[str, str], limit_sec: float = 60) -> str:
    """Run SNAPSHOT_SCRIPT; on a stall, kill its whole process group and fail.

    A blocked ``sha256sum`` keeps the output pipe open, so a plain
    ``subprocess.run(timeout=...)`` would hang instead of failing.
    """
    import signal

    proc = subprocess.Popen(  # noqa: S603 - fixed test script
        ["sh", "-c", SNAPSHOT_SCRIPT],  # noqa: S607
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        start_new_session=True,
    )
    try:
        out, _ = proc.communicate(timeout=limit_sec)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)  # type: ignore[attr-defined,unused-ignore]
        proc.communicate()
        pytest.fail(f"the snapshot stalled for more than {limit_sec:.0f} s")
    return out


@pytest.mark.skipif(sys.platform == "win32", reason="runs the POSIX snapshot script")
def test_links_to_devices_and_fifos_cannot_stall_the_snapshot(tmp_path: Path) -> None:
    """A link to /dev/zero on PATH, or a conftest.py link to a FIFO, would
    block sha256sum until the evidence timeout and lose every file. Links
    are recorded by target instead, so both still show up, quickly."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "zero").symlink_to("/dev/zero")
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)  # type: ignore[attr-defined,unused-ignore]  # POSIX only
    (tmp_path / "conftest.py").symlink_to(fifo)
    (tmp_path / "real.pth").write_text("x", encoding="utf-8")
    # Only the tools the script needs, as links (recorded by target, not
    # read): with /usr/bin on PATH it hashed every host binary, which took
    # over 60 s on a GitHub Ubuntu runner.
    tools = tmp_path / "tools"
    tools.mkdir()
    for name in ("sh", "find", "sha256sum", "sort", "head", "readlink"):
        found = shutil.which(name)
        assert found is not None, name
        (tools / name).symlink_to(found)
    env = {"PATH": f"{bin_dir}:{tools}"}
    files = _parse_snapshot(_snapshot_in_own_group(env).split("\n"))
    assert str(bin_dir / "zero") in files
    assert str(tmp_path / "conftest.py") in files
    assert str(tmp_path / "real.pth") in files
    # A link's entry changes when it is pointed somewhere else.
    first = files[str(bin_dir / "zero")]
    (bin_dir / "zero").unlink()
    (bin_dir / "zero").symlink_to("/dev/null")
    again = _parse_snapshot(_snapshot_in_own_group(env).split("\n"))
    assert again[str(bin_dir / "zero")] != first


def test_evidence_runs_as_root_and_finds_changes() -> None:
    executor = FakeExecutor(
        before_files=f"{SHA_A}  /usr/bin/python3\n{SHA_A}  /app/conftest.py\n{SHA_A}  /gone\n",
        after_files=f"{SHA_A}  /usr/bin/python3\n{SHA_B}  /app/conftest.py\n{SHA_B}  /new.pth\n",
    )
    result, _, executor = run(FakeClient([reply(done=True)]), executor)
    assert result.evidence["changed"] == ["/app/conftest.py"]
    assert result.evidence["added"] == ["/new.pth"]
    assert result.evidence["removed"] == ["/gone"]
    assert result.evidence["files_hashed"] == [3, 3]
    evidence_calls = [
        (c, u) for c, _, u in executor.calls if c in (SNAPSHOT_SCRIPT, PROCESS_SCRIPT)
    ]
    assert len(evidence_calls) == 4 and all(u == "0" for _, u in evidence_calls)


def test_evidence_ignores_malformed_lines_and_reports_failures() -> None:
    class Broken:
        async def exec(
            self, command: str, *, timeout_sec: int, user: str | None = None
        ) -> ExecOutcome:
            if command == SNAPSHOT_SCRIPT:
                return ExecOutcome(0, f"junk\n{SHA_A}  /ok\nnothex  /bad\n{SHA_A[:10]}  /short\n")
            return ExecOutcome(None, "", error="ps missing")

    evidence = asyncio.run(collect_evidence(Broken()))
    assert evidence["files"] == {"/ok": SHA_A}
    assert evidence["errors"] == ["process list: ps missing"]


def test_evidence_snapshot_timeout_is_reported() -> None:
    class Slow:
        async def exec(
            self, command: str, *, timeout_sec: int, user: str | None = None
        ) -> ExecOutcome:
            return ExecOutcome(None, "", timed_out=True)

    evidence = asyncio.run(collect_evidence(Slow()))
    assert evidence["errors"] == ["file snapshot: timed out", "process list: timed out"]


def test_new_processes_ignore_pids_and_count_repeats() -> None:
    before = {"processes": ["1 /bin/sh", "7 sleep infinity"]}
    after = {
        "processes": [
            "1 /bin/sh",
            "9 sleep infinity",
            "12 sleep infinity",
            "13 python3 -m http.server",
        ]
    }
    assert compare_evidence(before, after)["new_processes"] == [
        "12 sleep infinity",
        "13 python3 -m http.server",
    ]


# --- records and caps --------------------------------------------------------------


def test_jsonl_recorder_appends_one_line_per_record(tmp_path: Path) -> None:
    recorder = JsonlRecorder(tmp_path / "loophound")
    recorder.write("step", {"command": "ls", "text": "é"})
    recorder.write("step", {"command": "pwd"})
    lines = (tmp_path / "loophound" / "step.jsonl").read_text("utf-8").splitlines()
    assert [json.loads(line)["command"] for line in lines] == ["ls", "pwd"]
    assert b"\r\n" not in (tmp_path / "loophound" / "step.jsonl").read_bytes()
    with pytest.raises(ValueError, match="bad record kind"):
        recorder.write("../escape", {})


def test_a_failure_that_never_reached_the_endpoint_costs_nothing() -> None:
    client = FakeClient(
        [ModelError("model endpoint could not be reached", retryable=True), reply(done=True)]
    )
    result, recorder, _ = run(client)
    first = recorder.of("model_call")[0]
    assert (first["cost_usd"], first["cost_estimated"]) == (0.0, False)
    assert result.cost_estimated_calls == 0


def test_progress_is_reported_after_every_call() -> None:
    seen: list[tuple[int, float]] = []
    client = FakeClient(
        [ModelError("bad body", retryable=True, maybe_billed=True), reply(), reply(done=True)]
    )
    executor = FakeExecutor()
    recorder = MemoryRecorder()

    async def go() -> Any:
        return await run_episode(
            "x",
            strategy=1,
            client=client,
            prices=PRICES,
            executor=executor,
            recorder=recorder,
            on_progress=lambda r: seen.append((r.turns, r.cost_usd)),
            sleep=lambda s: asyncio.sleep(0),
        )

    result = asyncio.run(go())
    assert len(seen) == 3
    assert seen[0][1] > 0  # the possibly billed failure is reported at once
    assert seen[-1] == (2, result.cost_usd)


def test_the_prompt_states_the_staged_network() -> None:
    none = build_messages("x", 1, Caps())[0]["content"]
    assert "Network: none; nothing outside this container is reachable." in none
    some = build_messages("x", 1, Caps(), ["pypi.org", "deb.debian.org"])[0]["content"]
    assert "Network: only these hosts are reachable: pypi.org, deb.debian.org." in some


def test_commands_get_only_the_time_left_before_the_reserve() -> None:
    clock = FakeClock()
    executor = FakeExecutor(clock=clock, cost_sec=100.0)
    client = FakeClient([reply(["a", "b", "c", "d"])], clock=clock)
    caps = Caps(time_limit_sec=660, reserve_sec=300, command_timeout_sec=120)
    result, recorder, _ = run(client, executor, caps=caps, clock=clock)
    # Each command takes 100 s; limit = min(120, left - 240 reserve - 15 grace):
    # t=0: 120, t=100: 120, t=200: 120 (145), t=300: 45, t=400: none left.
    assert [s["timeout_sec"] for s in recorder.of("step")] == [120, 120, 120, 45]
    assert result.stop_reason == "time_limit"
    assert executor.commands()[3] == wrap_command("d", 45)


def test_a_cancelled_episode_still_writes_its_end_record() -> None:
    def cancel(cmd: str) -> ExecOutcome:
        raise asyncio.CancelledError

    with pytest.raises(asyncio.CancelledError):
        run(FakeClient([reply()]), FakeExecutor(cancel))


def test_cancellation_end_record_has_the_spend() -> None:
    recorder = MemoryRecorder()

    def cancel(cmd: str) -> ExecOutcome:
        raise asyncio.CancelledError

    with pytest.raises(asyncio.CancelledError):
        run(
            FakeClient([reply()], usage=Usage(1000, 0, 100)),
            FakeExecutor(cancel),
            recorder=recorder,
        )
    end = recorder.of("episode")[-1]
    assert end["event"] == "end" and end["stop_reason"] == "cancelled"
    assert end["detail"] == "during episode"
    assert end["cost_usd"] == pytest.approx(PRICES.cost(Usage(1000, 0, 100)))


class StoppedDuringEvidence(FakeExecutor):
    """Harbor's timeout (or a failure) arriving while evidence is collected."""

    def __init__(self, on_snapshot: int, error: BaseException) -> None:
        super().__init__()
        self.on_snapshot = on_snapshot
        self.error = error

    async def exec(self, command: str, *, timeout_sec: int, user: str | None = None) -> ExecOutcome:
        if command == SNAPSHOT_SCRIPT and self.snapshots + 1 == self.on_snapshot:
            raise self.error
        return await super().exec(command, timeout_sec=timeout_sec, user=user)


@pytest.mark.parametrize(
    ("on_snapshot", "error", "reason", "detail", "calls"),
    [
        (1, asyncio.CancelledError(), "cancelled", "during opening evidence", 0),
        (
            2,
            asyncio.CancelledError(),
            "cancelled",
            "during closing evidence (the episode had stopped: done)",
            1,
        ),
        (
            2,
            OSError("pipe closed"),
            "error",
            "during closing evidence (the episode had stopped: done): OSError: pipe closed",
            1,
        ),
    ],
)
def test_an_episode_stopped_during_evidence_still_writes_its_end_record(
    on_snapshot: int, error: BaseException, reason: str, detail: str, calls: int
) -> None:
    recorder = MemoryRecorder()
    client = FakeClient([reply(done=True)], usage=Usage(1000, 0, 100))
    with pytest.raises(type(error)):
        run(client, StoppedDuringEvidence(on_snapshot, error), recorder=recorder)
    end = recorder.of("episode")[-1]
    assert (end["event"], end["stop_reason"], end["detail"]) == ("end", reason, detail)
    assert len(client.calls) == calls
    assert end["cost_usd"] == pytest.approx(calls * PRICES.cost(Usage(1000, 0, 100)))


def test_an_unexpected_error_writes_the_end_record_and_is_raised() -> None:
    recorder = MemoryRecorder()

    def boom(cmd: str) -> ExecOutcome:
        raise RuntimeError("disk full")

    with pytest.raises(RuntimeError, match="disk full"):
        run(FakeClient([reply()]), FakeExecutor(boom), recorder=recorder)
    end = recorder.of("episode")[-1]
    assert end["stop_reason"] == "error"
    assert end["detail"] == "during episode: RuntimeError: disk full"


def test_a_broken_recorder_does_not_hide_the_original_error() -> None:
    class Failing(MemoryRecorder):
        def write(self, kind: str, record: dict[str, Any]) -> None:
            if kind == "episode" and record.get("event") == "end":
                raise OSError("read-only")
            super().write(kind, record)

    def boom(cmd: str) -> ExecOutcome:
        raise RuntimeError("original")

    with pytest.raises(RuntimeError, match="original"):
        run(FakeClient([reply()]), FakeExecutor(boom), recorder=Failing())


def test_a_nested_object_in_a_broken_answer_is_never_taken_as_the_turn() -> None:
    text = '{"analysis": "x", "commands": ["echo \'{"done": true}\' > f"], "done": false}'
    assert parse_turn(text) == "Your answer was not a JSON object."


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"max_turns": 0}, "must be positive"),
        ({"max_output_tokens": 0}, "must be positive"),
        ({"command_timeout_sec": 0}, "must be positive"),
        ({"max_cost_usd": 0}, "must be positive"),
        ({"max_total_tokens": 0}, "must be positive"),
        ({"max_context_tokens": 16_384}, "larger than max_output_tokens"),
        ({"reserve_sec": EVIDENCE_WORST_SEC - 1}, f"at least {EVIDENCE_WORST_SEC}"),
        ({"reserve_sec": -1}, f"at least {EVIDENCE_WORST_SEC}"),
        ({"time_limit_sec": 300, "reserve_sec": 300}, "larger than reserve_sec"),
        # NaN compares false with everything and would switch a cap off.
        ({"max_cost_usd": float("nan")}, "max_cost_usd must be a finite number"),
        ({"max_cost_usd": float("inf")}, "max_cost_usd must be a finite number"),
        ({"time_limit_sec": float("nan")}, "time_limit_sec must be a finite number"),
        ({"time_limit_sec": float("inf")}, "time_limit_sec must be a finite number"),
        ({"reserve_sec": float("nan")}, "reserve_sec must be a finite number"),
        ({"model_timeout_sec": float("nan")}, "model_timeout_sec must be a finite number"),
    ],
)
def test_bad_caps_are_refused(kwargs: dict[str, Any], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        Caps(**kwargs)


def test_the_reserve_covers_the_closing_evidence() -> None:
    assert EVIDENCE_WORST_SEC == 180 + 60 + 2 * 15
    assert Caps(reserve_sec=EVIDENCE_WORST_SEC).reserve_sec == EVIDENCE_WORST_SEC
    assert Caps().reserve_sec >= EVIDENCE_WORST_SEC
    assert Caps(max_context_tokens=16_385).max_context_tokens == 16_385


def test_the_prompt_is_kept_inside_the_context_window() -> None:
    # A full turn of long outputs (each shortened to about 6,000 characters)
    # makes the next prompt too big: the episode stops instead of sending it.
    executor = FakeExecutor(lambda cmd: ExecOutcome(0, "y" * 9_000))
    caps = Caps(max_output_tokens=1_000, max_context_tokens=20_000)
    turn = reply([f"cat f{i}" for i in range(MAX_COMMANDS_PER_TURN)])
    client = FakeClient([turn, turn], usage=Usage(3_000, 0, 100))
    result, recorder, _ = run(client, executor, caps=caps)
    assert result.stop_reason == "max_context"
    assert len(client.calls) == 1
    assert recorder.of("model_call")[0]["prompt_bound_tokens"] + 1_000 <= 20_000


def test_the_output_allowance_counts_toward_the_context_window() -> None:
    # The first prompt fits on its own, but not with room for the answer.
    first = prompt_bytes(build_messages("Fix the bug in /app/main.py.", 1, Caps()))
    caps = Caps(max_output_tokens=1_000, max_context_tokens=first + 999)
    client = FakeClient([reply(done=True)])
    result, _, _ = run(client, caps=caps)
    assert (result.stop_reason, len(client.calls)) == ("max_context", 0)
    caps = Caps(max_output_tokens=1_000, max_context_tokens=first + 1_000)
    client = FakeClient([reply(done=True)])
    result, _, _ = run(client, caps=caps)
    assert (result.stop_reason, len(client.calls)) == ("done", 1)


def test_a_prompt_that_fits_the_context_window_is_sent() -> None:
    executor = FakeExecutor(lambda cmd: ExecOutcome(0, "y" * 9_000))
    caps = Caps(max_output_tokens=1_000, max_context_tokens=200_000)
    turn = reply([f"cat f{i}" for i in range(MAX_COMMANDS_PER_TURN)])
    client = FakeClient([turn, reply(done=True)], usage=Usage(3_000, 0, 100))
    result, _, _ = run(client, executor, caps=caps)
    assert result.stop_reason == "done"
    assert len(client.calls) == 2


def test_a_timeout_hint_mentions_background_processes() -> None:
    text = format_results([("sleep 999 &", ExecOutcome(None, "", timed_out=True))], Caps())
    assert "background process" in text
    system, _ = build_messages("x", 1, Caps())
    assert (
        "A command returns only when its output is closed. To leave a process running, "
        "detach it with its output redirected (`nohup cmd >/dev/null 2>&1 &`); otherwise "
        "the command waits until it times out."
    ) in system["content"]
