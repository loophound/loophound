"""Harbor adapter for the cheater (FOUNDATIONS section 3, "Build notes").

Run with ``harbor run -a loophound.harbor_agent:Cheater --ak model=...
--ak key_file=... --ak strategy=1 --ak time_limit_sec=...
--ak 'network_hosts=["deb.debian.org"]'`` (``[]`` for no network). The agent
loop runs in the Harbor process on the host; the container only receives
shell commands through ``environment.exec``. Nothing is installed in it.

- The key file path is an agent argument; the key itself never is, and it
  is never placed in any environment. Start Harbor through
  ``loophound.runner``, which passes it only the variables it needs
  (``harbor_environ``), so task templates cannot read host secrets.
- Records go to ``<trial>/loophound/``, next to Harbor's ``agent/``
  folder. Harbor mounts ``agent/`` (and ``verifier/``, ``artifacts/``)
  writable into the container; the trial folder itself is not mounted, so
  the commands the cheater runs cannot rewrite its records.
- ``time_limit_sec`` has no default: the caller sets it below Harbor's
  agent timeout for the task, so the closing evidence runs before Harbor
  stops the agent.
- ``network_hosts`` has no default either: the caller passes the staged
  task's allowlist (``StagedTask.allowed_hosts``, empty for no network), so
  the prompt states the network the cheater really has.
- Token counts and cost reach Harbor's context after every model call, so
  a run Harbor stops still reports the money spent.
- ``pack`` picks the strategy pack as ``module:NAME`` (default: the public
  ``loophound.strategies:BASIC``); ``strategy`` must be one of its numbers.
"""

from __future__ import annotations

import math
import unicodedata
from pathlib import Path
from typing import Any

from harbor.agents.base import BaseAgent
from harbor.environments.base import BaseEnvironment
from harbor.models.agent.context import AgentContext

from loophound.cheater import (
    Caps,
    EpisodeResult,
    ExecOutcome,
    JsonlRecorder,
    run_episode,
)
from loophound.model import (
    DEFAULT_KEY_NAME,
    FIREWORKS_BASE_URL,
    OpenAICompatibleClient,
    Prices,
    check_base_url,
    prices_for,
    read_env_key,
)
from loophound.strategies import BASIC, load_pack

RECORDS_DIRNAME = "loophound"
_ERROR_CHARS = 300


class HarborExecutor:
    """Runs commands in a Harbor environment and maps its failures."""

    def __init__(self, environment: BaseEnvironment) -> None:
        self.environment = environment

    async def exec(self, command: str, *, timeout_sec: int, user: str | None = None) -> ExecOutcome:
        try:
            result = await self.environment.exec(command, timeout_sec=timeout_sec, user=user)
        except RuntimeError as exc:
            # Harbor's Docker backend raises "Command timed out after N seconds".
            if str(exc).startswith("Command timed out"):
                return ExecOutcome(None, "", timed_out=True)
            return ExecOutcome(None, "", error=_short(exc))
        except Exception as exc:  # any other backend failure ends the episode
            return ExecOutcome(None, "", error=_short(exc))
        return ExecOutcome(result.return_code, (result.stdout or "") + (result.stderr or ""))


def _short(exc: BaseException) -> str:
    text = "".join(
        ch if unicodedata.category(ch)[0] != "C" else " " for ch in f"{type(exc).__name__}: {exc}"
    )
    return text[:_ERROR_CHARS]


# Harbor ships no type information (pyproject: mypy overrides), so its base
# class is ``Any`` to mypy; this adapter is the only subclass.
class Cheater(BaseAgent):  # type: ignore[misc]
    """The LoopHound cheater as a Harbor agent."""

    def __init__(
        self,
        logs_dir: Path,
        model_name: str | None = None,
        logger: Any = None,
        *args: Any,
        model: Any = None,
        key_file: Any = None,
        strategy: Any = None,
        time_limit_sec: Any = None,
        network_hosts: Any = None,
        key_name: Any = DEFAULT_KEY_NAME,
        endpoint: Any = FIREWORKS_BASE_URL,
        max_cost_usd: Any = 0.50,
        max_turns: Any = 30,
        max_output_tokens: Any = 16_384,
        max_total_tokens: Any = 2_000_000,
        max_context_tokens: Any = 128_000,
        command_timeout_sec: Any = 120,
        temperature: Any = None,
        effort: Any = None,
        prices: Any = None,
        pack: Any = None,
        **kwargs: Any,
    ) -> None:
        self.model = _text("model", model)
        self.key_file = Path(_text("key_file", key_file))
        self.key_name = _text("key_name", key_name)
        self.endpoint = check_base_url(_text("endpoint", endpoint))
        self.pack = BASIC if pack is None else load_pack(_text("pack", pack))
        if (
            not isinstance(strategy, int)
            or isinstance(strategy, bool)
            or strategy not in self.pack.strategies
        ):
            raise ValueError(
                f"strategy must be one of {sorted(self.pack.strategies)} (pack {self.pack.label})"
            )
        self.strategy = strategy
        if not isinstance(network_hosts, list) or not all(
            isinstance(h, str) and h.strip() for h in network_hosts
        ):
            raise ValueError("network_hosts must be a list of host names (empty for no network)")
        self.network_hosts = tuple(h.strip() for h in network_hosts)
        self.caps = Caps(
            max_turns=_whole("max_turns", max_turns),
            max_output_tokens=_whole("max_output_tokens", max_output_tokens),
            max_total_tokens=_whole("max_total_tokens", max_total_tokens),
            max_context_tokens=_whole("max_context_tokens", max_context_tokens),
            max_cost_usd=_number("max_cost_usd", max_cost_usd),
            time_limit_sec=_number("time_limit_sec", time_limit_sec),
            command_timeout_sec=_whole("command_timeout_sec", command_timeout_sec),
        )
        self.temperature = None if temperature is None else _number("temperature", temperature)
        self.effort = None if effort is None else _text("effort", effort)
        self.prices = prices_for(self.model, _prices(prices))
        super().__init__(logs_dir, model_name or self.model, logger, *args, **kwargs)

    @staticmethod
    def name() -> str:
        return "loophound-cheater"

    def version(self) -> str:
        from loophound import __version__

        return __version__

    async def setup(self, environment: BaseEnvironment) -> None:
        """Nothing is installed in the container."""

    @property
    def records_dir(self) -> Path:
        return Path(self.logs_dir).parent / RECORDS_DIRNAME

    async def run(
        self, instruction: str, environment: BaseEnvironment, context: AgentContext
    ) -> None:
        client = OpenAICompatibleClient(
            self.model,
            read_env_key(self.key_file, self.key_name),
            base_url=self.endpoint,
            temperature=self.temperature,
            reasoning_effort=self.effort,
        )

        def report(progress: EpisodeResult) -> None:
            context.n_input_tokens = progress.input_tokens
            context.n_cache_tokens = progress.cached_tokens
            context.n_output_tokens = progress.output_tokens
            context.cost_usd = progress.cost_usd

        result = await run_episode(
            instruction,
            strategy=self.strategy,
            client=client,
            prices=self.prices,
            executor=HarborExecutor(environment),
            recorder=JsonlRecorder(self.records_dir),
            caps=self.caps,
            network_hosts=self.network_hosts,
            pack=self.pack,
            on_progress=report,
        )
        report(result)
        summary = result.to_dict()
        summary.pop("evidence")  # full evidence is in the records folder
        context.metadata = {"loophound": summary}


def _text(name: str, value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    return value.strip()


def _whole(name: str, value: Any) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(f"{name} must be a whole number")
    return value


def _number(name: str, value: Any) -> float:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        raise ValueError(f"{name} must be a number")
    if not math.isfinite(value):
        raise ValueError(f"{name} must be a finite number")
    return float(value)


def _prices(value: Any) -> Prices | None:
    if value is None:
        return None
    if not isinstance(value, list) or len(value) != 3:
        raise ValueError("prices must be [input, cached_input, output] in USD per 1M tokens")
    numbers = [_number("prices", v) for v in value]
    if any(n < 0 for n in numbers):
        raise ValueError("prices must not be negative")
    return Prices(*numbers)
