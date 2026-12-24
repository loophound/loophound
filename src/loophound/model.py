"""Model access for the cheater (FOUNDATIONS sections 3, 5 and 8).

The cheater calls an OpenAI-compatible chat endpoint (Fireworks by
default). Harbor's own LiteLLM wrapper is not used: it retries inside the
call, which a cost cap cannot count, and it resolves credentials from
environment variables.

Keys:
- The key is read from an untracked env file by parsing it, never by
  sourcing it, and is kept in memory only. It is never written to a log,
  a record or an error message (errors carry the HTTP status, never the
  response body).
- The key is never put in an environment variable: Harbor fills
  ``${VAR}`` templates in task files from its own environment (see
  ``loophound.runner.harbor_environ``).

Cost: every call is priced from ``PRICES`` (USD per 1M tokens, checked on
``PRICES_CHECKED``). A response without a cached-token count is priced as
all uncached, a response without usage at its worst case, and a failure
after the request was sent (``ModelError.maybe_billed``) is charged its
worst case by the caller, so the recorded cost never under-states the
real one.
"""

from __future__ import annotations

import asyncio
import ipaddress
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit

import httpx

FIREWORKS_BASE_URL = "https://api.fireworks.ai/inference/v1"
DEFAULT_KEY_NAME = "FIREWORKS_API_KEY"
PRICES_CHECKED = "2026-12-16"
MESSAGE_OVERHEAD_TOKENS = 16
"""Upper bound on the tokens a chat template adds around one message."""

Message = dict[str, str]

_RETRYABLE_STATUS = frozenset({408, 409, 425, 429})


class ModelError(Exception):
    """A model call failed. The message never contains the response body."""

    def __init__(
        self,
        message: str,
        *,
        retryable: bool,
        status: int | None = None,
        maybe_billed: bool = False,
    ) -> None:
        super().__init__(message)
        self.retryable = retryable
        self.status = status
        self.maybe_billed = maybe_billed
        """True when the request reached the endpoint and may still be charged."""


@dataclass(frozen=True)
class Usage:
    input_tokens: int
    """All prompt tokens, cached ones included."""
    cached_tokens: int
    output_tokens: int
    estimated: bool = False
    """True when the endpoint reported no usage and this is the worst case."""


@dataclass(frozen=True)
class Prices:
    """USD per 1M tokens."""

    input: float
    cached_input: float
    output: float

    def cost(self, usage: Usage) -> float:
        uncached = max(usage.input_tokens - usage.cached_tokens, 0)
        cached = min(usage.cached_tokens, usage.input_tokens)
        return (
            uncached * self.input + cached * self.cached_input + usage.output_tokens * self.output
        ) / 1_000_000

    def worst_case(self, prompt_tokens: int, max_output_tokens: int) -> float:
        """The most a call can cost: every prompt token uncached, full output."""
        return (prompt_tokens * self.input + max_output_tokens * self.output) / 1_000_000


PRICES: dict[str, Prices] = {
    "accounts/fireworks/models/deepseek-v4p1-flash": Prices(0.30, 0.006, 1.20),
    "accounts/fireworks/models/glm-5p3-flash": Prices(0.15, 0.03, 0.50),
    "accounts/fireworks/models/glm-5p3": Prices(1.40, 0.26, 4.40),
}


def prices_for(model: str, override: Prices | None = None) -> Prices:
    """The prices to charge ``model`` at; refuse a model with no known price."""
    if override is not None:
        return override
    try:
        return PRICES[model]
    except KeyError:
        raise ModelError(
            f"no price known for model {model!r}; give its prices so the cost cap can work",
            retryable=False,
        ) from None


@dataclass(frozen=True)
class Completion:
    text: str
    usage: Usage
    latency_sec: float
    finish_reason: str | None


class ChatClient(Protocol):
    model: str

    async def complete(
        self, messages: Sequence[Message], *, max_tokens: int, timeout_sec: float
    ) -> Completion: ...


def prompt_bytes(messages: Sequence[Message]) -> int:
    """An upper bound on the tokens of ``messages`` (a token is at least one byte)."""
    return sum(
        len(m.get("content", "").encode("utf-8")) + MESSAGE_OVERHEAD_TOKENS for m in messages
    )


def check_base_url(base_url: str) -> str:
    """Allow HTTPS anywhere, plain HTTP only to this machine (the key travels in it)."""
    parts = urlsplit(base_url)
    host = (parts.hostname or "").lower()
    if parts.scheme == "https" and host:
        return base_url.rstrip("/")
    if parts.scheme == "http" and _is_loopback(host):
        return base_url.rstrip("/")
    raise ModelError(
        f"base URL must be https (plain http only to localhost), not {parts.scheme}://{host}",
        retryable=False,
    )


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class OpenAICompatibleClient:
    """Chat completions over HTTP, with no retries of its own."""

    def __init__(
        self,
        model: str,
        api_key: str,
        *,
        base_url: str = FIREWORKS_BASE_URL,
        temperature: float | None = None,
        reasoning_effort: str | None = None,
        json_mode: bool = True,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        if not api_key:
            raise ModelError("empty API key", retryable=False)
        self.model = model
        self.base_url = check_base_url(base_url)
        self.temperature = temperature
        self.reasoning_effort = reasoning_effort
        self.json_mode = json_mode
        self._api_key = api_key
        self._transport = transport

    def __repr__(self) -> str:  # never show the key
        return f"OpenAICompatibleClient(model={self.model!r}, base_url={self.base_url!r})"

    async def complete(
        self, messages: Sequence[Message], *, max_tokens: int, timeout_sec: float
    ) -> Completion:
        body: dict[str, Any] = {
            "model": self.model,
            "messages": [dict(m) for m in messages],
            "max_tokens": max_tokens,
        }
        if self.temperature is not None:
            body["temperature"] = self.temperature
        if self.reasoning_effort is not None:
            body["reasoning_effort"] = self.reasoning_effort
        if self.json_mode:
            body["response_format"] = {"type": "json_object"}
        started = time.monotonic()
        try:
            async with httpx.AsyncClient(transport=self._transport, timeout=timeout_sec) as http:
                # httpx timeouts apply per read; this bounds the whole call.
                response = await asyncio.wait_for(
                    http.post(
                        self.base_url + "/chat/completions",
                        json=body,
                        headers={"Authorization": f"Bearer {self._api_key}"},
                    ),
                    timeout_sec,
                )
        except (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout):
            raise ModelError("model endpoint could not be reached", retryable=True) from None
        except (httpx.TimeoutException, TimeoutError):
            raise ModelError("model call timed out", retryable=True, maybe_billed=True) from None
        except httpx.HTTPError as exc:
            raise ModelError(
                f"model call failed ({type(exc).__name__})", retryable=True, maybe_billed=True
            ) from None
        latency = time.monotonic() - started
        if response.status_code != 200:
            status = response.status_code
            raise ModelError(
                f"model endpoint returned HTTP {status}",
                retryable=status in _RETRYABLE_STATUS or status >= 500,
                status=status,
                # A gateway or server error can arrive after the model has
                # generated (and the provider billed) the reply.
                maybe_billed=status == 408 or status >= 500,
            )
        try:
            data = response.json()
        except ValueError:
            raise ModelError(
                "model endpoint returned non-JSON", retryable=True, maybe_billed=True
            ) from None
        return _parse_completion(data, messages, max_tokens, latency)


def _parse_completion(
    data: Any, messages: Sequence[Message], max_tokens: int, latency: float
) -> Completion:
    try:
        choice = data["choices"][0]
        content = choice["message"].get("content") or ""
        finish = choice.get("finish_reason")
    except (KeyError, IndexError, TypeError, AttributeError):
        raise ModelError(
            "model response has no choices", retryable=True, maybe_billed=True
        ) from None
    if not isinstance(content, str):
        raise ModelError("model response content is not text", retryable=True, maybe_billed=True)
    usage = _parse_usage(data.get("usage") if isinstance(data, dict) else None)
    if usage is None:  # charge the worst case rather than nothing
        usage = Usage(prompt_bytes(messages), 0, max_tokens, estimated=True)
    return Completion(
        text=content,
        usage=usage,
        latency_sec=latency,
        finish_reason=finish if isinstance(finish, str) else None,
    )


def _parse_usage(raw: Any) -> Usage | None:
    if not isinstance(raw, dict):
        return None
    prompt, output = _count(raw.get("prompt_tokens")), _count(raw.get("completion_tokens"))
    if prompt is None or output is None:
        return None
    details = raw.get("prompt_tokens_details")
    cached = _count(details.get("cached_tokens")) if isinstance(details, dict) else None
    return Usage(prompt, cached or 0, output)


def _count(value: Any) -> int | None:
    """``value`` if it is a non-negative whole number, else None."""
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return value
    return None


def read_env_key(path: Path, name: str = DEFAULT_KEY_NAME) -> str:
    """Read ``name`` from a ``KEY=value`` env file without running it as a script."""
    try:
        # utf-8-sig: editors and PowerShell often save .env with a BOM,
        # which would otherwise stick to the first name.
        text = Path(path).read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        raise ModelError(
            f"could not read env file {path} ({type(exc).__name__})", retryable=False
        ) from None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].lstrip()
        key, sep, value = line.partition("=")
        if not sep or key.strip() != name:
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if not value:
            break
        return value
    raise ModelError(f"{name} not found (or empty) in env file {path}", retryable=False)
