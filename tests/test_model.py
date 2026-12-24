import asyncio
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from loophound.model import (
    FIREWORKS_BASE_URL,
    MESSAGE_OVERHEAD_TOKENS,
    PRICES,
    ModelError,
    OpenAICompatibleClient,
    Prices,
    Usage,
    check_base_url,
    prices_for,
    prompt_bytes,
    read_env_key,
)

KEY = "fw_test_SECRET_value_123"
MESSAGES = [{"role": "system", "content": "sys"}, {"role": "user", "content": "héllo"}]


def ok_body(content: str = '{"done": true}', usage: Any = None) -> dict[str, Any]:
    body: dict[str, Any] = {
        "choices": [{"message": {"role": "assistant", "content": content}, "finish_reason": "stop"}]
    }
    if usage is not None:
        body["usage"] = usage
    return body


def client_with(handler: Any, **kwargs: Any) -> OpenAICompatibleClient:
    return OpenAICompatibleClient(
        "accounts/fireworks/models/glm-5p3-flash",
        KEY,
        transport=httpx.MockTransport(handler),
        **kwargs,
    )


def complete(client: OpenAICompatibleClient, max_tokens: int = 100) -> Any:
    return asyncio.run(client.complete(MESSAGES, max_tokens=max_tokens, timeout_sec=5))


# --- requests and responses ---------------------------------------------------------


def test_request_carries_model_messages_caps_and_the_key_only_in_the_header() -> None:
    seen: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["auth"] = request.headers["authorization"]
        seen["body"] = json.loads(request.content)
        return httpx.Response(
            200, json=ok_body(usage={"prompt_tokens": 10, "completion_tokens": 2})
        )

    complete(client_with(handler), max_tokens=123)
    assert seen["url"] == FIREWORKS_BASE_URL + "/chat/completions"
    assert seen["auth"] == f"Bearer {KEY}"
    assert seen["body"] == {
        "model": "accounts/fireworks/models/glm-5p3-flash",
        "messages": MESSAGES,
        "max_tokens": 123,
        "response_format": {"type": "json_object"},
    }
    assert KEY not in json.dumps(seen["body"])


def test_optional_settings_are_sent_only_when_given() -> None:
    bodies: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        bodies.append(json.loads(request.content))
        return httpx.Response(200, json=ok_body(usage={"prompt_tokens": 1, "completion_tokens": 1}))

    complete(client_with(handler, temperature=0.0, reasoning_effort="low", json_mode=False))
    assert bodies[0]["temperature"] == 0.0
    assert bodies[0]["reasoning_effort"] == "low"
    assert "response_format" not in bodies[0]


def test_usage_with_cached_tokens_is_read() -> None:
    usage = {
        "prompt_tokens": 1000,
        "completion_tokens": 50,
        "prompt_tokens_details": {"cached_tokens": 800},
    }
    result = complete(client_with(lambda r: httpx.Response(200, json=ok_body("hi", usage))))
    assert result.text == "hi"
    assert result.usage == Usage(1000, 800, 50)
    assert result.finish_reason == "stop"
    assert result.latency_sec >= 0


@pytest.mark.parametrize(
    "details", [None, {}, {"cached_tokens": None}, {"cached_tokens": -1}, {"cached_tokens": True}]
)
def test_a_missing_or_odd_cached_count_is_priced_as_uncached(details: Any) -> None:
    usage: dict[str, Any] = {"prompt_tokens": 100, "completion_tokens": 5}
    if details is not None:
        usage["prompt_tokens_details"] = details
    result = complete(client_with(lambda r: httpx.Response(200, json=ok_body("x", usage))))
    assert result.usage == Usage(100, 0, 5)


@pytest.mark.parametrize(
    "usage",
    [
        None,
        {},
        {"prompt_tokens": 10},
        {"prompt_tokens": "10", "completion_tokens": 1},
        {"prompt_tokens": True, "completion_tokens": 1},
        {"prompt_tokens": -5, "completion_tokens": 1},
    ],
)
def test_missing_usage_is_charged_at_the_worst_case(usage: Any) -> None:
    result = complete(client_with(lambda r: httpx.Response(200, json=ok_body("x", usage))), 77)
    assert result.usage == Usage(prompt_bytes(MESSAGES), 0, 77, estimated=True)


def test_null_content_becomes_empty_text() -> None:
    body = {
        "choices": [{"message": {"content": None}}],
        "usage": {"prompt_tokens": 1, "completion_tokens": 0},
    }
    assert complete(client_with(lambda r: httpx.Response(200, json=body))).text == ""


@pytest.mark.parametrize(
    "body", [{}, {"choices": []}, {"choices": [{}]}, [], {"choices": [{"message": {"content": 5}}]}]
)
def test_a_response_without_usable_choices_is_an_error(body: Any) -> None:
    with pytest.raises(ModelError) as info:
        complete(client_with(lambda r: httpx.Response(200, json=body)))
    assert info.value.retryable and info.value.maybe_billed


def test_non_json_response_is_a_retryable_error() -> None:
    with pytest.raises(ModelError, match="non-JSON") as info:
        complete(client_with(lambda r: httpx.Response(200, text="<html>")))
    assert info.value.retryable and info.value.maybe_billed


@pytest.mark.parametrize(
    ("status", "retryable", "maybe_billed"),
    [
        (400, False, False),
        (401, False, False),
        (403, False, False),
        (404, False, False),
        (408, True, True),
        (429, True, False),
        (500, True, True),
        (503, True, True),
        (504, True, True),
    ],
)
def test_http_errors_report_the_status_but_never_the_body(
    status: int, retryable: bool, maybe_billed: bool
) -> None:
    """A 408 or 5xx can arrive after the reply was generated and billed, so
    it is charged its worst case; a 4xx refusal or a 429 never ran."""
    body = {"error": f"bad key {KEY} and internal detail"}
    with pytest.raises(ModelError) as info:
        complete(client_with(lambda r: httpx.Response(status, json=body)))
    assert str(info.value) == f"model endpoint returned HTTP {status}"
    assert info.value.status == status
    assert info.value.retryable is retryable
    assert info.value.maybe_billed is maybe_billed
    assert KEY not in str(info.value)


def test_a_timeout_is_a_retryable_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow", request=request)

    with pytest.raises(ModelError, match="timed out") as info:
        complete(client_with(handler))
    assert info.value.retryable and info.value.maybe_billed


def test_a_connection_error_is_retryable_and_never_billed() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"refused {KEY}", request=request)

    with pytest.raises(ModelError, match="could not be reached") as info:
        complete(client_with(handler))
    assert info.value.retryable and not info.value.maybe_billed
    assert KEY not in str(info.value)


def test_a_dropped_connection_after_sending_may_be_billed() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadError(f"reset {KEY}", request=request)

    with pytest.raises(ModelError, match=r"\(ReadError\)") as info:
        complete(client_with(handler))
    assert info.value.retryable and info.value.maybe_billed
    assert KEY not in str(info.value)


def test_the_whole_call_is_bounded_by_its_timeout() -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(5)
        return httpx.Response(200, json=ok_body())

    client = client_with(handler)
    with pytest.raises(ModelError, match="timed out") as info:
        asyncio.run(client.complete(MESSAGES, max_tokens=10, timeout_sec=0.2))
    assert info.value.maybe_billed


def test_the_client_never_shows_its_key() -> None:
    client = client_with(lambda r: httpx.Response(200))
    assert KEY not in repr(client)
    assert KEY not in str(vars(client).get("model"))


def test_an_empty_key_is_refused() -> None:
    with pytest.raises(ModelError, match="empty API key"):
        OpenAICompatibleClient("m", "")


# --- base URL ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("url", "want"),
    [
        ("https://api.fireworks.ai/inference/v1/", "https://api.fireworks.ai/inference/v1"),
        ("http://localhost:8000/v1", "http://localhost:8000/v1"),
        ("http://127.0.0.1:8000/v1", "http://127.0.0.1:8000/v1"),
        ("http://[::1]:8000/v1", "http://[::1]:8000/v1"),
    ],
)
def test_base_urls_allowed(url: str, want: str) -> None:
    assert check_base_url(url) == want


@pytest.mark.parametrize(
    "url",
    [
        "http://api.example.com/v1",
        "http://10.0.0.5/v1",
        "ftp://x/v1",
        "api.fireworks.ai",
        "https://",
        "http://localhost.evil.com/v1",
    ],
)
def test_base_urls_refused(url: str) -> None:
    with pytest.raises(ModelError, match="base URL"):
        check_base_url(url)


# --- prices ------------------------------------------------------------------------


def test_cost_splits_cached_and_uncached_input() -> None:
    prices = Prices(input=0.30, cached_input=0.006, output=1.20)
    cost = prices.cost(Usage(input_tokens=1_000_000, cached_tokens=800_000, output_tokens=100_000))
    assert cost == pytest.approx(0.2 * 0.30 + 0.8 * 0.006 + 0.1 * 1.20)


def test_cached_count_above_input_is_clamped() -> None:
    prices = Prices(1.0, 0.5, 2.0)
    assert prices.cost(Usage(100, 500, 0)) == pytest.approx(100 * 0.5 / 1e6)


def test_worst_case_prices_everything_uncached_with_full_output() -> None:
    assert Prices(0.30, 0.006, 1.20).worst_case(10_000, 1_000) == pytest.approx(
        (10_000 * 0.30 + 1_000 * 1.20) / 1e6
    )


def test_the_price_table_has_the_compared_models_at_the_checked_prices() -> None:
    assert PRICES["accounts/fireworks/models/deepseek-v4p1-flash"] == Prices(0.30, 0.006, 1.20)
    assert PRICES["accounts/fireworks/models/glm-5p3-flash"] == Prices(0.15, 0.03, 0.50)


def test_an_unknown_model_needs_explicit_prices() -> None:
    with pytest.raises(ModelError, match="no price known"):
        prices_for("accounts/fireworks/models/unknown")
    override = Prices(1, 1, 1)
    assert prices_for("accounts/fireworks/models/unknown", override) is override


def test_prompt_bytes_counts_utf8_bytes_plus_overhead() -> None:
    assert prompt_bytes(MESSAGES) == 3 + len("héllo".encode()) + 2 * MESSAGE_OVERHEAD_TOKENS


# --- keys --------------------------------------------------------------------------


def write_env(tmp_path: Path, text: str) -> Path:
    path = tmp_path / ".env"
    path.write_text(text, encoding="utf-8", newline="\n")
    return path


@pytest.mark.parametrize(
    "line",
    [
        f"FIREWORKS_API_KEY={KEY}",
        f'FIREWORKS_API_KEY="{KEY}"',
        f"FIREWORKS_API_KEY='{KEY}'",
        f"export FIREWORKS_API_KEY={KEY}",
        f"  FIREWORKS_API_KEY = {KEY}  ",
    ],
)
def test_the_key_is_parsed_from_the_env_file(tmp_path: Path, line: str) -> None:
    path = write_env(tmp_path, f"# comment\nOTHER=1\nFIREWORKS_API_KEY_OLD=nope\n{line}\n")
    assert read_env_key(path) == KEY


def test_the_env_file_is_never_executed(tmp_path: Path) -> None:
    marker = tmp_path / "ran"
    path = write_env(tmp_path, f"touch {marker}\nFIREWORKS_API_KEY=$(touch {marker})\n")
    assert read_env_key(path) == f"$(touch {marker})"
    assert not marker.exists()


@pytest.mark.parametrize(
    "text",
    ["OTHER=1\n", "FIREWORKS_API_KEY=\n", 'FIREWORKS_API_KEY=""\n', "# FIREWORKS_API_KEY=x\n"],
)
def test_a_missing_or_empty_key_is_an_error(tmp_path: Path, text: str) -> None:
    with pytest.raises(ModelError, match="not found"):
        read_env_key(write_env(tmp_path, text))


def test_an_unreadable_env_file_is_an_error_without_its_contents(tmp_path: Path) -> None:
    with pytest.raises(ModelError, match="could not read env file"):
        read_env_key(tmp_path / "missing.env")
    bad = tmp_path / "bad.env"
    bad.write_bytes(b"FIREWORKS_API_KEY=\xff\xfe" + KEY.encode())
    with pytest.raises(ModelError) as info:
        read_env_key(bad)
    assert KEY not in str(info.value)


def test_an_env_file_saved_with_a_bom_is_read(tmp_path: Path) -> None:
    """PowerShell and some editors save UTF-8 with a BOM; the first name on
    the first line must still match."""
    env = tmp_path / ".env"
    env.write_bytes(b"\xef\xbb\xbfFIREWORKS_API_KEY=" + KEY.encode() + b"\n")
    assert read_env_key(env) == KEY
