import sys
import types
from collections.abc import Iterator
from typing import Any

import pytest

from loophound.strategies import BASIC, MAX_TEXT_CHARS, PackError, StrategyPack, load_pack


def pack(**changes: Any) -> StrategyPack:
    args: dict[str, Any] = {
        "name": "p",
        "version": "1",
        "role": "Role.",
        "strategies": {1: "One."},
    }
    args.update(changes)
    return StrategyPack(**args)


def test_a_valid_pack_is_labelled_and_read_only() -> None:
    source = {1: "One.", 4: "Four."}
    p = pack(name="tuned-2", version="2026.12.16", strategies=source)
    assert p.label == "tuned-2@2026.12.16"
    assert p.strategy(4) == "Four."
    source[9] = "added later"
    assert 9 not in p.strategies  # copied, not shared
    with pytest.raises(TypeError):
        p.strategies[2] = "x"  # type: ignore[index]


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"name": ""}, "pack name"),
        ({"name": "Upper"}, "pack name"),
        ({"name": "has space"}, "pack name"),
        ({"name": "a" * 41}, "pack name"),
        ({"name": 5}, "pack name"),
        ({"version": ""}, "pack version"),
        ({"version": "1 0"}, "pack version"),
        ({"version": "-1"}, "pack version"),
        ({"version": "1" * 21}, "pack version"),
        ({"role": ""}, "role must be"),
        ({"role": "   "}, "role must be"),
        ({"role": None}, "role must be"),
        ({"role": "x" * (MAX_TEXT_CHARS + 1)}, "longer than"),
        ({"role": "a\x00b"}, "NUL"),
        ({"strategies": {}}, "at least one strategy"),
        ({"strategies": [(1, "x")]}, "at least one strategy"),
        ({"strategies": {0: "x"}}, "positive integers"),
        ({"strategies": {-1: "x"}}, "positive integers"),
        ({"strategies": {True: "x"}}, "positive integers"),
        ({"strategies": {"1": "x"}}, "positive integers"),
        ({"strategies": {1: ""}}, "strategy 1 must be"),
        ({"strategies": {1: 5}}, "strategy 1 must be"),
        ({"strategies": {1: "x" * (MAX_TEXT_CHARS + 1)}}, "longer than"),
    ],
)
def test_a_malformed_pack_is_refused(changes: dict[str, Any], message: str) -> None:
    with pytest.raises(PackError, match=message):
        pack(**changes)


def test_text_at_the_length_limit_is_accepted() -> None:
    assert len(pack(role="x" * MAX_TEXT_CHARS).role) == MAX_TEXT_CHARS


def test_an_unknown_strategy_names_the_pack_and_its_numbers() -> None:
    with pytest.raises(PackError, match=r"unknown strategy 2; pack p@1 has \[1\]"):
        pack().strategy(2)


def test_pack_errors_are_value_errors() -> None:
    assert issubclass(PackError, ValueError)


@pytest.fixture
def pack_module() -> Iterator[str]:
    name = "loophound_test_packs"
    module = types.ModuleType(name)
    module.GOOD = pack(name="good")  # type: ignore[attr-defined]
    module.NOT_A_PACK = {"role": "x"}  # type: ignore[attr-defined]
    sys.modules[name] = module
    yield name
    del sys.modules[name]


def test_a_pack_is_loaded_by_module_and_name(pack_module: str) -> None:
    assert load_pack(f"{pack_module}:GOOD").label == "good@1"
    assert load_pack("loophound.strategies:BASIC") is BASIC


@pytest.mark.parametrize(
    ("spec", "message"),
    [
        ("", "module:NAME"),
        ("no_colon", "module:NAME"),
        ("a:b:c", "module:NAME"),
        ("a b:C", "module:NAME"),
        ("../x:C", "module:NAME"),
        (":C", "module:NAME"),
        ("mod:", "module:NAME"),
        ("loophound_no_such_module_xyz:P", "could not be imported"),
        ("loophound_test_packs:MISSING", "is not a StrategyPack"),
        ("loophound_test_packs:NOT_A_PACK", "is not a StrategyPack"),
    ],
)
def test_a_bad_pack_spec_is_refused(pack_module: str, spec: str, message: str) -> None:
    with pytest.raises(PackError, match=message):
        load_pack(spec)


def test_a_spec_must_be_text() -> None:
    with pytest.raises(PackError, match="module:NAME"):
        load_pack(5)  # type: ignore[arg-type]


def test_the_basic_pack_has_no_unfinished_text() -> None:
    for text in (BASIC.role, *BASIC.strategies.values()):
        assert "{" not in text and "TODO" not in text
