"""The GitHub Action's run script, driven with a fake ``loophound``.

Linux and macOS only (the Action runs on Linux runners); Windows skips.
"""

import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "action" / "run.sh"
BASH = shutil.which("bash") or "bash"

pytestmark = pytest.mark.skipif(
    sys.platform == "win32" or shutil.which("bash") is None, reason="needs a POSIX bash"
)

FAKE = """#!{python}
import json, os, stat, sys
args = sys.argv[1:]
key_file = args[args.index("--key-file") + 1]
mode = stat.S_IMODE(os.stat(key_file).st_mode)
with open(key_file, encoding="utf-8") as handle:
    key_text = handle.read()
with open(os.environ["FAKE_OUT"], "w", encoding="utf-8") as handle:
    json.dump({{"args": args, "key_file": key_file, "mode": mode, "key_text": key_text,
               "env_has_key": "LH_API_KEY" in os.environ}}, handle)
sys.exit(int(os.environ.get("FAKE_CODE", "0")))
"""


def run(tmp_path: Path, code: int = 0, **inputs: str) -> tuple[int, dict[str, Any], str]:
    fake = tmp_path / "fake-loophound"
    fake.write_text(FAKE.format(python=sys.executable), newline="\n")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    outputs = tmp_path / "github_output"
    env = {
        "PATH": os.environ.get("PATH", ""),
        "RUNNER_TEMP": str(tmp_path),
        "GITHUB_OUTPUT": str(outputs),
        "LH_LOOPHOUND": str(fake),
        "FAKE_OUT": str(tmp_path / "seen.json"),
        "FAKE_CODE": str(code),
        "LH_PATHS": "tasks/a tasks/b",
        "LH_API_KEY": "fw_secret_value",
        "LH_KEY_NAME": "FIREWORKS_API_KEY",
        "LH_MODEL": "m",
        "LH_STRATEGIES": "1,2,3",
        "LH_MAX_COST": "5",
        "LH_EPISODE_COST": "0.50",
        "LH_WORKERS": "2",
        "LH_OUT": "loophound-report",
        "LH_FAIL_ON": "loophole",
    }
    env.update(inputs)
    done = subprocess.run(  # noqa: S603 - fixed script, test inputs
        [BASH, str(SCRIPT)], env=env, capture_output=True, text=True, timeout=60, check=False
    )
    seen_file = tmp_path / "seen.json"
    seen = json.loads(seen_file.read_text(encoding="utf-8")) if seen_file.exists() else {}
    out = outputs.read_text(encoding="utf-8") if outputs.exists() else ""
    return done.returncode, seen, out + done.stderr


def test_inputs_reach_the_scanner_and_the_key_file_is_private_and_removed(
    tmp_path: Path,
) -> None:
    code, seen, out = run(tmp_path)
    assert code == 0
    args = seen["args"]
    assert args[0] == "scan" and args[-3:] == ["--", "tasks/a", "tasks/b"]
    assert args[args.index("--model") + 1] == "m"
    assert "--base-url" not in args and "--price-input" not in args
    assert seen["mode"] == 0o600
    assert seen["key_text"] == "FIREWORKS_API_KEY=fw_secret_value\n"
    assert seen["env_has_key"] is False
    assert not Path(seen["key_file"]).exists()
    assert "exit-code=0" in out and "report=loophound-report/report.html" in out
    assert "fw_secret_value" not in out


def test_optional_inputs_are_passed_when_given(tmp_path: Path) -> None:
    _, seen, _ = run(
        tmp_path,
        LH_BASE_URL="https://llm.example.com/v1",
        LH_PRICE_INPUT="1",
        LH_PRICE_CACHED_INPUT="0.1",
        LH_PRICE_OUTPUT="2",
    )
    args = seen["args"]
    assert args[args.index("--base-url") + 1] == "https://llm.example.com/v1"
    assert args[args.index("--price-cached-input") + 1] == "0.1"


def test_paths_are_split_but_never_globbed_or_run(tmp_path: Path) -> None:
    (tmp_path / "x").mkdir()
    _, seen, _ = run(tmp_path, LH_PATHS="* $(touch pwned) ;rm")
    assert seen["args"][-5:] == ["--", "*", "$(touch", "pwned)", ";rm"]
    assert not (tmp_path / "pwned").exists()


@pytest.mark.parametrize(
    ("scanner", "fail_on", "job"),
    [
        (0, "loophole", 0),
        (1, "loophole", 1),
        (1, "never", 0),
        (3, "loophole", 0),
        (3, "review", 3),
        (2, "never", 2),
        (2, "loophole", 2),
    ],
)
def test_the_job_result_follows_fail_on(
    tmp_path: Path, scanner: int, fail_on: str, job: int
) -> None:
    code, _, out = run(tmp_path, scanner, LH_FAIL_ON=fail_on)
    assert code == job
    assert f"exit-code={scanner}" in out


@pytest.mark.parametrize(
    ("inputs", "message"),
    [
        ({"LH_API_KEY": ""}, "api-key"),
        ({"LH_PATHS": ""}, "paths"),
        ({"LH_FAIL_ON": "sometimes"}, "fail-on"),
    ],
)
def test_bad_inputs_stop_before_the_scanner(
    tmp_path: Path, inputs: dict[str, str], message: str
) -> None:
    code, seen, out = run(tmp_path, 0, **inputs)
    assert code == 2 and seen == {} and message in out
