from collections.abc import Callable
from pathlib import Path

import pytest

from loophound import __version__, cli
from loophound.cli import main
from loophound.fixcheck import FixCheckError
from loophound.report import EXIT_ERROR
from loophound.tasks import TaskLoadError


def test_version_flag_prints_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == f"loophound {__version__}"


def test_no_arguments_prints_help_and_succeeds(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == 0
    assert "usage: loophound" in capsys.readouterr().out


ESCAPE = "name\x1b[2J\u202e"


def _raise(exc: Exception) -> Callable[..., None]:
    def fail(*args: object, **kwargs: object) -> None:
        raise exc

    return fail


@pytest.mark.parametrize(
    "exc",
    [TaskLoadError(f"bad task {ESCAPE}"), RuntimeError(f"broke on {ESCAPE}")],
)
def test_scan_error_lines_are_escaped(
    exc: Exception,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Review Dec 26: exception text, which can hold task text such as folder
    names, reached the terminal unescaped."""
    key = tmp_path / ".env"
    key.write_text("FIREWORKS_API_KEY=k\n", encoding="utf-8")
    monkeypatch.setattr(cli, "run_scan", _raise(exc))
    assert cli.main(["scan", str(tmp_path), "--key-file", str(key)]) == EXIT_ERROR
    err = capsys.readouterr().err
    assert "\x1b" not in err and "\u202e" not in err
    assert "name\\x1b[2J\\u202e" in err


@pytest.mark.parametrize(
    "exc",
    [FixCheckError(f"bad report {ESCAPE}"), RuntimeError(f"broke on {ESCAPE}")],
)
def test_check_fix_error_lines_are_escaped(
    exc: Exception,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(cli, "load_task", _raise(exc))
    out = tmp_path / "out"
    code = cli.main(["check-fix", str(tmp_path), "--report", str(tmp_path), "--out", str(out)])
    assert code == EXIT_ERROR
    err = capsys.readouterr().err
    assert "\x1b" not in err and "\u202e" not in err
    assert "name\\x1b[2J\\u202e" in err
