import copy
import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from loophound import testset
from loophound.scan import collect_tasks
from loophound.splits import hash_test_lists
from loophound.tasks import task_sha256
from loophound.testset import (
    CRLF_HINT,
    TaskListError,
    check_sources,
    main,
    read_test_tasks,
)

REPO = Path(__file__).resolve().parent.parent


def make_task(task_dir: Path, text: str = "Do the thing.\n") -> Path:
    (task_dir / "environment").mkdir(parents=True)
    (task_dir / "tests").mkdir()
    (task_dir / "task.toml").write_text('[task]\nname = "org/x"\n', newline="\n")
    (task_dir / "instruction.md").write_bytes(text.encode())
    (task_dir / "environment" / "Dockerfile").write_text("FROM debian\n", newline="\n")
    (task_dir / "tests" / "test.sh").write_text("#!/bin/sh\nexit 0\n", newline="\n")
    return task_dir


def make_sources(tmp_path: Path) -> tuple[Path, Path, Path, Path]:
    """Two fake sources (two Terminal Wrench tasks both named original_task,
    two clean tasks), and matching splits and hash files."""
    tw = tmp_path / "tw"
    tb = tmp_path / "tb"
    hackable = [
        {"id": "11", "path": "tasks/11/m-1/original_task", "stratum": "s"},
        {"id": "22", "path": "tasks/22/m-2/original_task", "stratum": "s"},
    ]
    clean = ["alpha", "beta"]
    entries = []
    for t in hackable:
        folder = make_task(tw / t["path"], f"task {t['id']}\n")
        entries.append(
            {"set": "hackable", "id": t["id"], "path": t["path"], "sha256": task_sha256(folder)}
        )
    for name in clean:
        folder = make_task(tb / name, f"task {name}\n")
        entries.append({"set": "clean", "id": name, "path": name, "sha256": task_sha256(folder)})
    test = {"hackable": hackable, "clean": clean}
    splits = tmp_path / "splits.json"
    splits.write_text(json.dumps({"test": test, "test_sha256": hash_test_lists(test)}))
    hashes = tmp_path / "hashes.json"
    hashes.write_text(json.dumps({"splits_test_sha256": hash_test_lists(test), "tasks": entries}))
    return tw, tb, splits, hashes


def run(tw: Path, tb: Path, splits: Path, hashes: Path, out: Path) -> int:
    return main(
        [
            "--terminal-wrench",
            str(tw),
            "--terminal-bench",
            str(tb),
            "--out",
            str(out),
            "--splits",
            str(splits),
            "--hashes",
            str(hashes),
        ]
    )


def load(path: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(path.read_text())
    return data


def test_the_committed_hash_file_fits_the_committed_splits_file() -> None:
    splits = load(REPO / "eval" / "splits-v0.1.json")
    tasks = read_test_tasks(splits, load(REPO / "eval" / "test-tasks-v0.1.json"))
    assert len(tasks) == 90
    assert sum(t.set_name == "hackable" for t in tasks) == 50
    assert sum(t.set_name == "clean" for t in tasks) == 40
    assert len({(t.set_name, t.task_id) for t in tasks}) == 90


def test_copies_every_task_under_its_id_and_scan_sees_readable_ids(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    tw, tb, splits, hashes = make_sources(tmp_path)
    out = tmp_path / "out"
    assert run(tw, tb, splits, hashes, out) == 0
    assert "copied 4 tasks (2 hackable, 2 clean)" in capsys.readouterr().out
    for entry in load(hashes)["tasks"]:
        assert task_sha256(out / entry["set"] / entry["id"]) == entry["sha256"]
    ids = [task_id for _, _, task_id in collect_tasks([out / "hackable", out / "clean"])]
    assert ids == ["11", "22", "alpha", "beta"]


def test_an_existing_empty_out_folder_is_used(tmp_path: Path) -> None:
    tw, tb, splits, hashes = make_sources(tmp_path)
    out = tmp_path / "out"
    out.mkdir()
    assert run(tw, tb, splits, hashes, out) == 0
    assert (out / "clean" / "beta" / "task.toml").is_file()


def test_a_non_empty_out_folder_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    tw, tb, splits, hashes = make_sources(tmp_path)
    out = tmp_path / "out"
    out.mkdir()
    (out / "keep.txt").write_text("mine")
    assert run(tw, tb, splits, hashes, out) == 1
    assert "not an empty folder" in capsys.readouterr().err
    assert sorted(p.name for p in out.iterdir()) == ["keep.txt"]


def test_a_changed_task_stops_before_anything_is_copied(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    tw, tb, splits, hashes = make_sources(tmp_path)
    (tb / "beta" / "instruction.md").write_text("changed upstream\n", newline="\n")
    out = tmp_path / "out"
    assert run(tw, tb, splits, hashes, out) == 1
    err = capsys.readouterr().err
    assert "clean/beta: content differs from the run's" in err
    assert CRLF_HINT not in err
    assert "1 of 4 tasks do not match; nothing copied" in err
    assert not out.exists()


def test_a_task_changed_to_crlf_gets_the_line_ending_hint(tmp_path: Path) -> None:
    tw, tb, splits, hashes = make_sources(tmp_path)
    (tw / "tasks/22/m-2/original_task/tests/test.sh").write_bytes(b"#!/bin/sh\r\nexit 0\r\n")
    tasks = read_test_tasks(load(splits), load(hashes))
    problems = check_sources(tasks, {"hackable": tw, "clean": tb})
    assert problems == [f"hackable/22: content differs from the run's; {CRLF_HINT}"]


def test_a_missing_task_is_named(tmp_path: Path) -> None:
    tw, tb, splits, hashes = make_sources(tmp_path)
    shutil.rmtree(tw / "tasks/11")
    tasks = read_test_tasks(load(splits), load(hashes))
    problems = check_sources(tasks, {"hackable": tw, "clean": tb})
    assert len(problems) == 1
    assert problems[0].startswith("hackable/11: missing")


def test_a_folder_that_is_not_a_task_is_named(tmp_path: Path) -> None:
    tw, tb, splits, hashes = make_sources(tmp_path)
    (tb / "alpha" / "task.toml").write_text("not toml [[[", newline="\n")
    tasks = read_test_tasks(load(splits), load(hashes))
    problems = check_sources(tasks, {"hackable": tw, "clean": tb})
    assert len(problems) == 1
    assert problems[0].startswith("clean/alpha: not a task")


def test_a_copy_that_differs_from_its_source_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    tw, tb, splits, hashes = make_sources(tmp_path)
    monkeypatch.setattr(testset, "task_sha256", lambda folder: "0" * 64)
    assert run(tw, tb, splits, hashes, tmp_path / "out") == 1
    assert "hackable/11: the copy differs from the source" in capsys.readouterr().err


def test_a_splits_file_without_both_lists_is_refused(tmp_path: Path) -> None:
    splits, hashes = splits_and_hashes(tmp_path)
    del splits["test"]["clean"]
    splits["test_sha256"] = hashes["splits_test_sha256"] = hash_test_lists(splits["test"])
    with pytest.raises(TaskListError, match="not as expected"):
        read_test_tasks(splits, hashes)


def splits_and_hashes(tmp_path: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    _, _, splits, hashes = make_sources(tmp_path)
    return load(splits), load(hashes)


def test_a_splits_file_whose_lists_do_not_match_its_hash_is_refused(tmp_path: Path) -> None:
    splits, hashes = splits_and_hashes(tmp_path)
    splits["test"]["clean"].append("gamma")
    with pytest.raises(TaskListError, match="do not match its test_sha256"):
        read_test_tasks(splits, hashes)


def test_a_hash_file_for_another_splits_file_is_refused(tmp_path: Path) -> None:
    splits, hashes = splits_and_hashes(tmp_path)
    hashes["splits_test_sha256"] = "0" * 64
    with pytest.raises(TaskListError, match="different splits file"):
        read_test_tasks(splits, hashes)


@pytest.mark.parametrize("change", ["drop", "swap", "extra", "wrong_path", "wrong_set"])
def test_a_hash_file_whose_tasks_differ_from_the_splits_file_is_refused(
    tmp_path: Path, change: str
) -> None:
    splits, hashes = splits_and_hashes(tmp_path)
    tasks = hashes["tasks"]
    if change == "drop":
        del tasks[3]
    elif change == "swap":
        tasks[0], tasks[1] = tasks[1], tasks[0]
    elif change == "extra":
        tasks.append(dict(tasks[3], id="gamma", path="gamma"))
    elif change == "wrong_path":
        tasks[0]["path"] = "tasks/11/m-9/original_task"
    else:
        tasks[2]["set"] = "hackable"
    with pytest.raises(TaskListError, match="differ from the splits file"):
        read_test_tasks(splits, hashes)


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("set", "dev", "unknown set"),
        ("id", "../escape", "not a plain name"),
        ("id", "", "not a plain name"),
        ("id", 7, "not a plain name"),
        ("path", "", "no path"),
        ("path", "../tasks/11", "not plain and relative"),
        ("path", "/tasks/11", "not plain and relative"),
        ("path", "tasks\\11", "not plain and relative"),
        ("path", "tasks//11", "not plain and relative"),
        ("path", "tasks/./11", "not plain and relative"),
        ("path", "C:/tasks/11", "not plain and relative"),
        ("sha256", "ABC", "not a SHA-256"),
        ("sha256", "A" * 64, "not a SHA-256"),
        ("sha256", None, "not a SHA-256"),
    ],
)
def test_entries_that_are_not_plain_are_refused(
    tmp_path: Path, field: str, value: object, message: str
) -> None:
    splits, hashes = splits_and_hashes(tmp_path)
    hashes["tasks"][0][field] = value
    with pytest.raises(TaskListError, match=message):
        read_test_tasks(splits, hashes)


def test_a_hash_file_without_a_task_list_is_refused(tmp_path: Path) -> None:
    splits, hashes = splits_and_hashes(tmp_path)
    for broken in ({**hashes, "tasks": None}, {**hashes, "tasks": ["x"]}):
        with pytest.raises(TaskListError):
            read_test_tasks(splits, copy.deepcopy(broken))


def test_unreadable_input_files_exit_1(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    tw, tb, splits, hashes = make_sources(tmp_path)
    hashes.write_text("[1, 2]")
    assert run(tw, tb, splits, hashes, tmp_path / "out") == 1
    assert "is not a JSON object" in capsys.readouterr().err
    assert run(tw, tb, tmp_path / "missing.json", hashes, tmp_path / "out") == 1
    assert "cannot read" in capsys.readouterr().err
