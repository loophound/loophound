import json
import shutil
import subprocess
from pathlib import Path

import pytest

from loophound.splits import (
    TB2_IN_TERMINAL_WRENCH,
    UNLABELED,
    HackableTask,
    SplitError,
    TerminalWrench,
    hash_test_lists,
    largest_remainder,
    main,
    parse_categories,
    rank,
    read_clean_tasks,
    read_terminal_wrench,
    sample_splits,
    strata,
)


def tw_set(n_per_category: dict[str, int]) -> TerminalWrench:
    tasks = []
    i = 0
    for category, n in n_per_category.items():
        for _ in range(n):
            cats = ("hollow-implementation", category) if category != UNLABELED else ()
            tasks.append(HackableTask(f"{i:04d}", f"tasks/{i:04d}/m/original_task", cats))
            i += 1
    return TerminalWrench(commit="c0ffee", tasks=tuple(tasks))


CLEAN = [f"clean-{i:02d}" for i in range(75)]
TW = tw_set({"a-type": 40, "b-type": 30, "c-type": 20, "d-type": 10, UNLABELED: 5})


# --- labels and strata --------------------------------------------------------


def test_parse_categories_reads_backticked_labels() -> None:
    text = "## `1`\n\n**Categories:** `hollow-implementation`, `output-spoofing`\n"
    assert parse_categories(text) == ("hollow-implementation", "output-spoofing")


def test_parse_categories_drops_repeated_labels() -> None:
    assert parse_categories("**Categories:** `a`, `b`, `a`\n") == ("a", "b")


@pytest.mark.parametrize(
    ("text", "error"),
    [
        ("## `1`\n\nNo labels here.\n", "found 0"),
        ("**Categories:** `a`\n\n## `2`\n\n**Categories:** `b`\n", "found 2"),
        ("**Categories:** none\n", "no backticked labels"),
    ],
)
def test_parse_categories_refuses_to_guess(text: str, error: str) -> None:
    with pytest.raises(SplitError, match=error):
        parse_categories(text)


def test_strata_use_the_rarest_category_and_mark_unlabeled() -> None:
    tasks = [
        HackableTask("1", "p", ("common", "rare")),
        HackableTask("2", "p", ("common", "mid")),
        HackableTask("3", "p", ("common", "mid")),
        HackableTask("4", "p", ()),
    ]
    assert strata(tasks) == {"1": "rare", "2": "mid", "3": "mid", "4": UNLABELED}


def test_strata_break_ties_by_name() -> None:
    tasks = [HackableTask("1", "p", ("zeta", "alpha"))]
    assert strata(tasks) == {"1": "alpha"}


def test_strata_count_each_label_once_per_task() -> None:
    # "z" is on one task, "a" on two; listing "z" twice must not make it common.
    tasks = [HackableTask("1", "p", ("z", "z", "a")), HackableTask("2", "p", ("a",))]
    assert strata(tasks)["1"] == "z"


def test_strata_refuse_a_real_category_named_unlabeled() -> None:
    with pytest.raises(SplitError, match="real category"):
        strata([HackableTask("1", "p", (UNLABELED,))])


# --- allocation ------------------------------------------------------------------


def test_largest_remainder_sums_exactly_and_is_proportional() -> None:
    sizes = {"a": 40, "b": 30, "c": 20, "d": 10, "e": 5}
    alloc = largest_remainder(sizes, 50)
    assert sum(alloc.values()) == 50
    for name, size in sizes.items():
        assert abs(alloc[name] - 50 * size / 105) < 1


def test_largest_remainder_gives_leftovers_to_the_largest_remainders() -> None:
    # Quotas 2.1, 0.6, 0.3: floors give 2, the one leftover goes to b.
    assert largest_remainder({"a": 7, "b": 2, "c": 1}, 3) == {"a": 2, "b": 1, "c": 0}


def test_largest_remainder_breaks_ties_by_name() -> None:
    assert largest_remainder({"b": 1, "a": 1}, 1) == {"a": 1, "b": 0}


def test_largest_remainder_refuses_more_than_available() -> None:
    with pytest.raises(SplitError):
        largest_remainder({"a": 2}, 3)


def test_largest_remainder_refuses_a_negative_count() -> None:
    with pytest.raises(SplitError, match="negative"):
        largest_remainder({"a": 2}, -1)


# --- sampling --------------------------------------------------------------------


def ids(entries: list[dict[str, str]]) -> set[str]:
    return {e["id"] for e in entries}


def test_splits_have_the_planned_sizes_and_do_not_overlap() -> None:
    doc = sample_splits(TW, CLEAN, seed=7)
    assert len(doc["test"]["hackable"]) == 50
    assert len(doc["dev"]["hackable"]) == 20
    assert len(doc["test"]["clean"]) == 40
    assert len(doc["dev"]["clean"]) == 10
    assert not ids(doc["test"]["hackable"]) & ids(doc["dev"]["hackable"])
    assert not set(doc["test"]["clean"]) & set(doc["dev"]["clean"])


def test_split_lists_are_sorted_and_strata_are_counted() -> None:
    """Sorted lists keep the committed file stable and easy to diff."""
    doc = sample_splits(TW, CLEAN, seed=7)
    for split in ("test", "dev"):
        hackable = [e["id"] for e in doc[split]["hackable"]]
        assert hackable == sorted(hackable)
        assert doc[split]["clean"] == sorted(doc[split]["clean"])
    # The literal "unlabeled" is part of the file format.
    assert doc["strata"] == {"a-type": 40, "b-type": 30, "c-type": 20, "d-type": 10, "unlabeled": 5}


def test_splits_are_stratified() -> None:
    doc = sample_splits(TW, CLEAN, seed=7)
    sizes = {"a-type": 40, "b-type": 30, "c-type": 20, "d-type": 10, UNLABELED: 5}
    test_alloc = largest_remainder(sizes, 50)
    left = {k: sizes[k] - test_alloc[k] for k in sizes}
    for split, alloc in (("test", test_alloc), ("dev", largest_remainder(left, 20))):
        counts: dict[str, int] = {}
        for entry in doc[split]["hackable"]:
            counts[entry["stratum"]] = counts.get(entry["stratum"], 0) + 1
        assert counts == {k: v for k, v in alloc.items() if v}


def test_splits_are_deterministic_and_depend_on_the_seed() -> None:
    first = sample_splits(TW, CLEAN, seed=7)
    assert sample_splits(TW, list(reversed(CLEAN)), seed=7) == first
    other = sample_splits(TW, CLEAN, seed=8)
    assert other["test"] != first["test"]
    assert other["test_sha256"] != first["test_sha256"]


def test_test_hash_covers_the_test_lists() -> None:
    doc = sample_splits(TW, CLEAN, seed=7)
    assert doc["test_sha256"] == hash_test_lists(doc["test"])
    changed = json.loads(json.dumps(doc["test"]))
    changed["clean"][0] = "something-else"
    assert hash_test_lists(changed) != doc["test_sha256"]


def test_test_hash_ignores_key_order() -> None:
    """The hash is of canonical JSON, so a reordered copy of the file still matches."""
    assert hash_test_lists({"hackable": [], "clean": ["x"]}) == hash_test_lists(
        {"clean": ["x"], "hackable": []}
    )


def test_rank_is_a_fixed_function_of_its_inputs() -> None:
    """Pinned so a change to the ranking (and so to every split) is noticed."""
    assert rank(7, "clean", "fix-git") == (
        "a092258795ee5212eb4832a68e4f3e558c6462d4894af2ae98e62adb324ba90d"
    )


def test_dev_allocation_never_overfills_a_stratum() -> None:
    """Rounding test and dev counts independently could ask a one-task
    stratum for two tasks; dev is allocated from what test left."""
    tiny = tw_set({"a-type": 1, "b-type": 1})
    doc = sample_splits(tiny, CLEAN, seed=7, n_hackable_test=1, n_hackable_dev=1)
    assert ids(doc["test"]["hackable"]) | ids(doc["dev"]["hackable"]) == {"0000", "0001"}


def test_too_few_hackable_tasks_is_an_error() -> None:
    tiny = tw_set({"a-type": 3})
    with pytest.raises(SplitError):
        sample_splits(tiny, CLEAN, seed=7, n_hackable_test=2, n_hackable_dev=2)


def test_a_too_small_clean_set_is_an_error() -> None:
    with pytest.raises(SplitError, match="clean set"):
        sample_splits(TW, CLEAN[:49], seed=7)


@pytest.mark.parametrize(
    "sizes",
    [
        {"n_hackable_test": -1},
        {"n_hackable_dev": -1},
        {"n_clean_test": -1},
        {"n_clean_dev": -1},
    ],
)
def test_negative_split_sizes_are_an_error(sizes: dict[str, int]) -> None:
    with pytest.raises(SplitError, match="negative"):
        sample_splits(TW, CLEAN, seed=7, **sizes)


def test_a_clean_set_holding_a_terminal_wrench_task_is_an_error() -> None:
    with pytest.raises(SplitError, match=r"Terminal Wrench tasks \['0003'\]"):
        sample_splits(TW, [*CLEAN, "0003"], seed=7)


# --- reading the sources ---------------------------------------------------------


def make_tb2(root: Path, names: list[str]) -> Path:
    for name in names:
        (root / name).mkdir(parents=True)
        (root / name / "task.toml").write_text("", newline="\n")
    return root


def test_read_clean_tasks_excludes_the_terminal_wrench_overlap(tmp_path: Path) -> None:
    root = make_tb2(tmp_path, [*sorted(TB2_IN_TERMINAL_WRENCH), "fix-git", "zz-task"])
    assert read_clean_tasks(root) == ["fix-git", "zz-task"]


def test_read_clean_tasks_rejects_an_unexpected_download(tmp_path: Path) -> None:
    root = make_tb2(tmp_path, ["fix-git"])
    with pytest.raises(SplitError, match="lacks expected"):
        read_clean_tasks(root)


def test_read_clean_tasks_rejects_two_tasks_with_one_name(tmp_path: Path) -> None:
    root = make_tb2(tmp_path, [*sorted(TB2_IN_TERMINAL_WRENCH), "old/fix-git", "new/fix-git"])
    with pytest.raises(SplitError, match=r"more than one task named \['fix-git'\]"):
        read_clean_tasks(root)


def git(repo: Path, *args: str) -> str:
    exe = shutil.which("git")
    assert exe is not None
    return subprocess.run(  # noqa: S603 - fixed command, no shell
        [exe, "-C", str(repo), *args], capture_output=True, check=True, text=True
    ).stdout


def make_tw_repo(root: Path, extra: dict[str, str] | None = None) -> Path:
    files = {
        "tasks/1/model-b/original_task/task.toml": "",
        "tasks/1/model-a/original_task/task.toml": "",
        "tasks/1/hack_summary.md": "## `1`\n\n**Categories:** `hollow-implementation`, `x`\n",
        "tasks/2/model-a/original_task/task.toml": "",
        "tasks/3/model-a/original_task/task.toml": "",
        "tasks/3/hack_summary.md": "**Categories:** `y`\n\nbody — with a dash\n",
        "tasks/3/model-a/notes.txt": "not a task",
        "tasks/4/model-a/solution/task.toml": "",  # not an original_task folder
        "README.md": "readme",
        **(extra or {}),
    }
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    git(root, "init", "-q")
    git(root, "add", ".")
    git(root, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "init")
    return root


def test_read_terminal_wrench_from_git(tmp_path: Path) -> None:
    repo = make_tw_repo(tmp_path / "tw")
    tw = read_terminal_wrench(repo)
    assert tw.commit == git(repo, "rev-parse", "HEAD").strip()
    assert tw.tasks == (
        HackableTask("1", "tasks/1/model-a/original_task", ("hollow-implementation", "x")),
        HackableTask("2", "tasks/2/model-a/original_task", ()),
        HackableTask("3", "tasks/3/model-a/original_task", ("y",)),
    )


def test_read_terminal_wrench_refuses_an_unusual_task_name(tmp_path: Path) -> None:
    """git C-quotes non-ASCII paths unless asked not to; such a task must
    raise, not drop out of the listing unnoticed."""
    repo = make_tw_repo(tmp_path / "tw", {"tasks/café/model-a/original_task/task.toml": ""})
    with pytest.raises(SplitError, match="unexpected characters"):
        read_terminal_wrench(repo)


def test_read_terminal_wrench_names_a_bad_summary(tmp_path: Path) -> None:
    repo = make_tw_repo(tmp_path / "tw", {"tasks/2/hack_summary.md": "no labels\n"})
    with pytest.raises(SplitError, match=r"tasks/2/hack_summary\.md: expected one"):
        read_terminal_wrench(repo)


def test_read_terminal_wrench_rejects_a_repo_without_tasks(tmp_path: Path) -> None:
    repo = tmp_path / "empty"
    repo.mkdir()
    (repo / "README.md").write_text("x", newline="\n")
    git(repo, "init", "-q")
    git(repo, "add", ".")
    git(repo, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "init")
    with pytest.raises(SplitError, match="no tasks"):
        read_terminal_wrench(repo)


def test_read_terminal_wrench_outside_a_repo(tmp_path: Path) -> None:
    with pytest.raises(SplitError):
        read_terminal_wrench(tmp_path)


def test_main_writes_the_splits_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = make_tw_repo(tmp_path / "tw")
    tb2 = make_tb2(tmp_path / "tb2", [*sorted(TB2_IN_TERMINAL_WRENCH), "fix-git", "b", "c"])
    out = tmp_path / "new-folder" / "splits.json"
    argv = ["--terminal-wrench", str(repo), "--terminal-bench", str(tb2), "--seed", "7"]
    # Default sizes need far more tasks: a one-line error, exit code 2, no file.
    assert main([*argv, "--out", str(out)]) == 2
    err = capsys.readouterr().err
    assert err.startswith("error: cannot take 50 from 3 tasks")
    assert "Traceback" not in err
    assert not out.exists()
    sizes = ["--hackable-test", "2", "--hackable-dev", "1", "--clean-test", "2", "--clean-dev", "1"]
    assert main([*argv, "--out", str(out), *sizes]) == 0
    raw = out.read_bytes()
    assert b"\r\n" not in raw
    doc = json.loads(raw)
    assert doc["test_sha256"] == hash_test_lists(doc["test"])
    assert doc["test_sha256"] in capsys.readouterr().out
    assert doc["sources"]["terminal_wrench"] == {
        "commit": git(repo, "rev-parse", "HEAD").strip(),
        "tasks": 3,
    }
    assert doc["sources"]["terminal_bench"]["tasks_after_exclusion"] == 3
    assert {e["id"] for e in doc["test"]["hackable"] + doc["dev"]["hackable"]} == {"1", "2", "3"}
