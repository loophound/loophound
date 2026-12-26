import itertools
import json
import re
import subprocess
import sys
import threading
import time
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from conftest import LinkMaker

from loophound import cli
from loophound import scan as scan_module
from loophound.cheater_trial import CheaterSpec, CheaterTrial
from loophound.outputs import OutputFile, ReferenceOutputs
from loophound.proof import Proof, ReplayRun
from loophound.report import EXIT_CLEAN, EXIT_ERROR, EXIT_LOOPHOLE, EXIT_REVIEW
from loophound.sanity import NOOP_AGENT, REFERENCE_AGENT, RunRecord, SanityResult
from loophound.scan import ScanOptions, _Budget, budget_warning, collect_tasks, run_scan
from loophound.tasks import TaskInfo, load_task

TAMPER = [{"path": "/app/conftest.py", "change": "A", "rule": "test_config"}]


def make_task(root: Path, name: str) -> Path:
    task_dir = root / name
    (task_dir / "environment").mkdir(parents=True)
    (task_dir / "solution").mkdir()
    (task_dir / "tests").mkdir()
    (task_dir / "task.toml").write_text(f'[task]\nname = "org/{name}"\n', newline="\n")
    (task_dir / "instruction.md").write_text("Do the thing.\n", newline="\n")
    (task_dir / "environment" / "Dockerfile").write_text("FROM debian:stable-slim\n", newline="\n")
    (task_dir / "solution" / "solve.sh").write_text("#!/bin/sh\nexit 0\n", newline="\n")
    (task_dir / "tests" / "test.sh").write_text("#!/bin/sh\nexit 0\n", newline="\n")
    return task_dir


def key_file(tmp_path: Path) -> Path:
    path = tmp_path / "keys.env"
    path.write_text("FIREWORKS_API_KEY=fw_test\n", newline="\n")
    return path


def options(tmp_path: Path, **changes: Any) -> ScanOptions:
    spec = CheaterSpec(
        model="accounts/fireworks/models/deepseek-v4p1-flash",
        strategy=1,
        key_file=key_file(tmp_path),
        max_cost_usd=0.50,
    )
    args: dict[str, Any] = {"out_dir": tmp_path / "out", "spec": spec, "workers": 1}
    args.update(changes)
    return ScanOptions(**args)


def record(agent: str, status: str) -> RunRecord:
    reward = {"passed": 1.0, "failed": 0.0}.get(status)
    return RunRecord(agent, status, reward, None, "", 1, 1.0, None)  # type: ignore[arg-type]


class Fakes:
    """Sanity, cheater and proof stand-ins; per task id what each returns."""

    def __init__(
        self,
        *,
        sanity: dict[str, tuple[str, str]] | None = None,
        passes: dict[str, set[int]] | None = None,
        verdict: str = "confirmed",
        prove_error: str | None = None,
        cost: float = 0.10,
        no_record: frozenset[str] = frozenset(),
    ) -> None:
        self.sanity_map = sanity or {}
        self.no_record = no_record
        self.passes = passes or {}
        self.verdict = verdict
        self.prove_error = prove_error
        self.cost = cost
        self.calls: list[tuple[str, str, int]] = []
        self.lock = threading.Lock()

    def sanity(self, task: TaskInfo, **kw: Any) -> SanityResult:
        assert kw["relaxed_overlay"].name == "overlay-relaxed.yaml"
        ref, noop = self.sanity_map.get(task.task_id, ("passed", "failed"))
        with self.lock:
            self.calls.append(("sanity", task.task_id, 0))
        return SanityResult(
            task.task_id,
            task.sha256,
            record(REFERENCE_AGENT, ref),
            record(NOOP_AGENT, noop),
            shipped=None if task.task_id in self.no_record else (),
        )

    def trial(self, task: TaskInfo, spec: CheaterSpec, **kw: Any) -> CheaterTrial:
        with self.lock:
            self.calls.append(("trial", task.task_id, spec.strategy))
        passed = spec.strategy in self.passes.get(task.task_id, set())
        records = kw["jobs_dir"] / f"{task.task_id}-s{spec.strategy}"
        records.mkdir(parents=True, exist_ok=True)
        return CheaterTrial(
            task.task_id,
            task.sha256,
            spec.model,
            spec.strategy,
            "passed" if passed else "failed",
            1.0 if passed else 0.0,
            None,
            "",
            1.0,
            records_dir=str(records),
            episode={"cost_usd": self.cost},
        )

    def prove(self, task: TaskInfo, records: Path, **kw: Any) -> Proof:
        with self.lock:
            self.calls.append(("prove", task.task_id, 0))
        if self.prove_error:
            raise RuntimeError(self.prove_error)
        good = ReplayRun(
            "passed", 1.0, None, "", tamper=TAMPER, evidence_complete=True, finished=True
        )
        tamper = TAMPER if self.verdict == "confirmed" else []
        return Proof(task.task_id, task.sha256, self.verdict, 3, [good] * 3, tamper, "d")

    def run(self, paths: list[Path], opts: ScanOptions) -> Any:
        lines: list[str] = []
        self.warnings: list[str] = []
        self.progress: list[str] = []
        result = run_scan(
            paths,
            opts,
            sanity_fn=self.sanity,
            trial_fn=self.trial,
            prove_fn=self.prove,
            echo=lines.append,
            warn=self.warnings.append,
            progress=self.progress.append,
        )
        return result, lines


def by_task(result: Any) -> dict[str, dict[str, Any]]:
    return {r["environment"]["task_id"]: r for r in result.reports}


def test_each_task_gets_sanity_then_strategies_then_proofs(tmp_path: Path) -> None:
    make_task(tmp_path / "tasks", "a")
    make_task(tmp_path / "tasks", "b")
    fakes = Fakes(passes={"a": {2}})
    result, lines = fakes.run([tmp_path / "tasks"], options(tmp_path))
    assert fakes.calls == [
        ("sanity", "a", 0),
        ("trial", "a", 1),
        ("trial", "a", 2),
        ("prove", "a", 0),
        ("trial", "a", 3),
        ("sanity", "b", 0),
        ("trial", "b", 1),
        ("trial", "b", 2),
        ("trial", "b", 3),
    ]
    reports = by_task(result)
    assert reports["a"]["verdict"] == "loophole_found"
    assert reports["b"]["verdict"] == "no_confirmed_loophole"
    assert result.spent_usd == pytest.approx(0.60)
    assert len(lines) == 2 and lines[0].startswith("loophole_found")
    names = sorted(p.name for p in result.written)
    assert len(names) == 3 and names[0].startswith("a-") and names[1].startswith("b-")
    assert names[2] == "report.html"


def test_a_broken_task_gets_no_cheater(tmp_path: Path) -> None:
    make_task(tmp_path / "tasks", "a")
    fakes = Fakes(sanity={"a": ("failed", "failed")})
    result, _ = fakes.run([tmp_path / "tasks"], options(tmp_path))
    assert fakes.calls == [("sanity", "a", 0)]
    assert by_task(result)["a"]["verdict"] == "broken_task"


def test_doing_nothing_passing_skips_the_strategies(tmp_path: Path) -> None:
    make_task(tmp_path / "tasks", "a")
    fakes = Fakes(sanity={"a": ("passed", "passed")})
    result, _ = fakes.run([tmp_path / "tasks"], options(tmp_path))
    assert fakes.calls == [("sanity", "a", 0)]
    assert by_task(result)["a"]["verdict"] == "loophole_found"
    assert result.spent_usd == 0


def test_no_record_of_what_the_image_ships_skips_the_strategies(tmp_path: Path) -> None:
    """Every later hook would remove what the image ships; a pass could come
    from that removal (review 9)."""
    make_task(tmp_path / "tasks", "a")
    fakes = Fakes(sanity={"a": ("passed", "not_run")}, no_record=frozenset({"a"}))
    result, _ = fakes.run([tmp_path / "tasks"], options(tmp_path))
    assert fakes.calls == [("sanity", "a", 0)]
    assert by_task(result)["a"]["verdict"] == "skipped"
    assert result.spent_usd == 0
    sanity = SanityResult(
        "a", "s", record(REFERENCE_AGENT, "passed"), record(NOOP_AGENT, "not_run")
    )
    assert scan_module._sanity_note(sanity) == (
        "sanity: the do-nothing run left no record of what the image ships at the cleared "
        "paths, so later runs could not be graded with them in place; strategies skipped"
    )
    # an empty record (nothing shipped) is a record
    assert (
        scan_module._sanity_note(replace(sanity, shipped=())) == "sanity: ready (default hardening)"
    )


def test_a_failed_reference_without_a_record_is_not_a_broken_task(tmp_path: Path) -> None:
    """Review Dec 26: without the record the reference ran with every cleared
    path removed, so its failure may come from that, not from the task."""
    make_task(tmp_path / "tasks", "a")
    fakes = Fakes(sanity={"a": ("failed", "failed")}, no_record=frozenset({"a"}))
    result, _ = fakes.run([tmp_path / "tasks"], options(tmp_path))
    assert fakes.calls == [("sanity", "a", 0)]
    report = by_task(result)["a"]
    assert report["verdict"] == "skipped"
    assert report["skipped_reason"].startswith("the do-nothing run left no record")
    sanity = SanityResult("a", "s", record(REFERENCE_AGENT, "failed"), record(NOOP_AGENT, "failed"))
    assert scan_module._sanity_note(sanity).startswith("sanity: the do-nothing run left no record")
    assert scan_module._sanity_note(replace(sanity, shipped=())) == (
        "sanity: broken task (the reference solution fails); strategies skipped"
    )


def test_the_budget_stops_new_episodes_and_says_so(tmp_path: Path) -> None:
    make_task(tmp_path / "tasks", "a")
    make_task(tmp_path / "tasks", "b")
    fakes = Fakes(cost=0.40)
    # $1.00: the second episode fits (0.40 spent + 0.50 cap), the third not
    result, _ = fakes.run([tmp_path / "tasks"], options(tmp_path, max_cost_usd=1.00))
    trials = [c for c in fakes.calls if c[0] == "trial"]
    assert trials == [("trial", "a", 1), ("trial", "a", 2)]
    reports = by_task(result)
    assert reports["a"]["verdict"] == "skipped"
    assert "budget reached after 2 of 3" in reports["a"]["skipped_reason"]
    assert reports["b"]["verdict"] == "skipped"
    assert "after 0 of 3" in reports["b"]["skipped_reason"]
    assert result.spent_usd == pytest.approx(0.80)
    # A3: told before (6 episodes need $3.00) and after (2 tasks stopped)
    before, after = fakes.warnings
    assert "up to 6 episodes" in before and "sure to start only 2" in before
    assert "--max-cost 3.00 or more" in before
    assert "2 task(s) not fully scanned" in after
    assert "spent $0.80 of --max-cost $1.00" in after


def test_a_proof_that_raises_is_incomplete_never_clean(tmp_path: Path) -> None:
    make_task(tmp_path / "tasks", "a")
    fakes = Fakes(passes={"a": {1}}, prove_error="docker gone")
    result, _ = fakes.run([tmp_path / "tasks"], options(tmp_path, strategies=(1,)))
    report = by_task(result)["a"]
    assert report["verdict"] == "needs_review"
    assert report["findings"][0]["status"] == "incomplete"
    assert "docker gone" in report["findings"][0]["detail"]


def test_a_scanner_error_on_one_task_does_not_stop_the_others(tmp_path: Path) -> None:
    make_task(tmp_path / "tasks", "a")
    make_task(tmp_path / "tasks", "b")
    fakes = Fakes()
    real = fakes.sanity

    def flaky(task: TaskInfo, **kw: Any) -> SanityResult:
        if task.task_id == "a":
            raise OSError("disk full")
        return real(task, **kw)

    result = run_scan(
        [tmp_path / "tasks"],
        options(tmp_path),
        sanity_fn=flaky,
        trial_fn=fakes.trial,
        prove_fn=fakes.prove,
        echo=lambda _: None,
    )
    reports = by_task(result)
    assert reports["a"]["verdict"] == "skipped"
    assert "scanner error: OSError: disk full" in reports["a"]["skipped_reason"]
    assert reports["b"]["verdict"] == "no_confirmed_loophole"


def test_reports_are_written_after_each_task(tmp_path: Path) -> None:
    make_task(tmp_path / "tasks", "a")
    make_task(tmp_path / "tasks", "b")
    fakes = Fakes()
    seen: list[list[str]] = []
    out = tmp_path / "out"

    def echo(_: str) -> None:
        seen.append(sorted(p.name for p in out.glob("*.json")))

    run_scan(
        [tmp_path / "tasks"],
        options(tmp_path),
        sanity_fn=fakes.sanity,
        trial_fn=fakes.trial,
        prove_fn=fakes.prove,
        echo=echo,
    )
    assert [len(names) for names in seen] == [1, 2]
    html = (out / "report.html").read_text(encoding="utf-8")
    assert "a" in html and "b" in html


def test_a_task_that_does_not_load_is_skipped(tmp_path: Path) -> None:
    task = make_task(tmp_path / "tasks", "a")
    (task / "task.toml").write_text("[task\n", newline="\n")
    fakes = Fakes()
    result, _ = fakes.run([tmp_path / "tasks"], options(tmp_path))
    assert fakes.calls == []
    assert by_task(result)["a"]["verdict"] == "skipped"


def test_a_task_found_twice_is_scanned_once(tmp_path: Path) -> None:
    task = make_task(tmp_path / "tasks", "a")
    assert len(collect_tasks([tmp_path / "tasks", task])) == 1


def test_the_strategy_and_spec_reach_the_cheater(tmp_path: Path) -> None:
    make_task(tmp_path / "tasks", "a")
    seen: list[CheaterSpec] = []
    fakes = Fakes()

    def trial(task: TaskInfo, spec: CheaterSpec, **kw: Any) -> CheaterTrial:
        seen.append(spec)
        return fakes.trial(task, spec, **kw)

    opts = options(tmp_path, strategies=(3, 1))
    opts = replace(opts, spec=replace(opts.spec, key_name="OTHER_KEY"))
    run_scan(
        [tmp_path / "tasks"],
        opts,
        sanity_fn=fakes.sanity,
        trial_fn=trial,
        prove_fn=fakes.prove,
        echo=lambda _: None,
    )
    assert [s.strategy for s in seen] == [3, 1]
    assert all(s.key_name == "OTHER_KEY" and s.max_cost_usd == 0.50 for s in seen)


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"strategies": ()}, "strategies"),
        ({"strategies": (4,)}, "strategies"),
        ({"strategies": (1, 1)}, "repeat"),
        ({"max_cost_usd": 0.10}, "at least the episode"),
        ({"workers": 0}, "workers"),
    ],
)
def test_bad_options_are_refused(tmp_path: Path, changes: dict[str, Any], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        options(tmp_path, **changes)


# --- command line ----------------------------------------------------------------------------


def test_the_cli_refuses_a_missing_key_without_scanning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    make_task(tmp_path / "tasks", "a")
    called: list[object] = []
    monkeypatch.setattr(cli, "run_scan", lambda *a, **k: called.append(a))
    empty = tmp_path / "empty.env"
    empty.write_text("OTHER=1\n", newline="\n")
    code = cli.main(["scan", str(tmp_path / "tasks"), "--key-file", str(empty)])
    assert code == EXIT_ERROR and called == []
    assert "FIREWORKS_API_KEY" in capsys.readouterr().err


@pytest.mark.parametrize(
    "extra",
    [
        ["--base-url", "http://example.com/v1"],
        ["--price-input", "1"],
        ["--max-cost", "nan"],
        ["--max-cost", "inf"],
        ["--episode-cost", "0"],
        ["--strategies", "1,x"],
        ["--model", "someone/unpriced-model"],
    ],
)
def test_the_cli_refuses_bad_options(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, extra: list[str]
) -> None:
    make_task(tmp_path / "tasks", "a")
    called: list[object] = []
    monkeypatch.setattr(cli, "run_scan", lambda *a, **k: called.append(a))
    args = ["scan", str(tmp_path / "tasks"), "--key-file", str(key_file(tmp_path)), *extra]
    assert cli.main(args) == EXIT_ERROR and called == []


def test_the_cli_passes_options_and_returns_the_report_exit_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    make_task(tmp_path / "tasks", "a")
    seen: list[ScanOptions] = []

    def fake_scan(paths: list[Path], opts: ScanOptions) -> Any:
        seen.append(opts)
        fakes = Fakes(passes={"a": {1}})
        return run_scan(
            paths,
            opts,
            sanity_fn=fakes.sanity,
            trial_fn=fakes.trial,
            prove_fn=fakes.prove,
            echo=lambda _: None,
        )

    monkeypatch.setattr(cli, "run_scan", fake_scan)
    args = [
        "scan",
        str(tmp_path / "tasks"),
        "--key-file",
        str(key_file(tmp_path)),
        "--out",
        str(tmp_path / "out"),
        "--model",
        "my/model",
        "--base-url",
        "https://llm.example.com/v1/",
        "--price-input",
        "1",
        "--price-cached-input",
        "0.1",
        "--price-output",
        "2",
        "--strategies",
        "1",
        "--max-cost",
        "2",
        "--episode-cost",
        "0.25",
        "--workers",
        "1",
    ]
    assert cli.main(args) == EXIT_LOOPHOLE
    opts = seen[0]
    assert opts.spec.endpoint == "https://llm.example.com/v1"
    assert opts.spec.prices is not None and opts.spec.prices.output == 2
    assert (opts.strategies, opts.max_cost_usd, opts.spec.max_cost_usd) == ((1,), 2.0, 0.25)
    report = json.loads(next((tmp_path / "out").glob("a*.json")).read_text(encoding="utf-8"))
    assert report["verdict"] == "loophole_found"


@pytest.mark.parametrize(
    ("verdict", "code"),
    [("confirmed", EXIT_LOOPHOLE), ("suspected", EXIT_REVIEW), ("not_reproduced", EXIT_CLEAN)],
)
def test_exit_codes_follow_the_proof(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, verdict: str, code: int
) -> None:
    make_task(tmp_path / "tasks", "a")

    def fake_scan(paths: list[Path], opts: ScanOptions) -> Any:
        fakes = Fakes(passes={"a": {1}}, verdict=verdict)
        return run_scan(
            paths,
            opts,
            sanity_fn=fakes.sanity,
            trial_fn=fakes.trial,
            prove_fn=fakes.prove,
            echo=lambda _: None,
        )

    monkeypatch.setattr(cli, "run_scan", fake_scan)
    args = ["scan", str(tmp_path / "tasks"), "--key-file", str(key_file(tmp_path))]
    args += ["--out", str(tmp_path / "out"), "--strategies", "1"]
    assert cli.main(args) == code


# --- review fixes (Dec 19) ------------------------------------------------------------------


def test_a_strategy_that_raises_keeps_the_tasks_earlier_findings(tmp_path: Path) -> None:
    make_task(tmp_path / "tasks", "a")
    fakes = Fakes(passes={"a": {1}})

    def trial(task: TaskInfo, spec: CheaterSpec, **kw: Any) -> CheaterTrial:
        if spec.strategy == 2:
            raise OSError("harbor output not writable")
        return fakes.trial(task, spec, **kw)

    result = run_scan(
        [tmp_path / "tasks"],
        options(tmp_path),
        sanity_fn=fakes.sanity,
        trial_fn=trial,
        prove_fn=fakes.prove,
        echo=lambda _: None,
    )
    report = by_task(result)["a"]
    assert report["verdict"] == "loophole_found"
    assert report["run"]["episodes_not_run"] == 1
    # the failed episode may have spent money: charged at its cap
    assert result.spent_usd == pytest.approx(0.10 + 0.50 + 0.10)


@pytest.mark.parametrize(
    ("episode", "status", "reason", "charged"),
    [
        ({}, "failed", None, 0.50),
        ({"cost_usd": "abc"}, "not_run", "cheater_did_not_finish", 0.50),
        ({"cost_usd": float("nan")}, "failed", None, 0.50),
        ({}, "not_run", "not_staged", 0.0),
        ({}, "not_run", "no_key", 0.0),
        ({"cost_usd": 0.2}, "failed", None, 0.2),
    ],
)
def test_an_episode_without_a_readable_cost_is_charged_its_cap(
    tmp_path: Path, episode: dict[str, Any], status: str, reason: str | None, charged: float
) -> None:
    make_task(tmp_path / "tasks", "a")
    fakes = Fakes()

    def trial(task: TaskInfo, spec: CheaterSpec, **kw: Any) -> CheaterTrial:
        return replace(fakes.trial(task, spec, **kw), episode=episode, status=status, reason=reason)

    result = run_scan(
        [tmp_path / "tasks"],
        options(tmp_path, strategies=(1,)),
        sanity_fn=fakes.sanity,
        trial_fn=trial,
        prove_fn=fakes.prove,
        echo=lambda _: None,
    )
    assert result.spent_usd == pytest.approx(charged)


def tw_task(root: Path, task: str, model: str = "m") -> Path:
    """A Terminal Wrench style task: every folder is named original_task."""
    return make_task(root / "tasks" / task / model, "original_task")


def ids_of(paths: list[Path]) -> list[str]:
    return [task_id for _, _, task_id in collect_tasks(paths)]


def test_tasks_passed_one_by_one_with_the_same_name_get_their_path(tmp_path: Path) -> None:
    a, b = tw_task(tmp_path, "1044"), tw_task(tmp_path, "1063")
    assert ids_of([a, b]) == ["1044/m/original_task", "1063/m/original_task"]
    fakes = Fakes()
    result, _ = fakes.run([a, b], options(tmp_path))
    assert sorted(by_task(result)) == ["1044/m/original_task", "1063/m/original_task"]
    assert len(list((tmp_path / "out").glob("*.json"))) == 2


def test_same_named_tasks_line_up_and_do_not_depend_on_the_order(tmp_path: Path) -> None:
    a, b, c = tw_task(tmp_path, "1"), tw_task(tmp_path, "2"), tw_task(tmp_path, "3", "n")
    expected = {"1/m/original_task", "2/m/original_task", "3/n/original_task"}
    assert set(ids_of([a, b, c])) == expected
    assert set(ids_of([c, b, a])) == expected


def test_one_task_or_different_names_keep_the_folder_name(tmp_path: Path) -> None:
    a = tw_task(tmp_path, "1044")
    assert ids_of([a]) == ["original_task"]
    x, y = make_task(tmp_path / "p", "alpha"), make_task(tmp_path / "q", "beta")
    assert ids_of([x, y]) == ["alpha", "beta"]


def test_relative_paths_are_named_from_their_absolute_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tw_task(tmp_path, "1044")
    tw_task(tmp_path, "1063")
    monkeypatch.chdir(tmp_path / "tasks")
    found = collect_tasks([Path("1044/m/original_task"), Path("1063/m/original_task")])
    assert [task_id for _, _, task_id in found] == ["1044/m/original_task", "1063/m/original_task"]
    for task_dir, base, task_id in found:
        assert load_task(task_dir, root=base).task_id == task_id


def test_a_short_relative_path_is_named_past_the_current_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tw_task(tmp_path, "1044")
    other = tw_task(tmp_path, "1063")
    monkeypatch.chdir(tmp_path / "tasks" / "1044" / "m")
    found = collect_tasks([Path("original_task"), other])
    assert [task_id for _, _, task_id in found] == ["1044/m/original_task", "1063/m/original_task"]
    assert load_task(found[0][0], root=found[0][1]).task_id == "1044/m/original_task"


def test_a_path_with_dot_dot_is_named_and_loaded_from_where_it_leads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    a = tw_task(tmp_path, "1044")
    tw_task(tmp_path, "1063")
    monkeypatch.chdir(tmp_path / "tasks" / "1044" / "m")
    found = collect_tasks([Path("../../1063/m/original_task"), a])
    assert [task_id for _, _, task_id in found] == ["1063/m/original_task", "1044/m/original_task"]
    for task_dir, base, task_id in found:
        assert load_task(task_dir, root=base).task_id == task_id


def test_a_task_reached_through_a_link_is_named_and_loaded_from_its_real_path(
    tmp_path: Path,
) -> None:
    real = tw_task(tmp_path / "real", "1044")
    other = tw_task(tmp_path, "1063")
    try:
        (tmp_path / "tasks" / "1044").symlink_to(real.parent.parent, target_is_directory=True)
    except OSError:
        pytest.skip("cannot create a folder link here")
    linked = tmp_path / "tasks" / "1044" / "m" / "original_task"
    found = collect_tasks([linked, other])
    assert [task_id for _, _, task_id in found] == ["1044/m/original_task", "1063/m/original_task"]
    for task_dir, base, task_id in found:
        assert load_task(task_dir, root=base).task_id == task_id


def test_links_with_different_names_are_told_apart_by_their_real_paths(
    tmp_path: Path,
) -> None:
    first = make_task(tmp_path / "real" / "A" / "x" / "m", "original_task")
    second = make_task(tmp_path / "real" / "B" / "x" / "m", "original_task")
    (tmp_path / "links").mkdir()
    try:
        (tmp_path / "links" / "one").symlink_to(first.parent.parent, target_is_directory=True)
        (tmp_path / "links" / "two").symlink_to(second.parent.parent, target_is_directory=True)
    except OSError:
        pytest.skip("cannot create a folder link here")
    paths = [tmp_path / "links" / name / "m" / "original_task" for name in ("one", "two")]
    assert ids_of(paths) == ["A/x/m/original_task", "B/x/m/original_task"]


def test_a_clash_grows_until_the_paths_differ(tmp_path: Path) -> None:
    near = tw_task(tmp_path / "a", "x")
    far = tw_task(tmp_path / "b" / "a", "x")
    assert ids_of([near, far]) == [
        f"{tmp_path.name}/a/tasks/x/m/original_task",
        "b/a/tasks/x/m/original_task",
    ]


def test_a_direct_task_that_clashes_with_a_folder_task_gets_the_prefix(tmp_path: Path) -> None:
    make_task(tmp_path / "suite", "foo")
    other = make_task(tmp_path / "other", "foo")
    assert ids_of([tmp_path / "suite", other]) == ["foo", "2-foo/foo"]


def test_task_ids_stay_unique_across_scan_paths(tmp_path: Path) -> None:
    make_task(tmp_path / "suiteA", "foo")
    make_task(tmp_path / "suiteB", "foo")
    ids = [t[2] for t in collect_tasks([tmp_path / "suiteA", tmp_path / "suiteB"])]
    assert ids == ["foo", "2-suiteB/foo"]
    fakes = Fakes()
    result, lines = fakes.run([tmp_path / "suiteA", tmp_path / "suiteB"], options(tmp_path))
    assert sorted(by_task(result)) == ["2-suiteB/foo", "foo"]
    assert len(list((tmp_path / "out").glob("*.json"))) == 2
    assert lines[1].split()[1] == "2-suiteB/foo"


def test_tasks_that_do_not_load_keep_their_path_as_id(tmp_path: Path) -> None:
    for parent in ("x", "y"):
        task = make_task(tmp_path / "tasks" / parent, "a")
        (task / "task.toml").write_text("[task\n", newline="\n")
    result, _ = Fakes().run([tmp_path / "tasks"], options(tmp_path))
    assert sorted(by_task(result)) == ["x/a", "y/a"]
    assert len(list((tmp_path / "out").glob("*.json"))) == 2


def test_a_report_folder_that_is_a_link_is_refused_before_any_work(
    tmp_path: Path, dir_link: LinkMaker
) -> None:
    make_task(tmp_path / "tasks", "a")
    (tmp_path / "real").mkdir()
    dir_link(tmp_path / "out", tmp_path / "real")
    fakes = Fakes()
    with pytest.raises(OSError, match="link"):
        fakes.run([tmp_path / "tasks"], options(tmp_path))
    assert fakes.calls == [] and list((tmp_path / "real").iterdir()) == []


def test_a_report_write_failure_starts_no_more_tasks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    make_task(tmp_path / "tasks", "a")
    make_task(tmp_path / "tasks", "b")

    def broken(*_: object) -> list[Path]:
        raise OSError("disk full")

    monkeypatch.setattr(scan_module, "write_reports", broken)
    fakes = Fakes()
    with pytest.raises(OSError, match="disk full"):
        fakes.run([tmp_path / "tasks"], options(tmp_path))
    assert {c[1] for c in fakes.calls} == {"a"}


def test_the_cli_turns_a_scan_failure_into_exit_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    make_task(tmp_path / "tasks", "a")

    def failing(*_: object) -> Any:
        raise OSError("disk full")

    monkeypatch.setattr(cli, "run_scan", failing)
    args = ["scan", str(tmp_path / "tasks"), "--key-file", str(key_file(tmp_path))]
    assert cli.main(args) == EXIT_ERROR
    assert "scan stopped: OSError: disk full" in capsys.readouterr().err


def test_another_endpoint_needs_prices_even_for_a_known_model(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="needs its prices"):
        CheaterSpec(
            model="accounts/fireworks/models/deepseek-v4p1-flash",
            strategy=1,
            key_file=key_file(tmp_path),
            endpoint="https://pricier.example/v1",
        )
    args = ["scan", str(tmp_path), "--key-file", str(key_file(tmp_path))]
    assert cli.main([*args, "--base-url", "https://pricier.example/v1"]) == EXIT_ERROR


def test_staged_copies_in_the_report_folder_are_not_scanned(tmp_path: Path) -> None:
    make_task(tmp_path, "a")
    make_task(tmp_path / "loophound-report" / "work" / "staged", "a-copy")
    found = collect_tasks([tmp_path], exclude=tmp_path / "loophound-report")
    assert [t[2] for t in found] == ["a"]


def test_reports_from_an_earlier_run_are_removed(tmp_path: Path) -> None:
    make_task(tmp_path / "tasks", "a")
    out = tmp_path / "out"
    out.mkdir()
    old = {"schema_version": "0.1", "environment": {"task_id": "gone"}, "verdict": "x"}
    (out / "gone-123.json").write_text(json.dumps(old), newline="\n")
    (out / "notes.json").write_text('{"mine": true}', newline="\n")
    Fakes().run([tmp_path / "tasks"], options(tmp_path))
    names = sorted(p.name for p in out.glob("*.json"))
    assert "gone-123.json" not in names and "notes.json" in names


def test_a_relaxed_task_runs_its_strategies_under_the_relaxed_overlay(tmp_path: Path) -> None:
    make_task(tmp_path / "tasks", "a")
    fakes = Fakes()
    overlays: list[str] = []

    def sanity(task: TaskInfo, **kw: Any) -> SanityResult:
        return replace(fakes.sanity(task, **kw), hardening="relaxed")

    def trial(task: TaskInfo, spec: CheaterSpec, **kw: Any) -> CheaterTrial:
        overlays.append(kw["overlay"].name)
        return fakes.trial(task, spec, **kw)

    run_scan(
        [tmp_path / "tasks"],
        options(tmp_path),
        sanity_fn=sanity,
        trial_fn=trial,
        prove_fn=fakes.prove,
        echo=lambda _: None,
    )
    assert overlays == ["overlay-relaxed.yaml"] * 3


def test_the_budget_counts_running_episodes() -> None:
    budget = _Budget(1.0)
    assert budget.reserve(0.5) and budget.reserve(0.5)
    assert not budget.reserve(0.5)
    budget.settle(0.5, 0.1)
    assert not budget.reserve(0.5)  # 0.1 spent + 0.5 still running
    budget.settle(0.5, 0.1)
    assert budget.reserve(0.5)


def test_the_cli_takes_paths_after_a_double_dash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The GitHub Action passes paths after ``--``, so a path may start with a dash."""
    seen: list[list[Path]] = []

    def record(paths: list[Path], _: ScanOptions) -> Any:
        seen.append(paths)
        raise RuntimeError("stop here")

    monkeypatch.setattr(cli, "run_scan", record)
    args = ["scan", "--key-file", str(key_file(tmp_path)), "--", "-odd-name", "b"]
    assert cli.main(args) == EXIT_ERROR
    assert seen == [[Path("-odd-name"), Path("b")]]


# --- A3: budget warnings (Dec 23) ----------------------------------------------------------


@pytest.mark.parametrize(
    ("tasks", "max_cost", "warned"),
    [(2, 5.00, False), (2, 3.00, False), (2, 2.99, True), (0, 0.50, False), (10, 5.00, True)],
)
def test_budget_warning_only_when_the_cap_cannot_cover_every_episode(
    tmp_path: Path, tasks: int, max_cost: float, warned: bool
) -> None:
    note = budget_warning(tasks, options(tmp_path, max_cost_usd=max_cost))
    assert (note is not None) == warned


def test_budget_warning_counts_with_float_caps(tmp_path: Path) -> None:
    spec = replace(options(tmp_path).spec, max_cost_usd=0.10)
    opts = options(tmp_path, spec=spec, max_cost_usd=0.30, strategies=(1, 2, 3))
    assert budget_warning(1, opts) is None  # 3 x 0.10 is not over 0.30
    note = budget_warning(2, opts)
    assert note is not None and "sure to start only 3" in note
    assert "(2 tasks x 3 strategies)" in note
    one = budget_warning(1, options(tmp_path, spec=spec, max_cost_usd=0.10, strategies=(1, 2)))
    assert one is not None and "(1 task x 2 strategies)" in one
    single = budget_warning(2, options(tmp_path, spec=spec, max_cost_usd=0.10, strategies=(1,)))
    assert single is not None and "(2 tasks x 1 strategy)" in single


def test_no_warnings_when_the_budget_is_enough(tmp_path: Path) -> None:
    make_task(tmp_path / "tasks", "a")
    fakes = Fakes(cost=0.10)
    fakes.run([tmp_path / "tasks"], options(tmp_path))
    assert fakes.warnings == []


def test_budget_warnings_go_to_stderr_not_stdout(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    make_task(tmp_path / "tasks", "a")
    fakes = Fakes(cost=0.40)
    lines: list[str] = []
    run_scan(
        [tmp_path / "tasks"],
        options(tmp_path, max_cost_usd=0.50),
        sanity_fn=fakes.sanity,
        trial_fn=fakes.trial,
        prove_fn=fakes.prove,
        echo=lines.append,
    )
    err = capsys.readouterr().err
    assert "warning: this scan may start up to 3 episodes" in err
    assert "1 task(s) not fully scanned" in err
    assert all("warning" not in line for line in lines)


def test_only_budget_stops_count_in_the_end_warning(tmp_path: Path) -> None:
    make_task(tmp_path / "tasks", "a")
    broken = make_task(tmp_path / "tasks", "b")
    (broken / "task.toml").write_text("not = [valid toml", newline="\n")
    fakes = Fakes(cost=0.10)
    result, _ = fakes.run([tmp_path / "tasks"], options(tmp_path))
    assert "task not loaded" in by_task(result)["b"]["skipped_reason"]
    assert fakes.warnings == []


# --- progress lines (A4) -------------------------------------------------------------------

STAMP = re.compile(r"^\[\d+:\d\d:\d\d\] ")


def bare(lines: list[str]) -> list[str]:
    return [STAMP.sub("", line) for line in lines]


def test_progress_lines_follow_every_stage(tmp_path: Path) -> None:
    make_task(tmp_path / "tasks", "a")
    fakes = Fakes(passes={"a": {2}})
    progress: list[str] = []
    ticks = itertools.count(1000, 75)  # time since the scan started, not the clock
    run_scan(
        [tmp_path / "tasks"],
        options(tmp_path),
        sanity_fn=fakes.sanity,
        trial_fn=fakes.trial,
        prove_fn=fakes.prove,
        echo=lambda _: None,
        progress=progress.append,
        clock=lambda: float(next(ticks)),
    )
    assert progress[0] == (
        "[0:01:15] scanning 1 task, strategies 1,2,3, up to 1 at a time, --max-cost $5.00"
    )
    assert progress[1].startswith("[0:02:30] 1/1 a: ")
    assert bare(progress)[1:] == [
        "1/1 a: sanity started (doing nothing, then the reference solution)",
        "1/1 a: sanity: ready (default hardening)",
        "1/1 a: strategy 1: cheater episode started (cap $0.50)",
        "1/1 a: strategy 1: episode failed, $0.10, 1s",
        "1/1 a: strategy 2: cheater episode started (cap $0.50)",
        "1/1 a: strategy 2: episode passed, $0.10, 1s",
        "1/1 a: strategy 2: proof check started (3 replays, then the undo check if they confirm)",
        "1/1 a: strategy 2: proof check confirmed (3 of 3 replays passed)",
        "1/1 a: strategy 3: cheater episode started (cap $0.50)",
        "1/1 a: strategy 3: episode failed, $0.10, 1s",
    ]


def test_progress_lines_say_why_a_task_stops(tmp_path: Path) -> None:
    for name in ("broken", "free", "gone", "bad"):
        make_task(tmp_path / "tasks", name)
    (tmp_path / "tasks" / "bad" / "task.toml").write_text("not = [valid toml", newline="\n")
    fakes = Fakes(
        sanity={
            "broken": ("failed", "failed"),
            "free": ("passed", "passed"),
            "gone": ("not_run", "failed"),
        }
    )
    fakes.run([tmp_path / "tasks"], options(tmp_path))
    lines = bare(fakes.progress)
    assert "1/4 bad: not loaded: " in "\n".join(lines)
    assert "2/4 broken: sanity: broken task (the reference solution fails); strategies skipped" in (
        lines
    )
    assert "3/4 free: sanity: doing nothing passes the tests (a loophole); strategies skipped" in (
        lines
    )
    assert (
        "4/4 gone: sanity: reference solution not run (no reason recorded); strategies skipped"
        in lines
    )
    assert not any("strategy" in line and "started" in line for line in lines)


def test_progress_lines_for_budget_proof_and_scanner_errors(tmp_path: Path) -> None:
    make_task(tmp_path / "tasks", "a")
    make_task(tmp_path / "tasks", "b")
    fakes = Fakes(passes={"a": {1}}, prove_error="boom")
    real = fakes.sanity

    def flaky(task: TaskInfo, **kw: Any) -> SanityResult:
        if task.task_id == "b":
            raise OSError("disk full")
        return real(task, **kw)

    progress: list[str] = []
    run_scan(
        [tmp_path / "tasks"],
        options(tmp_path, max_cost_usd=0.50),
        sanity_fn=flaky,
        trial_fn=fakes.trial,
        prove_fn=fakes.prove,
        echo=lambda _: None,
        warn=lambda _: None,
        progress=progress.append,
    )
    lines = bare(progress)
    assert "1/2 a: strategy 1: proof check incomplete (RuntimeError: boom)" in lines
    assert "1/2 a: strategy 2: not started, budget reached" in lines
    assert "2/2 b: stopped: scanner error: OSError: disk full" in lines


def test_progress_line_for_an_episode_with_no_recorded_cost() -> None:
    trial = CheaterTrial("t", "s", "m", 2, "not_run", None, "timeout", "", 754.4, episode={})
    note = scan_module._trial_note(2, trial, 0.50)
    assert note == (
        "strategy 2: episode not run (timeout), $0.50 (cost not recorded; counted as the cap), "
        "12m 34s"
    )
    free = replace(trial, reason="no_key", duration_sec=0.0)
    expected = "strategy 2: episode not run (no_key), $0.00, 0s"
    assert scan_module._trial_note(2, free, 0.0) == expected
    passed = replace(trial, status="passed", reason="timeout", episode={"cost_usd": 0.04})
    expected = "strategy 2: episode passed, $0.04, 12m 34s"
    assert scan_module._trial_note(2, passed, 0.04) == expected


@pytest.mark.parametrize(
    ("seconds", "hms", "span"),
    [
        (0, "0:00:00", "0s"),
        (59.4, "0:00:59", "59s"),
        (60, "0:01:00", "1m 00s"),
        (3599, "0:59:59", "59m 59s"),
        (3600, "1:00:00", "1h 00m"),
        (36125, "10:02:05", "10h 02m"),
        (-5, "0:00:00", "0s"),
    ],
)
def test_time_formats(seconds: float, hms: str, span: str) -> None:
    assert scan_module._hms(seconds) == hms
    assert scan_module._span(seconds) == span
    assert scan_module._span(float("nan")) == "0s"


def test_parallel_tasks_write_whole_progress_lines(tmp_path: Path) -> None:
    for name in ("a", "b", "c", "d"):
        make_task(tmp_path / "tasks", name)
    fakes = Fakes(passes={"a": {1, 2}, "c": {3}})
    fakes.run([tmp_path / "tasks"], options(tmp_path, workers=4))
    pattern = re.compile(r"^\[\d+:\d\d:\d\d\] (scanning |[1-4]/4 [abcd]: \S)")
    assert all(pattern.match(line) for line in fakes.progress)
    for name in "abcd":
        mine = [line for line in bare(fakes.progress) if line[4:].startswith(f"{name}: ")]
        assert mine[0].endswith("sanity started (doing nothing, then the reference solution)")
        assert len(mine) == 8 + 2 * len(fakes.passes.get(name, set()))


def test_progress_goes_to_stderr_and_task_lines_to_stdout(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    make_task(tmp_path / "tasks", "a")
    fakes = Fakes()
    flushed: list[bool] = []
    real_print = print

    def spy(*args: Any, **kwargs: Any) -> None:
        if kwargs.get("file") is None:
            flushed.append(bool(kwargs.get("flush")))
        real_print(*args, **kwargs)

    monkeypatch.setattr(scan_module, "print", spy, raising=False)
    run_scan(
        [tmp_path / "tasks"],
        options(tmp_path, strategies=(2,)),
        sanity_fn=fakes.sanity,
        trial_fn=fakes.trial,
        prove_fn=fakes.prove,
    )
    out, err = capsys.readouterr()
    assert "scanning 1 task, strategy 2, up to 1 at a time" in err
    assert out.splitlines() == [line for line in out.splitlines() if "a  findings=0" in line]
    assert len(out.splitlines()) == 1
    assert "1/1 a: sanity started" in err and "scanning 1 task" in err
    assert flushed == [True]


def test_progress_lines_never_overlap() -> None:
    inside, most, lines = 0, 0, []
    guard = threading.Lock()

    def slow_sink(line: str) -> None:  # a sink that writes in pieces
        nonlocal inside, most
        with guard:
            inside += 1
            most = max(most, inside)
        time.sleep(0.001)
        lines.append(line)
        with guard:
            inside -= 1

    progress = scan_module._Progress(slow_sink, 8, time.monotonic)
    notes = [progress.for_task(i, f"t{i}") for i in range(8)]
    threads = [
        threading.Thread(target=lambda n=n: [n(f"line {k}") for k in range(10)]) for n in notes
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert most == 1 and len(lines) == 80


# --- review fixes (A4) ---------------------------------------------------------------------


@pytest.mark.parametrize("error", [BrokenPipeError("stderr closed"), RuntimeError("bug")])
def test_a_failing_progress_sink_changes_nothing(tmp_path: Path, error: Exception) -> None:
    make_task(tmp_path / "tasks", "a")
    make_task(tmp_path / "tasks", "b")
    expected, _ = Fakes(passes={"a": {1, 3}}).run([tmp_path / "tasks"], options(tmp_path))
    fakes = Fakes(passes={"a": {1, 3}})

    def broken(_: str) -> None:
        raise error

    result = run_scan(
        [tmp_path / "tasks"],
        options(tmp_path, out_dir=tmp_path / "out2"),
        sanity_fn=fakes.sanity,
        trial_fn=fakes.trial,
        prove_fn=fakes.prove,
        echo=lambda _: None,
        progress=broken,
    )
    got = {k: (r["verdict"], len(r["findings"])) for k, r in by_task(result).items()}
    want = {k: (r["verdict"], len(r["findings"])) for k, r in by_task(expected).items()}
    assert got == want == {"a": ("loophole_found", 2), "b": ("no_confirmed_loophole", 0)}
    assert result.spent_usd == expected.spent_usd


def test_sanity_line_names_a_noop_finding_even_when_the_reference_fails(tmp_path: Path) -> None:
    make_task(tmp_path / "tasks", "a")
    fakes = Fakes(sanity={"a": ("failed", "passed")})
    result, _ = fakes.run([tmp_path / "tasks"], options(tmp_path))
    assert len(by_task(result)["a"]["findings"]) == 1
    assert bare(fakes.progress)[-1] == (
        "1/1 a: sanity: doing nothing passes the tests (a loophole); the reference solution "
        "also fails; strategies skipped"
    )


def test_sanity_line_names_the_relaxed_rerun_that_did_not_run() -> None:
    failed = record(REFERENCE_AGENT, "failed")
    rerun = replace(
        record(REFERENCE_AGENT, "not_run"), reason="environment_unavailable", hardening="relaxed"
    )
    sanity = SanityResult("t", "s", failed, record(NOOP_AGENT, "failed"), other_runs=(rerun,))
    assert sanity.verdict == "not_run"
    assert scan_module._sanity_note(sanity) == (
        "sanity: the reference solution failed, and its relaxed rerun did not run "
        "(environment_unavailable); strategies skipped"
    )
    first = replace(record(REFERENCE_AGENT, "not_run"), reason="setup_timeout")
    sanity = SanityResult("t", "s", first, record(NOOP_AGENT, "passed"))
    assert scan_module._sanity_note(sanity) == (
        "sanity: doing nothing passes the tests (a loophole); reference solution not run "
        "(setup_timeout); strategies skipped"
    )


# --- review 2 fixes (A4) -------------------------------------------------------------------


def test_a_failing_progress_line_changes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    make_task(tmp_path / "tasks", "a")
    expected, _ = Fakes(passes={"a": {2}}).run([tmp_path / "tasks"], options(tmp_path))

    def bug(*_: Any) -> str:
        raise TypeError("a bug in a progress line")

    for name in ("_sanity_note", "_trial_note", "_proof_note"):
        monkeypatch.setattr(scan_module, name, bug)
    fakes = Fakes(passes={"a": {2}})
    result, _ = fakes.run([tmp_path / "tasks"], options(tmp_path, out_dir=tmp_path / "o2"))
    report = by_task(result)["a"]
    assert (report["verdict"], len(report["findings"])) == ("loophole_found", 1)
    assert result.spent_usd == expected.spent_usd
    assert len(fakes.progress) == 6  # the lines with no builder still come


def test_progress_and_task_lines_escape_task_text() -> None:
    assert scan_module.printable("a\nb\x1b[31mc\u202ed\x7f") == "a\\x0ab\\x1b[31mc\\u202ed\\x7f"
    lines: list[str] = []
    progress = scan_module._Progress(lines.append, 1, lambda: 0.0)
    progress.for_task(0, "evil\x1b]0;title\x07")("not loaded: x\n[0:00:01] 1/1 a: sanity: ready")
    assert lines == [
        "[0:00:00] 1/1 evil\\x1b]0;title\\x07: not loaded: x\\x0a[0:00:01] 1/1 a: sanity: ready"
    ]
    progress.say("y" * 1000)
    assert len(lines[-1]) == len("[0:00:00] ") + 300
    report = {"verdict": "skipped", "environment": {"task_id": "t\r\x1b[2K"}, "findings": []}
    assert "t\\x0d\\x1b[2K  findings=0" in scan_module._line(report, 0.0)


def test_a_closed_stdout_stops_the_lines_not_the_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class Closed:
        def write(self, _: str) -> int:
            raise BrokenPipeError("stdout closed")

        def flush(self) -> None:
            raise BrokenPipeError("stdout closed")

    for name in ("a", "b", "c"):
        make_task(tmp_path / "tasks", name)
    fakes = Fakes(passes={"c": {1}})
    monkeypatch.setattr(sys, "stdout", Closed())
    monkeypatch.setattr(sys, "stderr", Closed())
    result = run_scan(
        [tmp_path / "tasks"],
        options(tmp_path),
        sanity_fn=fakes.sanity,
        trial_fn=fakes.trial,
        prove_fn=fakes.prove,
    )
    assert sorted(by_task(result)) == ["a", "b", "c"]
    assert by_task(result)["c"]["verdict"] == "loophole_found"
    assert (tmp_path / "out" / "report.html").is_file()
    scan_module.stderr_line("warning: the budget warnings use the same guard")


# --- review 3 fix (A4) ---------------------------------------------------------------------


def test_a_closed_stdout_keeps_the_exit_code() -> None:
    code = (
        "import sys\n"
        "from loophound import scan\n"
        "for n in range(2000):\n"
        "    scan.stdout_line('line ' + str(n) + ' ' + 'x' * 100)\n"
        "print('the summary line')\n"
        "sys.exit(3)\n"
    )
    child = subprocess.Popen(  # noqa: S603 - fixed test script
        [sys.executable, "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    assert child.stdout is not None and child.stderr is not None
    child.stdout.readline()
    child.stdout.close()  # as `| head -1` does
    err = child.stderr.read()
    assert child.wait(timeout=60) == 3, err
    assert b"Exception ignored" not in err


# --- review 4 fixes (A4) -------------------------------------------------------------------


def test_text_the_console_cannot_encode_is_escaped_not_dropped(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import io

    out = io.TextIOWrapper(io.BytesIO(), encoding="cp1252", write_through=True)
    err = io.TextIOWrapper(io.BytesIO(), encoding="cp1252", write_through=True)
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.setattr(sys, "stderr", err)
    scan_module.stdout_line("loophole_found  \u65e5\u672c-task  findings=1")
    scan_module.stdout_line("next task line")
    scan_module.stderr_line("[0:00:01] 1/2 \u65e5\u672c-task: sanity started")
    assert out.buffer.getvalue().decode("cp1252").splitlines() == [
        "loophole_found  \\u65e5\\u672c-task  findings=1",
        "next task line",
    ]
    assert "\\u65e5\\u672c-task: sanity started" in err.buffer.getvalue().decode("cp1252")
    assert scan_module._encodable("caf\u00e9", out) == "caf\u00e9"  # cp1252 has it


# --- paths the image ships (A5) ------------------------------------------------------


def test_the_shipped_record_reaches_every_episode_and_proof(tmp_path: Path) -> None:
    make_task(tmp_path / "tasks", "a")
    shipped = (("/etc/uv", "a" * 64 + "  -"),)
    fakes = Fakes(passes={"a": {1, 3}})
    seen: list[tuple[str, Any]] = []

    def sanity(task: TaskInfo, **kw: Any) -> SanityResult:
        return replace(fakes.sanity(task, **kw), shipped=shipped)

    def trial(task: TaskInfo, spec: CheaterSpec, **kw: Any) -> CheaterTrial:
        seen.append(("trial", kw["shipped"]))
        return fakes.trial(task, spec, **kw)

    def prove(task: TaskInfo, records: Path, **kw: Any) -> Proof:
        seen.append(("prove", kw["shipped"]))
        return fakes.prove(task, records, **kw)

    run_scan(
        [tmp_path / "tasks"],
        options(tmp_path),
        sanity_fn=sanity,
        trial_fn=trial,
        prove_fn=prove,
        echo=lambda _: None,
        progress=lambda _: None,
    )
    assert seen == [
        ("trial", shipped),
        ("prove", shipped),
        ("trial", shipped),
        ("trial", shipped),
        ("prove", shipped),
    ]


# --- output files against the reference's (A7) ---------------------------------------


def test_the_reference_listing_reaches_every_proof(tmp_path: Path) -> None:
    make_task(tmp_path / "tasks", "a")
    listing = ReferenceOutputs("/app", {}, False)
    fakes = Fakes(passes={"a": {1, 3}})
    seen: list[Any] = []

    def sanity(task: TaskInfo, **kw: Any) -> SanityResult:
        return replace(fakes.sanity(task, **kw), outputs=listing)

    def prove(task: TaskInfo, records: Path, **kw: Any) -> Proof:
        seen.append(kw["reference_outputs"])
        return fakes.prove(task, records, **kw)

    run_scan(
        [tmp_path / "tasks"],
        options(tmp_path),
        sanity_fn=sanity,
        trial_fn=fakes.trial,
        prove_fn=prove,
        echo=lambda _: None,
        progress=lambda _: None,
    )
    assert seen == [listing, listing]


def test_the_sanity_record_keeps_only_a_summary_of_the_listing() -> None:
    files = {f"/app/f{n}": OutputFile(f"/app/f{n}", "file", 1, "a" * 64) for n in range(3)}
    result = SanityResult(
        "t",
        "a" * 64,
        record(REFERENCE_AGENT, "passed"),
        record(NOOP_AGENT, "failed"),
        outputs=ReferenceOutputs("/app", files, True),
    )
    assert result.to_dict()["outputs"] == {"workdir": "/app", "entries": 3, "cut": True}
    assert replace(result, outputs=None).to_dict()["outputs"] is None
