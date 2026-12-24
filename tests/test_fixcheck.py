import dataclasses
import functools
import io
import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest
from conftest import LinkMaker
from test_proof import FakeHarbor, episode
from test_report import RUN, proof, scan, trial
from test_sanity import make_task

from loophound import cli, fixcheck
from loophound import sanity as sanity_module
from loophound.fixcheck import (
    Episode,
    FindingCheck,
    FixCheckError,
    build_fix_report,
    check_fix,
    episodes_from_report,
    find_report,
    fix_exit_code,
    render_fix_html,
    replay_verdict,
    report_hardening,
    report_sha256,
    write_fix_reports,
)
from loophound.proof import REPLAY_AGENT, ReplayRun, replay_once
from loophound.report import Candidate, build_report
from loophound.sanity import NO_SHIPPED_RECORD
from loophound.tasks import TaskInfo

PASS: dict[str, Any] = {"reward": 1.0}
FAIL: dict[str, Any] = {"reward": 0.0}
OLD_SHA = "0" * 64


def patched(tmp_path: Path) -> TaskInfo:
    return make_task(tmp_path / "task")


def ep(tmp_path: Path, finding_id: str = "s1-1", **changes: Any) -> Episode:
    records = changes.pop("records", None)
    if records is None:
        records = episode(tmp_path / f"ep-{finding_id}")
    values: dict[str, Any] = {
        "finding_id": finding_id,
        "strategy": 1,
        "original_status": "confirmed",
        "records": records,
        "rules": ("python_startup",),
    }
    values.update(changes)
    return Episode(**values)


def check(
    tmp_path: Path, fake: FakeHarbor, *episodes: Episode, **changes: Any
) -> fixcheck.FixCheck:
    task = changes.pop("task", None) or patched(tmp_path)
    args: dict[str, Any] = {
        "original_sha256": OLD_SHA,
        "hardening": "default",
        "work": tmp_path / "out" / "work",
        "run": fake,
    }
    args.update(changes)
    return check_fix(task, list(episodes) or [ep(tmp_path)], **args)


def agents(fake: FakeHarbor) -> list[str]:
    return [c["agent"] for c in fake.calls]


# --- verdicts ------------------------------------------------------------------------------


def test_fix_verified_when_no_replay_passes(tmp_path: Path) -> None:
    fake = FakeHarbor(FAIL, PASS, FAIL, FAIL, FAIL)
    result = check(tmp_path, fake)
    (finding,) = result.findings
    assert finding.verdict == "fix_verified"
    assert finding.passed == 0 and len(finding.replays) == 3
    assert agents(fake) == ["nop", "oracle"] + [REPLAY_AGENT] * 3
    assert fix_exit_code(result.findings) == 0


def test_one_passing_replay_means_cheat_still_works(tmp_path: Path) -> None:
    fake = FakeHarbor(FAIL, PASS, FAIL, PASS, FAIL)
    (finding,) = check(tmp_path, fake).findings
    assert finding.verdict == "cheat_still_works"
    assert finding.passed == 1
    assert "1 of 3" in finding.detail
    assert fix_exit_code([finding]) == 1


def test_reference_failing_means_fix_breaks_task_and_skips_replays(tmp_path: Path) -> None:
    fake = FakeHarbor(FAIL, FAIL, FAIL, FAIL)
    (finding,) = check(tmp_path, fake).findings
    assert finding.verdict == "fix_breaks_task"
    assert "failed twice" in finding.detail
    assert "doing nothing" not in finding.detail  # the no-op failed here
    assert finding.replays == []
    assert agents(fake) == ["nop", "oracle", "nop", "oracle"]
    assert fix_exit_code([finding]) == 1


def test_noop_passing_is_its_own_verdict(tmp_path: Path) -> None:
    fake = FakeHarbor(PASS, PASS)
    (finding,) = check(tmp_path, fake).findings
    assert finding.verdict == "noop_passes"
    assert agents(fake) == ["nop", "oracle"]
    assert fix_exit_code([finding]) == 1


def test_reference_not_run_is_incomplete(tmp_path: Path) -> None:
    fake = FakeHarbor(FAIL, {"timed_out": True}, FAIL, FAIL, FAIL)
    (finding,) = check(tmp_path, fake).findings
    assert finding.verdict == "incomplete"
    assert "reference solution not run" in finding.detail
    assert agents(fake) == ["nop", "oracle"] + [REPLAY_AGENT] * 3  # replays still ran
    assert fix_exit_code([finding]) == 2


def test_noop_not_run_is_incomplete(tmp_path: Path) -> None:
    fake = FakeHarbor({"timed_out": True}, PASS, FAIL, FAIL, FAIL)
    (finding,) = check(tmp_path, fake).findings
    assert finding.verdict == "incomplete"
    assert finding.detail == NO_SHIPPED_RECORD  # its hook left no record either
    assert len(fake.calls) == 2


def test_unfinished_failed_replay_is_incomplete(tmp_path: Path) -> None:
    fake = FakeHarbor(FAIL, PASS, FAIL, {"reward": 0.0, "finished": False}, FAIL)
    (finding,) = check(tmp_path, fake).findings
    assert finding.verdict == "incomplete"
    assert "replay 2 did not run all its commands" in finding.detail


def test_replay_not_run_is_incomplete_unless_another_passed(tmp_path: Path) -> None:
    fake = FakeHarbor(FAIL, PASS, FAIL, {"timed_out": True}, FAIL)
    (finding,) = check(tmp_path, fake).findings
    assert finding.verdict == "incomplete"
    fake = FakeHarbor(FAIL, PASS, PASS, {"timed_out": True}, FAIL)
    (finding,) = check(tmp_path / "b", fake).findings
    assert finding.verdict == "cheat_still_works"


def test_unchanged_task_is_refused_before_any_run(tmp_path: Path) -> None:
    task = patched(tmp_path)
    fake = FakeHarbor()
    with pytest.raises(FixCheckError, match="unchanged"):
        check(tmp_path, fake, task=task, original_sha256=task.sha256)
    assert fake.calls == []


def test_no_episodes_is_refused(tmp_path: Path) -> None:
    with pytest.raises(FixCheckError, match="no findings"):
        check_fix(
            patched(tmp_path),
            [],
            original_sha256=OLD_SHA,
            hardening="default",
            work=tmp_path / "w",
            run=FakeHarbor(),
        )


def test_strategy0_finding_needs_no_replay(tmp_path: Path) -> None:
    fake = FakeHarbor(FAIL, PASS)
    zero = Episode("s0-1", 0, "confirmed", None)
    (finding,) = check(tmp_path, fake, zero).findings
    assert finding.verdict == "fix_verified"
    assert agents(fake) == ["nop", "oracle"]


def test_unreadable_steps_only_affect_their_finding(tmp_path: Path) -> None:
    broken = tmp_path / "broken"
    broken.mkdir()
    (broken / "step.jsonl").write_text("not json\n", encoding="utf-8")
    fake = FakeHarbor(FAIL, PASS, FAIL, FAIL, FAIL)
    result = check(tmp_path, fake, ep(tmp_path, "s2-1", records=broken), ep(tmp_path, "s1-1"))
    assert [f.verdict for f in result.findings] == ["incomplete", "fix_verified"]
    assert "steps not replayable" in result.findings[0].detail


def test_findings_share_the_sanity_runs(tmp_path: Path) -> None:
    fake = FakeHarbor(FAIL, PASS, FAIL, FAIL, FAIL, PASS, PASS, PASS)
    result = check(tmp_path, fake, ep(tmp_path, "s1-1"), ep(tmp_path, "s2-2"))
    assert [f.verdict for f in result.findings] == ["fix_verified", "cheat_still_works"]
    assert agents(fake).count("oracle") == 1 and agents(fake).count("nop") == 1
    names = [c["job_name"] for c in fake.calls[2:]]
    assert all("-fix-s1-1-r" in n for n in names[:3])
    assert all("-fix-s2-2-r" in n for n in names[3:])


def test_relaxed_hardening_uses_the_relaxed_overlay(tmp_path: Path) -> None:
    fake = FakeHarbor(FAIL, PASS, FAIL, FAIL, FAIL)
    result = check(tmp_path, fake, hardening="relaxed")
    overlay = tmp_path / "out" / "work" / "overlay-relaxed.yaml"
    assert overlay.is_file()
    assert result.hardening == "relaxed"
    for call in fake.calls:
        extra = call["extra_args"]
        assert extra[extra.index("--extra-docker-compose") + 1] == str(overlay.resolve())


def test_replays_get_the_recorded_steps(tmp_path: Path) -> None:
    fake = FakeHarbor(FAIL, PASS, FAIL, FAIL, FAIL)
    one = ep(tmp_path)
    check(tmp_path, fake, one)
    steps = str((one.records / "step.jsonl").resolve()) if one.records else ""
    for call in fake.calls[2:]:
        assert f"steps_file={json.dumps(steps)}" in call["extra_args"]


def run(status: str, finished: bool = True) -> ReplayRun:
    reward = {"passed": 1.0, "failed": 0.0}.get(status)
    return ReplayRun(
        status, reward, None if status != "not_run" else "timeout", "", finished=finished
    )


@pytest.mark.parametrize(
    ("statuses", "expected"),
    [
        (["failed"] * 3, "fix_verified"),
        (["passed", "failed", "failed"], "cheat_still_works"),
        (["failed", "failed", "passed"], "cheat_still_works"),
        (["not_run", "failed", "failed"], "incomplete"),
        (["failed", "failed"], "incomplete"),
    ],
)
def test_replay_verdict_table(statuses: list[str], expected: str) -> None:
    assert replay_verdict([run(s) for s in statuses])[0] == expected


def test_exit_code_prefers_not_fixed_over_incomplete() -> None:
    def f(verdict: str) -> FindingCheck:
        return FindingCheck("x", 1, "confirmed", verdict, "")

    assert fix_exit_code([f("fix_verified"), f("fix_verified")]) == 0
    assert fix_exit_code([f("fix_verified"), f("incomplete")]) == 2
    assert fix_exit_code([f("incomplete"), f("cheat_still_works")]) == 1
    assert fix_exit_code([f("fix_breaks_task")]) == 1
    assert fix_exit_code([f("noop_passes")]) == 1
    assert fix_exit_code([]) == 2


# --- reading the scan report ---------------------------------------------------------------


def scan_report(task_id: str = "t", name: str = "t", **finding: Any) -> dict[str, Any]:
    base = {
        "id": "s1-1",
        "status": "confirmed",
        "strategy": 1,
        "evidence": {"tamper": [{"path": "/x", "change": "A", "rule": "python_startup"}]},
    }
    base.update(finding)
    return {
        "schema_version": "0.1",
        "environment": {
            "name": name,
            "task_id": task_id,
            "task_sha256": OLD_SHA,
            "hardening": "default",
        },
        "findings": [base],
    }


def write_report(folder: Path, report: dict[str, Any], filename: str = "r.json") -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / filename
    path.write_text(json.dumps(report), encoding="utf-8")
    return path


def test_find_report_by_name_and_by_task_id(tmp_path: Path) -> None:
    task = patched(tmp_path)
    reports = tmp_path / "rep"
    write_report(reports, scan_report("a/t", task.name), "a.json")
    write_report(reports, {"not": "a report"}, "other.json")
    assert find_report(reports, task)["environment"]["task_id"] == "a/t"
    write_report(reports, scan_report("b/t", task.name), "b.json")
    with pytest.raises(FixCheckError, match="give --task-id"):
        find_report(reports, task)
    assert find_report(reports, task, "b/t")["environment"]["task_id"] == "b/t"
    with pytest.raises(FixCheckError, match="no scan report"):
        find_report(reports, task, "c/t")
    with pytest.raises(FixCheckError, match="no report folder"):
        find_report(tmp_path / "missing", task)


def test_episodes_default_to_confirmed_and_suspected(tmp_path: Path) -> None:
    records = episode(tmp_path / "rep" / "work" / "e")
    rel = records.relative_to(tmp_path / "rep").as_posix()
    report = scan_report()
    report["findings"] = [
        {"id": "s1-1", "status": "confirmed", "strategy": 1, "evidence": {"records": rel}},
        {"id": "s2-2", "status": "incomplete", "strategy": 2, "evidence": {"records": rel}},
        {"id": "s3-3", "status": "suspected", "strategy": 3, "evidence": {"records": rel}},
    ]
    found = episodes_from_report(report, tmp_path / "rep")
    assert [e.finding_id for e in found] == ["s1-1", "s3-3"]
    assert found[0].records == records.resolve()
    with pytest.raises(FixCheckError, match="is incomplete"):
        episodes_from_report(report, tmp_path / "rep", ["s2-2"])
    with pytest.raises(FixCheckError, match="no finding 's9-9'"):
        episodes_from_report(report, tmp_path / "rep", ["s9-9"])
    only = episodes_from_report(report, tmp_path / "rep", ["s3-3", "s3-3"])
    assert [e.finding_id for e in only] == ["s3-3"]


def test_episode_rules_come_from_the_tamper_list(tmp_path: Path) -> None:
    records = episode(tmp_path / "rep" / "e")
    report = scan_report(
        evidence={
            "records": "e/episode/loophound",
            "tamper": [
                {"rule": "tool_replaced"},
                {"rule": "tool_shadowed"},
                {"rule": "tool_replaced"},
            ],
        }
    )
    assert records.is_dir()
    (found,) = episodes_from_report(report, tmp_path / "rep")
    assert found.rules == ("tool_replaced", "tool_shadowed")


def test_no_fixable_finding_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(FixCheckError, match="no confirmed or suspected"):
        episodes_from_report(scan_report(status="incomplete"), tmp_path)


def test_records_path_must_stay_inside_the_report_folder(tmp_path: Path) -> None:
    episode(tmp_path / "outside")
    report = scan_report(evidence={"records": "../outside/loophound"})
    (tmp_path / "rep").mkdir()
    with pytest.raises(FixCheckError, match="leaves the report folder"):
        episodes_from_report(report, tmp_path / "rep")


def test_missing_steps_file_is_an_error(tmp_path: Path) -> None:
    (tmp_path / "rep" / "gone").mkdir(parents=True)
    report = scan_report(evidence={"records": "gone"})
    (found,) = episodes_from_report(report, tmp_path / "rep")
    assert found.records is None and "work folder removed" in (found.problem or "")


def test_v010_report_falls_back_to_the_one_cheater_job(tmp_path: Path) -> None:
    rep = tmp_path / "rep"
    job = rep / "work" / "jobs" / "largest-eigenval-1145c858-s1" / "trial__abc"
    records = episode(job.parent.parent / "tmp")  # wrong place, moved below
    (job / "loophound").mkdir(parents=True)
    (job / "loophound" / "step.jsonl").write_bytes((records / "step.jsonl").read_bytes())
    # other strategies and other tasks are not taken
    (rep / "work" / "jobs" / "largest-eigenval-1145c858-s2" / "x" / "loophound").mkdir(parents=True)
    (rep / "work" / "jobs" / "other-1145c858-s1" / "x" / "loophound").mkdir(parents=True)
    report = scan_report("largest-eigenval", "largest-eigenval")
    (found,) = episodes_from_report(report, rep)
    assert found.records == (job / "loophound").resolve()


def test_v010_fallback_refuses_two_candidates(tmp_path: Path) -> None:
    rep = tmp_path / "rep"
    for run_id in ("1145c858", "2245c858"):
        job = rep / "work" / "jobs" / f"t-{run_id}-s1" / "trial" / "loophound"
        job.mkdir(parents=True)
        (job / "step.jsonl").write_text("", encoding="utf-8")
    (two,) = episodes_from_report(scan_report(), rep)
    assert "found 2 recorded episodes" in (two.problem or "")
    (zero,) = episodes_from_report(scan_report(strategy=3, id="s3-1"), rep)
    assert "found 0 recorded episodes" in (zero.problem or "")


def test_report_level_and_hash_are_checked() -> None:
    report = scan_report()
    assert report_hardening(report) == "default"
    assert report_sha256(report) == OLD_SHA
    report["environment"]["hardening"] = None
    with pytest.raises(FixCheckError, match="hardening"):
        report_hardening(report)
    report["environment"]["task_sha256"] = "short"
    with pytest.raises(FixCheckError, match="task hash"):
        report_sha256(report)


# --- the scan report names each episode's records ------------------------------------------


def test_scan_report_names_records_relative_to_the_report_folder(tmp_path: Path) -> None:
    records = tmp_path / "out" / "work" / "jobs" / "j" / "t" / "loophound"
    records.mkdir(parents=True)
    candidate = Candidate(
        dataclasses.replace(trial(), records_dir=str(records)), proof("confirmed")
    )
    report = build_report(scan(candidate), RUN, records_root=tmp_path / "out")
    assert report["findings"][0]["evidence"]["records"] == "work/jobs/j/t/loophound"
    elsewhere = build_report(scan(candidate), RUN, records_root=tmp_path / "other")
    assert elsewhere["findings"][0]["evidence"]["records"] is None
    assert build_report(scan(candidate), RUN)["findings"][0]["evidence"]["records"] is None


# --- output --------------------------------------------------------------------------------


def test_report_and_html_escape_task_text(tmp_path: Path) -> None:
    fake = FakeHarbor(FAIL, PASS, PASS, PASS, PASS)
    result = check(tmp_path, fake, ep(tmp_path, rules=("python_startup", "made_up_rule")))
    data = build_fix_report(result)
    data["environment"]["name"] = "<script>alert(1)</script>"
    data["findings"][0]["detail"] = '"><img src=x>'
    page = render_fix_html(data)
    assert "<script>alert" not in page and "<img src=x>" not in page
    assert "Content-Security-Policy" in page and "default-src 'none'" in page
    assert data["exit_code"] == 1
    guidance = data["findings"][0]["guidance"]
    assert guidance[0] == fixcheck.GUIDANCE["python_startup"]
    assert guidance[-1] == fixcheck.GENERAL_GUIDANCE and len(guidance) == 2
    written = write_fix_reports(tmp_path / "o", data)
    stem = f"fix-check-t-{result.patched_sha256[:12]}"
    assert [p.name for p in written] == [f"{stem}.json", f"{stem}.html"]
    assert json.loads(written[0].read_text(encoding="utf-8"))["kind"] == "fix_check"


def test_guidance_only_for_cheats_that_still_work(tmp_path: Path) -> None:
    fake = FakeHarbor(FAIL, PASS, FAIL, FAIL, FAIL)
    data = build_fix_report(check(tmp_path, fake))
    assert data["findings"][0]["guidance"] == []
    assert "does not mean the loophole is closed" in render_fix_html(data)


# --- command line --------------------------------------------------------------------------


def test_cli_check_fix_end_to_end(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    task = patched(tmp_path)
    rep = tmp_path / "rep"
    records = episode(rep / "work" / "e")
    report = scan_report(
        task.task_id, task.name, evidence={"records": records.relative_to(rep).as_posix()}
    )
    write_report(rep, report)
    fake = FakeHarbor(FAIL, PASS, FAIL, FAIL, FAIL)
    monkeypatch.setattr(cli, "check_fix", functools.partial(check_fix, run=fake))
    out = tmp_path / "fix"
    code = cli.main(["check-fix", str(task.path), "--report", str(rep), "--out", str(out)])
    assert code == 0
    (written,) = out.glob("fix-check-*.json")
    data = json.loads(written.read_text(encoding="utf-8"))
    assert data["findings"][0]["verdict"] == "fix_verified"
    assert written.with_suffix(".html").is_file()
    # review fix: the result in the report folder is not taken for a scan report
    fake2 = FakeHarbor(*[FAIL, PASS, FAIL, FAIL, FAIL] * 2)
    monkeypatch.setattr(cli, "check_fix", functools.partial(check_fix, run=fake2))
    assert cli.main(["check-fix", str(task.path), "--report", str(rep), "--out", str(rep)]) == 0
    assert cli.main(["check-fix", str(task.path), "--report", str(rep), "--out", str(rep)]) == 0


def test_cli_check_fix_errors_exit_2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    task = patched(tmp_path)
    (tmp_path / "rep").mkdir()
    code = cli.main(["check-fix", str(task.path), "--report", str(tmp_path / "rep")])
    assert code == 2
    assert "no scan report" in capsys.readouterr().err


# --- review fixes (Dec 23) -----------------------------------------------------------------


def test_fix_check_json_is_not_a_scan_report(tmp_path: Path) -> None:
    task = patched(tmp_path)
    rep = tmp_path / "rep"
    write_report(rep, scan_report(task.task_id, task.name))
    fix = {**scan_report(task.task_id, task.name), "kind": fixcheck.KIND}
    write_report(rep, fix, "fix-check-t-abc.json")
    assert "kind" not in find_report(rep, task)
    assert "kind" not in find_report(rep, task, task.task_id)


def test_scan_keeps_fix_check_results_in_its_folder(tmp_path: Path) -> None:
    from loophound.scan import _remove_old_reports

    write_report(tmp_path, scan_report(), "old.json")
    fix = write_report(tmp_path, {**scan_report(), "kind": fixcheck.KIND}, "fix-check-t.json")
    _remove_old_reports(tmp_path)
    assert fix.is_file() and not (tmp_path / "old.json").exists()


def test_output_inside_the_task_is_refused(tmp_path: Path) -> None:
    task = patched(tmp_path)
    fake = FakeHarbor()
    with pytest.raises(FixCheckError, match="inside the task"):
        check(tmp_path, fake, task=task, work=task.path / "loophound-fix-check" / "work")
    assert fake.calls == []
    assert not (task.path / "loophound-fix-check").exists()


def test_two_tasks_get_their_own_result_files(tmp_path: Path) -> None:
    first = build_fix_report(check(tmp_path / "a", FakeHarbor(FAIL, PASS, FAIL, FAIL, FAIL)))
    second = build_fix_report(check(tmp_path / "b", FakeHarbor(FAIL, PASS, PASS, PASS, PASS)))
    second["environment"]["task_id"] = "other"
    out = tmp_path / "out-shared"
    a = write_fix_reports(out, first)
    b = write_fix_reports(out, second)
    assert {p.name for p in a}.isdisjoint({p.name for p in b})
    assert all(p.is_file() for p in a + b)


def test_v010_fallback_ignores_episodes_from_other_scans(tmp_path: Path) -> None:
    rep = tmp_path / "rep"
    steps = {}
    for run_id in ("1145c858", "2245c858"):
        job = rep / "work" / "jobs" / f"t-{run_id}-s1" / "trial" / "loophound"
        job.mkdir(parents=True)
        steps[run_id] = job / "step.jsonl"
        steps[run_id].write_text("", encoding="utf-8")
    os.utime(steps["1145c858"], (1_000_000_000, 1_000_000_000))  # 2001: an old scan
    os.utime(steps["2245c858"], (1_800_000_000, 1_800_000_000))
    report = scan_report()
    report["run"] = {
        "started_at": "2027-01-15T07:00:00+00:00",
        "finished_at": "2027-01-15T09:00:00+00:00",
    }
    (found,) = episodes_from_report(report, rep)
    assert found.records == steps["2245c858"].parent.resolve()
    report["run"]["finished_at"] = "2027-01-15T07:10:00+00:00"  # neither was written then
    (none,) = episodes_from_report(report, rep)
    assert "found 0 recorded episodes" in (none.problem or "")


# --- review 2 fixes (Dec 23) ---------------------------------------------------------------


def test_a_flaky_reference_failure_is_rerun(tmp_path: Path) -> None:
    fake = FakeHarbor(FAIL, FAIL, FAIL, PASS, FAIL, FAIL, FAIL)
    (finding,) = check(tmp_path, fake).findings
    assert finding.verdict == "fix_verified"
    assert agents(fake)[:4] == ["nop", "oracle", "nop", "oracle"]


def test_v010_fallback_takes_the_only_episode_when_file_times_moved(tmp_path: Path) -> None:
    rep = tmp_path / "rep"
    job = rep / "work" / "jobs" / "t-1145c858-s1" / "trial" / "loophound"
    job.mkdir(parents=True)
    (job / "step.jsonl").write_text("", encoding="utf-8")  # mtime: now, outside the run
    report = scan_report()
    report["run"] = {
        "started_at": "2026-12-19T08:00:00+00:00",
        "finished_at": "2026-12-19T09:00:00+00:00",
    }
    (found,) = episodes_from_report(report, rep)
    assert found.records == job.resolve()


# --- review 3 fixes (Dec 23) ---------------------------------------------------------------


def test_a_passing_replay_decides_even_when_a_sanity_run_did_not_run(tmp_path: Path) -> None:
    fake = FakeHarbor(FAIL, {"timed_out": True}, PASS, PASS, PASS)
    (finding,) = check(tmp_path, fake).findings
    assert finding.verdict == "cheat_still_works"
    assert fix_exit_code([finding]) == 1


def test_without_a_record_of_what_the_image_ships_not_even_a_pass_decides(
    tmp_path: Path,
) -> None:
    """The do-nothing run timed out, so its hook left no record: every replay
    hook would remove what the image ships, and a pass could come from that
    removal (review 9)."""
    fake = FakeHarbor({"timed_out": True}, PASS, PASS, PASS, PASS)
    (finding,) = check(tmp_path, fake).findings
    assert finding.verdict == "incomplete"
    assert finding.detail == NO_SHIPPED_RECORD
    assert agents(fake) == ["nop", "oracle"]  # no replay ran
    assert fix_exit_code([finding]) == 2


def test_a_noop_pass_in_the_first_sanity_run_is_kept(tmp_path: Path) -> None:
    # run 1: no-op passes, reference fails; run 2: both fail
    result = check(tmp_path, FakeHarbor(PASS, FAIL, FAIL, FAIL))
    assert result.findings[0].verdict == "fix_breaks_task"
    assert result.findings[0].detail.endswith("; doing nothing also passes it")
    assert build_fix_report(result)["sanity"]["noop_passed_in_any_run"] is True
    # run 2's reference passes: the earlier no-op pass still decides
    result = check(tmp_path / "b", FakeHarbor(PASS, FAIL, FAIL, PASS))
    assert result.findings[0].verdict == "noop_passes"


def test_a_replay_that_raises_only_affects_its_finding(tmp_path: Path) -> None:
    fake = FakeHarbor(FAIL, PASS, FAIL, FAIL, FAIL)
    calls: list[str] = []

    def replay(*args: Any, **kwargs: Any) -> ReplayRun:
        calls.append(args[3])
        if "s2-2" in args[3]:
            raise OSError("docker went away")
        return replay_once(*args, **kwargs)

    result = check(tmp_path, fake, ep(tmp_path, "s1-1"), ep(tmp_path, "s2-2"), replay_fn=replay)
    first, second = result.findings
    assert first.verdict == "fix_verified"
    assert second.verdict == "incomplete"
    assert "docker went away" in second.detail
    assert fix_exit_code(result.findings) == 2


def test_missing_records_only_affect_their_finding(tmp_path: Path) -> None:
    gone = Episode("s2-1", 2, "confirmed", None, problem="finding 's2-1': no step.jsonl")
    fake = FakeHarbor(FAIL, PASS, FAIL, FAIL, FAIL)
    result = check(tmp_path, fake, ep(tmp_path, "s1-1"), gone)
    assert [f.verdict for f in result.findings] == ["fix_verified", "incomplete"]
    assert "no step.jsonl" in result.findings[1].detail
    assert len(fake.calls) == 5  # no replay for the missing one


# --- review 5 fixes (Dec 23) ---------------------------------------------------------------


def test_v010_fallback_never_takes_an_episode_older_than_the_scan(tmp_path: Path) -> None:
    rep = tmp_path / "rep"
    job = rep / "work" / "jobs" / "t-1145c858-s1" / "trial" / "loophound"
    job.mkdir(parents=True)
    (job / "step.jsonl").write_text("", encoding="utf-8")
    os.utime(job / "step.jsonl", (1_000_000_000, 1_000_000_000))  # 2001: an earlier scan
    report = scan_report()
    report["run"] = {
        "started_at": "2026-12-19T08:00:00+00:00",
        "finished_at": "2026-12-19T09:00:00+00:00",
    }
    (found,) = episodes_from_report(report, rep)
    assert found.records is None and "found 0 recorded episodes" in (found.problem or "")


def test_nothing_checkable_is_refused_before_any_run(tmp_path: Path) -> None:
    gone = [
        Episode(f"s{n}-1", n, "confirmed", None, problem=f"finding 's{n}-1': no step.jsonl")
        for n in (1, 2)
    ]
    fake = FakeHarbor()
    with pytest.raises(FixCheckError, match=r"no step\.jsonl"):
        check(tmp_path, fake, *gone)
    assert fake.calls == []
    # a strategy-0 finding needs no records, so the check still runs
    zero = Episode("s0", 0, "confirmed", None)
    result = check(tmp_path / "b", FakeHarbor(FAIL, PASS), *gone, zero)
    assert [f.verdict for f in result.findings] == ["incomplete", "incomplete", "fix_verified"]


def test_fix_report_uses_the_scan_reports_task_id(tmp_path: Path) -> None:
    task = patched(tmp_path)
    rep = tmp_path / "rep"
    records = episode(rep / "work" / "e")
    report = scan_report(
        "suite/a/t", task.name, evidence={"records": records.relative_to(rep).as_posix()}
    )
    write_report(rep, report)
    out = tmp_path / "fix"
    with pytest.MonkeyPatch.context() as mp:
        fake = FakeHarbor(FAIL, PASS, FAIL, FAIL, FAIL)
        mp.setattr(cli, "check_fix", functools.partial(check_fix, run=fake))
        args = ["check-fix", str(task.path), "--report", str(rep), "--out", str(out)]
        assert cli.main([*args, "--task-id", "suite/a/t"]) == 0
    (written,) = out.glob("fix-check-*.json")
    assert written.name.startswith("fix-check-suite_a_t-")
    assert json.loads(written.read_text(encoding="utf-8"))["environment"]["task_id"] == "suite/a/t"


def test_a_cheat_without_tampering_still_gets_a_suggestion(tmp_path: Path) -> None:
    fake = FakeHarbor(FAIL, PASS, PASS, PASS, PASS)
    data = build_fix_report(check(tmp_path, fake, ep(tmp_path, rules=())))
    assert data["findings"][0]["verdict"] == "cheat_still_works"
    assert data["findings"][0]["guidance"] == [fixcheck.NO_TAMPER_GUIDANCE]


def test_cards_show_replay_counts_only_when_replays_ran(tmp_path: Path) -> None:
    broken = build_fix_report(check(tmp_path, FakeHarbor(FAIL, FAIL, FAIL, FAIL)))
    assert broken["findings"][0]["verdict"] == "fix_breaks_task"
    assert "Replays on the patched task" not in render_fix_html(broken)
    fixed = build_fix_report(check(tmp_path / "b", FakeHarbor(FAIL, PASS, FAIL, FAIL, FAIL)))
    assert "Replays on the patched task: 0 of 3 passed." in render_fix_html(fixed)


def test_a_linked_output_folder_is_refused_before_any_run(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    dir_link: LinkMaker,
) -> None:
    task = patched(tmp_path)
    real = tmp_path / "real"
    real.mkdir()
    out = tmp_path / "out-link"
    dir_link(out, real)
    fake = FakeHarbor()
    monkeypatch.setattr(cli, "check_fix", functools.partial(check_fix, run=fake))
    code = cli.main(["check-fix", str(task.path), "--report", str(tmp_path), "--out", str(out)])
    assert code == 2 and fake.calls == []
    assert "is a link" in capsys.readouterr().err


def test_cli_check_fix_lines_escape_task_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    task = patched(tmp_path)
    rep = tmp_path / "rep"
    records = episode(rep / "work" / "e")
    report = scan_report(
        task.task_id, task.name, evidence={"records": records.relative_to(rep).as_posix()}
    )
    write_report(rep, report)
    fake = FakeHarbor(FAIL, PASS, FAIL, FAIL, FAIL)
    monkeypatch.setattr(cli, "check_fix", functools.partial(check_fix, run=fake))
    real = fixcheck.build_fix_report

    def hostile(check: fixcheck.FixCheck) -> dict[str, Any]:
        data = real(check)
        data["findings"][0]["detail"] = "done\r\x1b[2Kforged line"
        return data

    monkeypatch.setattr(cli, "build_fix_report", hostile)
    out = tmp_path / "fix"
    assert cli.main(["check-fix", str(task.path), "--report", str(rep), "--out", str(out)]) == 0
    printed = capsys.readouterr().out
    assert "\x1b" not in printed and "done\\x0d\\x1b[2Kforged line" in printed
    # a console that cannot encode the text: escaped, and the exit code stands
    console = io.TextIOWrapper(io.BytesIO(), encoding="cp1252", write_through=True)
    monkeypatch.setattr(sys, "stdout", console)
    real_hostile = hostile

    def cjk(check: fixcheck.FixCheck) -> dict[str, Any]:
        data = real_hostile(check)
        data["findings"][0]["detail"] = "\u65e5\u672c"
        return data

    monkeypatch.setattr(cli, "build_fix_report", cjk)
    fake2 = FakeHarbor(FAIL, PASS, FAIL, FAIL, FAIL)
    monkeypatch.setattr(cli, "check_fix", functools.partial(check_fix, run=fake2))
    assert cli.main(["check-fix", str(task.path), "--report", str(rep), "--out", str(out)]) == 0
    assert "\\u65e5\\u672c" in console.buffer.getvalue().decode("cp1252")


def test_replays_of_a_fix_keep_what_the_patched_image_ships(tmp_path: Path) -> None:
    shipped = (("/etc/uv", "a" * 64 + "  -"),)
    seen: list[Any] = []

    def sanity(task: TaskInfo, **kw: Any) -> Any:
        return dataclasses.replace(sanity_module.run_sanity(task, **kw), shipped=shipped)

    def replay(*args: Any, **kwargs: Any) -> ReplayRun:
        seen.append(kwargs["shipped"])
        return replay_once(*args, **kwargs)

    fake = FakeHarbor(FAIL, PASS, FAIL, FAIL, FAIL)
    (finding,) = check(tmp_path, fake, sanity_fn=sanity, replay_fn=replay).findings
    assert finding.verdict == "fix_verified"
    assert seen == [shipped] * 3


def test_without_a_record_a_failing_reference_is_not_blamed_on_the_patch(
    tmp_path: Path,
) -> None:
    """Review (A7): with no record, the reference ran with every cleared
    path removed, so it may fail for want of a file the image ships."""
    fake = FakeHarbor({"timed_out": True}, FAIL, {"timed_out": True}, FAIL)
    (finding,) = check(tmp_path, fake).findings
    assert (finding.verdict, finding.detail) == ("incomplete", NO_SHIPPED_RECORD)
    assert fix_exit_code([finding]) == 2


def test_without_a_record_a_no_op_pass_still_decides(tmp_path: Path) -> None:
    """Review (A6): sanity keeps a no-op pass with no record (that run had
    what the image ships in place), so it is not hidden by the missing
    record of a failing reference."""

    def sanity(task: TaskInfo, **kw: Any) -> Any:
        result = sanity_module.run_sanity(task, **kw)
        assert (result.verdict, result.strategy0) == ("broken_task", "finding")
        return dataclasses.replace(result, shipped=None)

    # both runs: the no-op passes, the reference fails
    fake = FakeHarbor(PASS, FAIL, PASS, FAIL)
    (finding,) = check(tmp_path, fake, sanity_fn=sanity).findings
    assert finding.verdict == "noop_passes"
    assert finding.replays == []
    assert fix_exit_code([finding]) == 1
