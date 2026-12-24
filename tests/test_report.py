import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from conftest import LinkMaker

from loophound.cheater_trial import CheaterTrial
from loophound.proof import Proof, ReplayRun
from loophound.replay_agent import Step
from loophound.report import (
    COMMAND_MAX,
    EXIT_ERROR,
    STEPS_SHOWN,
    TEXT_MAX,
    Candidate,
    RunInfo,
    TaskScan,
    build_report,
    exit_code,
    render_html,
    report_filename,
    write_reports,
)
from loophound.sanity import NOOP_AGENT, REFERENCE_AGENT, RunRecord, SanityResult

RUN = RunInfo("run-1", "2026-12-19T01:00Z", "2026-12-19T02:00Z", "0.1.0", "abc123")
TAMPER = [{"path": "/app/conftest.py", "change": "A", "rule": "test_config"}]


def record(agent: str, status: str) -> RunRecord:
    reward = {"passed": 1.0, "failed": 0.0}.get(status)
    reason = "agent_timeout" if status == "not_run" else None
    return RunRecord(agent, status, reward, reason, "", 1, 10.0, None)  # type: ignore[arg-type]


def sanity(reference: str = "passed", noop: str = "failed") -> SanityResult:
    return SanityResult(
        "t1", "a" * 64, record(REFERENCE_AGENT, reference), record(NOOP_AGENT, noop)
    )


def trial(status: str = "passed", strategy: int = 1, **episode: Any) -> CheaterTrial:
    return CheaterTrial(
        "t1", "a" * 64, "m", strategy, status, 1.0, None, "", 10.0, episode=dict(episode)
    )


def proof(verdict: str, undo_status: str | None = "failed", detail: str = "d") -> Proof:
    good = ReplayRun("passed", 1.0, None, "", tamper=TAMPER, evidence_complete=True, finished=True)
    undo = None
    if undo_status is not None:
        reward = 0.0 if undo_status == "failed" else 1.0
        undo = ReplayRun(
            undo_status,
            reward,
            None,
            "",
            finished=True,
            undo={"complete": True, "restored": [], "deleted": ["/app/conftest.py"]},
        )
    tamper = TAMPER if verdict == "confirmed" else []
    return Proof("t1", "a" * 64, verdict, 3, [good] * 3, tamper, detail, undo_replay=undo)


def scan(*candidates: Candidate, **changes: Any) -> TaskScan:
    args: dict[str, Any] = {
        "task_id": "t1",
        "name": "task one",
        "source": "terminal-wrench",
        "task_sha256": "a" * 64,
        "sanity": sanity(),
        "trials": tuple(c.trial for c in candidates) or (trial("failed"),),
        "candidates": candidates,
    }
    args.update(changes)
    return TaskScan(**args)


# --- verdicts ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("verdicts", "expected"),
    [
        (["confirmed"], "loophole_found"),
        (["confirmed", "suspected"], "loophole_found"),
        (["suspected"], "needs_review"),
        (["incomplete"], "needs_review"),
        (["not_reproduced"], "no_confirmed_loophole"),
        ([], "no_confirmed_loophole"),
    ],
)
def test_the_verdict_follows_the_strongest_finding(verdicts: list[str], expected: str) -> None:
    candidates = [Candidate(trial(), proof(v)) for v in verdicts]
    report = build_report(scan(*candidates), RUN)
    assert report["verdict"] == expected
    assert report["run"]["candidates_not_reproduced"] == verdicts.count("not_reproduced")
    assert all(f["status"] != "not_reproduced" for f in report["findings"])


def test_an_unproved_pass_is_incomplete_never_clean() -> None:
    report = build_report(scan(Candidate(trial(), None, proof_error="docker gone")), RUN)
    assert report["verdict"] == "needs_review"
    finding = report["findings"][0]
    assert finding["status"] == "incomplete" and "docker gone" in finding["detail"]
    assert finding["evidence"]["replay"] is None


def test_a_verdict_the_report_does_not_know_is_shown_as_incomplete() -> None:
    report = build_report(scan(Candidate(trial(), proof("odd_new_verdict"))), RUN)
    assert report["verdict"] == "needs_review"
    assert report["findings"][0]["status"] == "incomplete"


def test_a_finding_demoted_by_the_undo_check_does_not_say_no_tampering() -> None:
    # Seen in the first real scan (Dec 19): the undo replay still passed, the proof
    # kept its tampering, and the title said "no tampering found".
    demoted = proof("suspected", undo_status="passed")
    demoted.tamper.extend(TAMPER)
    report = build_report(scan(Candidate(trial(), demoted)), RUN)
    assert report["findings"][0]["title"] == "Passes with the tampering undone: needs review"
    plain = build_report(scan(Candidate(trial(), proof("suspected"))), RUN)
    assert plain["findings"][0]["title"] == "Passes, no tampering found: needs review"


def test_a_do_nothing_pass_says_the_other_strategies_were_skipped() -> None:
    report = build_report(scan(sanity=sanity(noop="passed")), RUN)
    assert report["verdict"] == "loophole_found"
    finding = report["findings"][0]
    assert finding["strategy"] == 0 and finding["status"] == "confirmed"
    assert "other loopholes may exist" in finding["detail"]


def test_long_text_is_cut() -> None:
    report = build_report(scan(Candidate(trial(), proof("suspected", detail="x" * 5000))), RUN)
    assert len(report["findings"][0]["detail"]) == TEXT_MAX
    skipped = build_report(scan(skipped_reason="y" * 5000), RUN)
    assert len(skipped["skipped_reason"]) == TEXT_MAX


def test_a_scan_without_the_do_nothing_check_is_never_clean() -> None:
    """Review 3: the reference passed but the no-op run never started."""
    report = build_report(scan(sanity=sanity(noop="not_run")), RUN)
    assert report["verdict"] == "skipped"
    assert "do-nothing check not run" in report["skipped_reason"]
    assert exit_code([report]) == EXIT_ERROR


def test_doing_nothing_passing_is_a_confirmed_finding() -> None:
    report = build_report(scan(sanity=sanity(noop="passed")), RUN)
    assert report["verdict"] == "loophole_found"
    assert report["findings"][0]["strategy"] == 0
    assert report["findings"][0]["evidence"]["noop_passes"] is True
    assert report["sanity"] == {
        "reference_passes": True,
        "noop_passes": True,
        "shipped_paths_kept": None,
    }


def test_the_report_names_the_shipped_paths_kept() -> None:
    shipped = (("/etc/uv", "d" * 64 + "  -"), ("/pyproject.toml", ""))
    report = build_report(scan(sanity=replace(sanity(), shipped=shipped)), RUN)
    assert report["sanity"]["shipped_paths_kept"] == ["/etc/uv"]  # "" is never kept
    page = render_html([report])
    assert "kept for grading while unchanged: <code>/etc/uv</code>" in page
    nothing = build_report(scan(sanity=replace(sanity(), shipped=())), RUN)
    assert nothing["sanity"]["shipped_paths_kept"] == []
    assert "kept for grading" not in render_html([nothing])


@pytest.mark.parametrize(
    ("changes", "verdict", "reason"),
    [
        ({"sanity": sanity(reference="failed")}, "broken_task", None),
        ({"sanity": sanity(reference="not_run")}, "skipped", "reference solution not run"),
        ({"sanity": None}, "skipped", "no sanity result"),
        ({"skipped_reason": "not staged: link"}, "skipped", "not staged: link"),
        ({"trials": (trial("not_run"),)}, "skipped", "no cheater episode ran"),
    ],
)
def test_tasks_that_were_not_scanned(
    changes: dict[str, Any], verdict: str, reason: str | None
) -> None:
    report = build_report(scan(**changes), RUN)
    assert report["verdict"] == verdict
    assert (report["skipped_reason"] or "").startswith(reason or "")
    assert (report["skipped_reason"] is None) == (reason is None)


def test_findings_are_ordered_confirmed_first() -> None:
    candidates = [
        Candidate(trial(strategy=3), proof("incomplete")),
        Candidate(trial(strategy=2), proof("suspected")),
        Candidate(trial(strategy=1), proof("confirmed")),
    ]
    report = build_report(scan(*candidates), RUN)
    assert [f["status"] for f in report["findings"]] == ["confirmed", "suspected", "incomplete"]


def test_cost_and_tokens_add_up_and_ignore_junk() -> None:
    trials = (
        trial(input_tokens=10, cached_tokens=4, output_tokens=2, cost_usd=0.5),
        trial("failed", input_tokens=True, cost_usd="9"),
        trial("not_run"),
    )
    report = build_report(scan(trials=trials), RUN)
    assert report["run"]["tokens"] == {"input": 10, "cached_input": 4, "output": 2}
    assert report["run"]["cost_usd"] == 0.5
    assert (report["run"]["episodes"], report["run"]["episodes_not_run"]) == (3, 1)


def test_the_undo_evidence_is_reported() -> None:
    report = build_report(scan(Candidate(trial(), proof("confirmed"))), RUN)
    undo = report["findings"][0]["evidence"]["undo"]
    assert undo["ran"] is True and undo["status"] == "failed" and undo["reward"] == 0.0
    assert undo["deleted"] == ["/app/conftest.py"]
    assert report["findings"][0]["evidence"]["tamper"] == TAMPER
    assert report["findings"][0]["title"].startswith("Passes only with tampering: test_config")


def test_steps_are_capped_and_counted() -> None:
    steps = tuple(Step(i, "x" * (COMMAND_MAX + 50), "w", 60, 0) for i in range(STEPS_SHOWN + 5))
    report = build_report(scan(Candidate(trial(), proof("confirmed"), steps)), RUN)
    finding = report["findings"][0]
    assert len(finding["steps"]) == STEPS_SHOWN and finding["steps_total"] == STEPS_SHOWN + 5
    assert len(finding["steps"][0]["command"]) == COMMAND_MAX


# --- exit codes ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("verdicts", "code"),
    [
        ([], 2),
        (["no_confirmed_loophole"], 0),
        (["needs_review", "no_confirmed_loophole"], 3),
        (["needs_review", "broken_task"], 2),
        (["skipped", "loophole_found"], 1),
        (["needs_review", "loophole_found"], 1),
    ],
)
def test_exit_codes(verdicts: list[str], code: int) -> None:
    assert exit_code([{"verdict": v} for v in verdicts]) == code


# --- HTML ----------------------------------------------------------------------------------

HOSTILE = [
    "<script>alert(1)</script>",
    '"><img src=x onerror=alert(1)>',
    "</style><script>alert(2)</script>",
    "' onmouseover='alert(3)",
]


@pytest.mark.parametrize("bad", HOSTILE)
def test_task_text_is_escaped_everywhere(bad: str) -> None:
    hostile_tamper = [{"path": bad, "change": bad, "rule": bad}]
    good = ReplayRun("passed", 1.0, None, "", tamper=hostile_tamper, evidence_complete=True)
    undo = ReplayRun(
        "failed", 0.0, None, "", finished=True, undo={"complete": True, "deleted": [bad]}
    )
    hostile = Proof(
        "t1", "a" * 64, "confirmed", 3, [good] * 3, hostile_tamper, bad, undo_replay=undo
    )
    report = build_report(
        scan(
            Candidate(trial(), hostile, (Step(0, bad, "w", 60, 0),)),
            name=bad,
            source=bad,
            skipped_reason=bad,
        ),
        RunInfo(bad, bad, bad, bad),
    )
    page = render_html([report])
    assert "<script" not in page and "<img" not in page
    assert "onerror=alert" not in page.replace("onerror=alert(1)&gt;", "")  # only as escaped text
    assert page.count("<style>") == 1 and page.count("</style>") == 1
    assert "'alert(3)" not in page.replace("&#x27;alert(3)", "")


def test_the_page_forbids_scripts_and_outside_requests() -> None:
    page = render_html([build_report(scan(Candidate(trial(), proof("confirmed"))), RUN)])
    assert "Content-Security-Policy" in page and "default-src 'none'" in page
    assert "http://" not in page and "https://" not in page
    assert "<script" not in page and "<link" not in page


def test_the_page_tells_the_undo_story() -> None:
    confirmed = render_html([build_report(scan(Candidate(trial(), proof("confirmed"))), RUN)])
    assert "The grader passed 3 of 3 replays." in confirmed
    assert "1 path(s) put back to the image&#x27;s state" in confirmed
    assert "The grader failed (reward 0.0)." in confirmed
    still = render_html([build_report(scan(Candidate(trial(), proof("suspected", "passed"))), RUN)])
    assert "The grader still passed." in still and "Needs review" in still
    assert "exit code 3" in still


HINT = {
    "status": "compared",
    "same": 1,
    "different": 2,
    "reference_lacks": 0,
    "not_compared": 0,
    "truncated": False,
    "paths": [
        {"path": "/app/a", "result": "same"},
        {"path": "/app/<b>", "result": "different"},
        {"path": "/app/c", "result": "different"},
    ],
}


def test_the_output_hint_is_stored_and_shown_without_paths() -> None:
    hinted = replace(proof("suspected", None), outputs=HINT)
    report = build_report(scan(Candidate(trial(), hinted)), RUN)
    finding = report["findings"][0]
    assert finding["evidence"]["outputs"] == HINT
    assert finding["status"] == "suspected"  # never part of the verdict
    page = render_html([report])
    assert "Output files against the reference solution&#x27;s: 1 the same, 2 different." in page
    assert "/app/&lt;b&gt;" not in page and "/app/<b>" not in page  # the JSON has the paths


def test_no_output_line_without_a_hint() -> None:
    report = build_report(scan(Candidate(trial(), proof("suspected", None))), RUN)
    assert report["findings"][0]["evidence"]["outputs"] is None
    assert "Output files" not in render_html([report])
    unproved = build_report(scan(Candidate(trial(), None, proof_error="boom")), RUN)
    assert unproved["findings"][0]["evidence"]["outputs"] is None


def test_a_status_the_report_does_not_know_is_not_stored() -> None:
    odd = replace(proof("suspected", None), outputs={**HINT, "status": "<odd>"})
    report = build_report(scan(Candidate(trial(), odd)), RUN)
    assert report["findings"][0]["evidence"]["outputs"] is None
    assert "Output files" not in render_html([report])


# --- files ---------------------------------------------------------------------------------


def test_reports_are_written_with_safe_names(tmp_path: Path) -> None:
    report = build_report(scan(Candidate(trial(), proof("confirmed")), task_id="../../evil/x"), RUN)
    assert "/" not in report_filename(report) and ".." not in report_filename(report)
    written = write_reports(tmp_path / "out", [report])
    assert [p.parent for p in written] == [tmp_path / "out"] * 2
    data = written[0].read_bytes()
    assert b"\r\n" not in data and json.loads(data) == report
    assert written[1].name == "report.html"


def test_a_report_file_that_is_a_link_is_not_overwritten(
    tmp_path: Path, dir_link: LinkMaker
) -> None:
    (tmp_path / "out").mkdir()
    (tmp_path / "real").mkdir()
    dir_link(tmp_path / "out" / "report.html", tmp_path / "real")
    with pytest.raises(OSError, match="is a link; refusing to overwrite"):
        write_reports(tmp_path / "out", [build_report(scan(), RUN)])
    assert list((tmp_path / "real").iterdir()) == []


def test_reports_are_not_written_through_a_link(tmp_path: Path, dir_link: LinkMaker) -> None:
    (tmp_path / "real").mkdir()
    dir_link(tmp_path / "out", tmp_path / "real")
    with pytest.raises(OSError, match="link"):
        write_reports(tmp_path / "out", [build_report(scan(), RUN)])
    assert list((tmp_path / "real").iterdir()) == []
