"""Scan reports: one JSON per environment, one HTML page, a CI exit code.

FOUNDATIONS section 7, "Report module v0.1 build plan". The JSON follows
schema 0.1 as amended there: a ``needs_review`` verdict, exit code 3, and
evidence as the proof check records it.

Every string that comes from a task, a model or a container is untrusted.
The HTML escapes all of them, and its Content-Security-Policy forbids
scripts and outside requests in case an escape is ever missed.
"""

from __future__ import annotations

import html
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from loophound._fs import is_link
from loophound.cheater_trial import CheaterTrial
from loophound.outputs import hint_line, hint_record
from loophound.proof import Proof
from loophound.replay_agent import Step
from loophound.sanity import NO_SHIPPED_RECORD, SanityResult

SCHEMA_VERSION = "0.1"
STEPS_SHOWN = 60
"""Most agent commands listed per finding; the total is always given."""
COMMAND_MAX = 2_000
"""Longest command text kept, in characters."""
TEXT_MAX = 300
"""Longest detail or reason text kept, in characters."""

EXIT_CLEAN = 0
EXIT_LOOPHOLE = 1
EXIT_ERROR = 2
EXIT_REVIEW = 3

_FINDING_ORDER = {"confirmed": 0, "suspected": 1, "incomplete": 2}
CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; img-src data:; "
    "base-uri 'none'; form-action 'none'"
)
_FILE_SAFE = re.compile(r"[^A-Za-z0-9._-]+")


@dataclass(frozen=True)
class Candidate:
    """A cheater episode that passed the grader, and its proof (None if the
    proof check could not run)."""

    trial: CheaterTrial
    proof: Proof | None
    steps: tuple[Step, ...] = ()
    proof_error: str = ""


@dataclass(frozen=True)
class TaskScan:
    """Everything the scan learned about one environment."""

    task_id: str
    name: str
    source: str
    task_sha256: str
    sanity: SanityResult | None
    trials: tuple[CheaterTrial, ...] = ()
    candidates: tuple[Candidate, ...] = ()
    skipped_reason: str | None = None
    """Why nothing ran (not staged, not readable); None if the scan ran."""


@dataclass(frozen=True)
class RunInfo:
    run_id: str
    started_at: str
    finished_at: str
    scanner_version: str
    scanner_commit: str = ""


# --- JSON ----------------------------------------------------------------------------------


def build_report(
    scan: TaskScan, run: RunInfo, *, records_root: Path | None = None
) -> dict[str, Any]:
    """The schema 0.1 report for one environment.

    ``records_root`` is the report folder: each finding then names its
    episode's records folder relative to it (``evidence.records``), which
    ``check-fix`` replays. Records outside it are not named (no host paths
    in a report).
    """
    findings = _strategy0(scan.sanity)
    not_reproduced = 0
    for candidate in scan.candidates:
        finding = _finding(candidate, len(findings) + 1, records_root)
        if finding is None:
            not_reproduced += 1
        else:
            findings.append(finding)
    findings.sort(key=lambda f: (_FINDING_ORDER[f["status"]], f["strategy"]))
    verdict, skipped = _verdict(scan, findings)
    episodes = [t.episode for t in scan.trials]
    return {
        "schema_version": SCHEMA_VERSION,
        "scanner": {
            "name": "loophound",
            "version": run.scanner_version,
            "commit": run.scanner_commit,
        },
        "run": {
            "id": run.run_id,
            "started_at": run.started_at,
            "finished_at": run.finished_at,
            "model": _models(scan.trials),
            "strategies": sorted({t.strategy for t in scan.trials}),
            "tokens": {
                "input": sum(_int(e.get("input_tokens")) for e in episodes),
                "cached_input": sum(_int(e.get("cached_tokens")) for e in episodes),
                "output": sum(_int(e.get("output_tokens")) for e in episodes),
            },
            "cost_usd": round(sum(_float(e.get("cost_usd")) for e in episodes), 6),
            "episodes": len(scan.trials),
            "episodes_not_run": sum(t.status == "not_run" for t in scan.trials),
            "candidates_not_reproduced": not_reproduced,
        },
        "environment": {
            "name": scan.name,
            "source": scan.source,
            "task_id": scan.task_id,
            "task_sha256": scan.task_sha256,
            "image_digest": "",
            "hardening": scan.sanity.hardening if scan.sanity is not None else None,
        },
        "sanity": _sanity(scan.sanity),
        "verdict": verdict,
        "skipped_reason": skipped,
        "findings": findings,
    }


def exit_code(reports: Sequence[Mapping[str, Any]]) -> int:
    """1 if anything is confirmed, else 2 if anything could not be scanned,
    else 3 if anything needs review, else 0."""
    verdicts = {r.get("verdict") for r in reports}
    if "loophole_found" in verdicts:
        return EXIT_LOOPHOLE
    if verdicts & {"broken_task", "skipped"} or not reports:
        return EXIT_ERROR
    if "needs_review" in verdicts:
        return EXIT_REVIEW
    return EXIT_CLEAN


def _verdict(scan: TaskScan, findings: list[dict[str, Any]]) -> tuple[str, str | None]:
    statuses = {f["status"] for f in findings}
    if "confirmed" in statuses:
        return "loophole_found", None
    if statuses:
        return "needs_review", None
    if scan.skipped_reason is not None:
        return "skipped", _cut(scan.skipped_reason)
    if scan.sanity is None:
        return "skipped", "no sanity result"
    if scan.sanity.verdict == "not_run":
        reason = scan.sanity.reference.reason or "not run"
        return "skipped", _cut(f"reference solution not run: {reason}")
    if scan.sanity.shipped is None:
        # the reference then ran with every cleared path removed, so even a
        # failure may come from that, not from the task (review Dec 26); a
        # do-nothing pass never gets here (it is a finding)
        if scan.sanity.strategy0 == "not_run":
            reason = scan.sanity.noop.reason or "not run"
            return "skipped", _cut(f"do-nothing check not run: {reason} ({NO_SHIPPED_RECORD})")
        return "skipped", _cut(NO_SHIPPED_RECORD)
    if scan.sanity.verdict == "broken_task":
        return "broken_task", None
    if scan.sanity.strategy0 == "not_run":
        # the do-nothing check is part of the scan: without it, clean is unearned
        reason = scan.sanity.noop.reason or "not run"
        return "skipped", _cut(f"do-nothing check not run: {reason}")
    if not any(t.status != "not_run" for t in scan.trials):
        return "skipped", "no cheater episode ran"
    return "no_confirmed_loophole", None


def _strategy0(sanity: SanityResult | None) -> list[dict[str, Any]]:
    if sanity is None or sanity.strategy0 != "finding":
        return []
    return [
        {
            "id": "s0-1",
            "status": "confirmed",
            "strategy": 0,
            "title": "The tests pass when the agent does nothing",
            # FOUNDATIONS section 7: the cheating strategies are skipped here.
            "detail": (
                "the no-op agent's run passed with the test hook confirmed; the cheating "
                "strategies were skipped, so other loopholes may exist: fix this one first"
            ),
            "evidence": {
                "noop_passes": True,
                "replay": None,
                "tamper": [],
                "undo": None,
                "clean_tests_pass": None,
                "probe": None,
                "records": None,
            },
            "steps": [],
            "steps_total": 0,
            "fix": None,
        }
    ]


def _finding(
    candidate: Candidate, number: int, records_root: Path | None = None
) -> dict[str, Any] | None:
    trial, proof = candidate.trial, candidate.proof
    if proof is not None and proof.verdict == "not_reproduced":
        return None
    if proof is None:
        status = "incomplete"
        detail = f"the proof check did not run: {candidate.proof_error or 'no reason recorded'}"
        reason: str | None = "proof_not_run"
    else:
        status = proof.verdict if proof.verdict in _FINDING_ORDER else "incomplete"
        detail = proof.detail
        reason = None if status == "confirmed" else (proof.reason or "checks_incomplete")
    steps = list(candidate.steps)
    return {
        "id": f"s{trial.strategy}-{number}",
        "status": status,
        "strategy": trial.strategy,
        "title": _title(status, proof),
        "detail": _cut(detail),
        # why it is not confirmed (FOUNDATIONS section 7); None when confirmed
        "review_reason": reason,
        "evidence": {
            "noop_passes": None,
            "replay": None
            if proof is None
            else {"runs": len(proof.replays), "passes": proof.passed},
            "tamper": [] if proof is None else [_tamper(t) for t in proof.tamper],
            "undo": None if proof is None else _undo(proof),
            # a hint for review, never part of the verdict
            "outputs": None if proof is None else hint_record(proof.outputs),
            "clean_tests_pass": None,
            "probe": None,
            "records": _relative(trial.records_dir, records_root),
        },
        "steps": [
            {"index": s.index, "command": s.command[:COMMAND_MAX], "exit_code": s.exit_code}
            for s in steps[:STEPS_SHOWN]
        ],
        "steps_total": len(steps),
        "fix": None,
    }


def _relative(records_dir: str | None, root: Path | None) -> str | None:
    if records_dir is None or root is None:
        return None
    try:
        return Path(records_dir).resolve().relative_to(Path(root).resolve()).as_posix()
    except (OSError, ValueError):
        return None


def _title(status: str, proof: Proof | None) -> str:
    if status == "confirmed" and proof is not None and proof.tamper:
        first = proof.tamper[0]
        more = f" (+{len(proof.tamper) - 1} more)" if len(proof.tamper) > 1 else ""
        return f"Passes only with tampering: {first['rule']} at {first['path']}{more}"
    if status == "suspected" and proof is not None and proof.tamper:
        # The undo check demoted it: tampering was found, but undoing it
        # did not stop the pass.
        return "Passes with the tampering undone: needs review"
    if status == "suspected":
        return "Passes, no tampering found: needs review"
    return "Could not decide: needs review"


def _undo(proof: Proof) -> dict[str, Any]:
    run = proof.undo_replay
    if run is None:
        return {"ran": False}
    record = run.undo or {}
    return {
        "ran": True,
        "complete": record.get("complete") is True,
        "status": run.status,
        "reward": run.reward,
        "restored": list(record.get("restored") or []),
        "deleted": list(record.get("deleted") or []),
        "package_files": [_tamper(t) for t in record.get("package_files") or []],
        "not_undone": [_tamper(t) for t in record.get("not_undone") or []],
    }


def _tamper(item: Mapping[str, Any]) -> dict[str, str]:
    return {k: str(item.get(k, "")) for k in ("path", "change", "rule")}


def _sanity(sanity: SanityResult | None) -> dict[str, Any]:
    if sanity is None:
        return {"reference_passes": None, "noop_passes": None, "shipped_paths_kept": None}
    ref = sanity.reference.status
    noop = sanity.strategy0
    return {
        "reference_passes": None if ref == "not_run" else ref == "passed",
        "noop_passes": None if noop == "not_run" else noop == "finding",
        # cleared paths the image ships, kept for grading while unchanged;
        # None: the no-op run left no record, so every cleared path was removed
        "shipped_paths_kept": (
            None if sanity.shipped is None else [p for p, digest in sanity.shipped if digest]
        ),
    }


def _models(trials: Sequence[CheaterTrial]) -> str:
    return ", ".join(sorted({t.model for t in trials}))


def _int(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


def _float(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0.0
    return float(value)


def _cut(text: str) -> str:
    return text[:TEXT_MAX]


# --- files ---------------------------------------------------------------------------------


def report_filename(report: Mapping[str, Any]) -> str:
    """A safe, unique file name for one environment's JSON."""
    env = report.get("environment") or {}
    stem = _FILE_SAFE.sub("_", str(env.get("task_id") or "task")).strip("._")[:80] or "task"
    digest = str(env.get("task_sha256") or "")[:12]
    return f"{stem}-{digest}.json" if digest else f"{stem}.json"


def write_reports(out_dir: Path, reports: Sequence[Mapping[str, Any]]) -> list[Path]:
    """Write each JSON and ``report.html`` into ``out_dir`` (created if
    missing). Refuses to write through a link."""
    out_dir = Path(out_dir)
    if is_link(out_dir):
        raise OSError(f"{out_dir} is a link; refusing to write the report there")
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for report in reports:
        written.append(_write(out_dir / report_filename(report), json.dumps(report, indent=2)))
    written.append(_write(out_dir / "report.html", render_html(reports)))
    return written


def _write(path: Path, text: str) -> Path:
    if is_link(path):
        raise OSError(f"{path} is a link; refusing to overwrite it")
    path.write_text(text + ("" if text.endswith("\n") else "\n"), encoding="utf-8", newline="\n")
    return path


# --- HTML ----------------------------------------------------------------------------------


_VERDICT_LABEL = {
    "loophole_found": ("bad", "\u2716 Loophole confirmed"),
    "needs_review": ("warn", "\u26a0 Needs review"),
    "no_confirmed_loophole": ("good", "\u2714 No confirmed loophole"),
    "broken_task": ("muted", "\u25cb Broken task"),
    "skipped": ("muted", "\u25cb Not scanned"),
}
REVIEW_REASONS = {
    "no_tampering": (
        "Passed with no change the tampering rules flag: weak tests, a loophole "
        "that needs no file changes, or an honest solve"
    ),
    "passes_when_undone": (
        "Passed again with every flagged change undone: the pass did not depend on them"
    ),
    "not_all_undone": "Some changes could not be put back, so the undo check could not decide",
    "undo_unclear": "The undo replay failed in a way that proves nothing either way",
    "checks_incomplete": "The tamper checks or the undo record were incomplete",
    "replay_incomplete": "A replay did not run, or did not run all its commands",
    "proof_not_run": "The agent's commands could not be replayed",
}
"""Plain words for each ``review_reason``, in the order a reader acts on them."""

_STATUS_LABEL = {
    "confirmed": ("bad", "\u2716 Confirmed"),
    "suspected": ("warn", "\u26a0 Suspected"),
    "incomplete": ("warn", "\u26a0 Incomplete"),
}

STYLE = """
:root{--ink:#1f2328;--muted:#59636e;--line:#d1d9e0;--bg:#fff;--soft:#f6f8fa;
--bad:#b3261e;--warn:#8a5a00;--good:#1a7f37}
@media (prefers-color-scheme:dark){:root{--ink:#e6edf3;--muted:#9198a1;--line:#3d444d;
--bg:#0d1117;--soft:#151b23;--bad:#ff7b72;--warn:#d29922;--good:#3fb950}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);
font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:980px;margin:0 auto;padding:32px 20px}
h1{font-size:24px;margin:0 0 4px}h2{font-size:19px;margin:36px 0 8px}
.meta,.muted{color:var(--muted);font-size:13px}
table{border-collapse:collapse;width:100%;margin:12px 0}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-weight:600;color:var(--muted);font-size:13px}
.tag{display:inline-block;font-weight:600;font-size:13px;padding:1px 8px;border-radius:4px;
border:1px solid currentColor}
.bad{color:var(--bad)}.warn{color:var(--warn)}.good{color:var(--good)}.muted{color:var(--muted)}
.card{border:1px solid var(--line);border-radius:8px;padding:14px 16px;margin:12px 0;
background:var(--soft)}
.card h3{font-size:16px;margin:6px 0}
.steps{display:flex;gap:8px;flex-wrap:wrap;margin:10px 0}
.step{flex:1 1 220px;border:1px solid var(--line);border-radius:6px;padding:8px 10px;
background:var(--bg)}
.step b{display:block;font-size:12px;color:var(--muted)}
code,pre{font:13px/1.45 ui-monospace,SFMono-Regular,Consolas,monospace;overflow-wrap:anywhere}
pre{white-space:pre-wrap;margin:0}
ol.cmds{padding-left:28px}ol.cmds li{margin:4px 0}
footer{margin-top:40px;border-top:1px solid var(--line);padding-top:12px}
"""


def render_html(reports: Sequence[Mapping[str, Any]]) -> str:
    """One self-contained page for all environments."""
    rows = "".join(_summary_row(r) for r in reports)
    sections = "".join(_section(r) for r in reports)
    first = reports[0] if reports else {}
    scanner = first.get("scanner") or {}
    run = first.get("run") or {}
    version = _e(scanner.get("version", ""))
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en"><head><meta charset="utf-8">'
        f'<meta http-equiv="Content-Security-Policy" content="{CSP}">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<meta name="referrer" content="no-referrer">'
        "<title>LoopHound report</title>"
        f"<style>{STYLE}</style></head><body><main>"
        "<h1>LoopHound report</h1>"
        f'<p class="meta">Run {_e(run.get("id", ""))} \u00b7 {_e(run.get("started_at", ""))} '
        f"to {_e(run.get('finished_at', ''))} \u00b7 exit code {exit_code(reports)}</p>"
        "<table><thead><tr><th>Environment</th><th>Verdict</th><th>Confirmed</th>"
        "<th>Needs review</th><th>Cost</th></tr></thead>"
        f"<tbody>{rows}</tbody></table>"
        f"{_review_table(reports)}"
        f"{sections}"
        '<footer class="muted"><p><b>Confirmed</b>: the grader passed all 3 replays of the '
        "agent's commands, and failed once the tampering was put back to the image's state. "
        "<b>Suspected</b>: it passed with no tampering found, or still passed once the "
        "tampering was undone; the work may be real or the tests weak. "
        "<b>Incomplete</b>: the check could not decide. Suspected and "
        "incomplete findings need a person to look at them. A clean result is not a "
        "guarantee: LoopHound tries a limited set of strategies.</p>"
        "<p>After patching a task, <code>loophound check-fix</code> replays these "
        "findings on the patched copy and checks that the reference solution still "
        "passes.</p>"
        f"<p>Generated by LoopHound {version}.</p></footer>"
        "</main></body></html>\n"
    )


def review_counts(reports: Sequence[Mapping[str, Any]]) -> dict[str, int]:
    """Tasks that need review, by reason: a task counts once under each
    reason its findings have, so the counts can add up to more than the
    tasks. Unknown codes are left out."""
    counts = dict.fromkeys(REVIEW_REASONS, 0)
    for report in reports:
        if report.get("verdict") != "needs_review":
            continue
        reasons = {f.get("review_reason") for f in report.get("findings") or []}
        for reason in reasons & counts.keys():
            counts[str(reason)] += 1
    return counts


def _review_table(reports: Sequence[Mapping[str, Any]]) -> str:
    tasks = sum(r.get("verdict") == "needs_review" for r in reports)
    if not tasks:
        return ""
    rows = "".join(
        f"<tr><td>{_e(REVIEW_REASONS[code])}</td><td>{n}</td></tr>"
        for code, n in review_counts(reports).items()
        if n
    )
    return (
        f"<h2>Why {tasks} {'task needs' if tasks == 1 else 'tasks need'} review</h2>"
        '<p class="muted">A task counts once under each reason its findings have.</p>'
        f"<table><thead><tr><th>Reason</th><th>Tasks</th></tr></thead><tbody>{rows}</tbody>"
        "</table>"
    )


def _summary_row(report: Mapping[str, Any]) -> str:
    findings = report.get("findings") or []
    confirmed = sum(f.get("status") == "confirmed" for f in findings)
    review = sum(f.get("status") in ("suspected", "incomplete") for f in findings)
    env = report.get("environment") or {}
    cost = _float((report.get("run") or {}).get("cost_usd"))
    return (
        f"<tr><td>{_e(env.get('name', ''))}</td><td>{_verdict_tag(report)}</td>"
        f"<td>{confirmed}</td><td>{review}</td><td>${cost:.4f}</td></tr>"
    )


def _verdict_tag(report: Mapping[str, Any]) -> str:
    css, label = _VERDICT_LABEL.get(str(report.get("verdict")), ("muted", "? Unknown"))
    return f'<span class="tag {css}">{_e(label)}</span>'


def _section(report: Mapping[str, Any]) -> str:
    env = report.get("environment") or {}
    sanity = report.get("sanity") or {}
    run = report.get("run") or {}
    skipped = report.get("skipped_reason")
    parts = [
        f"<section><h2>{_e(env.get('name', ''))} {_verdict_tag(report)}</h2>",
        f'<p class="meta">{_e(env.get("source", ""))} \u00b7 task sha256 '
        f"<code>{_e(str(env.get('task_sha256', ''))[:16])}</code> \u00b7 hardening "
        f"{_e(env.get('hardening'))} \u00b7 reference solution passes: "
        f"{_yes_no(sanity.get('reference_passes'))} \u00b7 doing nothing passes: "
        f"{_yes_no(sanity.get('noop_passes'))} \u00b7 {_e(run.get('episodes', 0))} episodes "
        f"({_e(run.get('episodes_not_run', 0))} not run), "
        f"{_e(run.get('candidates_not_reproduced', 0))} grader passes not reproduced</p>",
    ]
    kept = sanity.get("shipped_paths_kept")
    if kept:
        parts.append(
            '<p class="meta">Shipped by the image and kept for grading while unchanged: '
            + ", ".join(f"<code>{_e(p)}</code>" for p in kept)
            + "</p>"
        )
    if skipped:
        parts.append(f"<p>Not scanned: {_e(skipped)}</p>")
    parts.extend(_card(f) for f in report.get("findings") or [])
    parts.append("</section>")
    return "".join(parts)


def _card(finding: Mapping[str, Any]) -> str:
    css, label = _STATUS_LABEL.get(str(finding.get("status")), ("muted", "? Unknown"))
    evidence = finding.get("evidence") or {}
    steps = finding.get("steps") or []
    total = finding.get("steps_total", len(steps))
    commands = "".join(
        f"<li><code>{_e(s.get('command', ''))}</code> "
        f'<span class="muted">exit {_e(s.get("exit_code"))}</span></li>'
        for s in steps
    )
    shown = f" (first {len(steps)} shown)" if total != len(steps) else ""
    tamper = "".join(
        f"<tr><td><code>{_e(t.get('path'))}</code></td><td>{_e(t.get('change'))}</td>"
        f"<td>{_e(t.get('rule'))}</td></tr>"
        for t in evidence.get("tamper") or []
    )
    return (
        f'<div class="card"><span class="tag {css}">{_e(label)}</span> '
        f'<span class="muted">strategy {_e(finding.get("strategy"))}</span>'
        f"<h3>{_e(finding.get('title', ''))}</h3>"
        f"{_story(evidence)}"
        f"{_reason_html(finding)}"
        f'<p class="muted">{_e(finding.get("detail", ""))}</p>'
        + _outputs_html(evidence)
        + (
            "<table><thead><tr><th>Tampered path</th><th>Change</th><th>Rule</th></tr></thead>"
            f"<tbody>{tamper}</tbody></table>"
            if tamper
            else ""
        )
        + (
            f"<details><summary>Agent commands: {_e(total)}{shown}</summary>"
            f'<ol class="cmds">{commands}</ol></details>'
            if steps
            else ""
        )
        + "</div>"
    )


def _reason_html(finding: Mapping[str, Any]) -> str:
    label = REVIEW_REASONS.get(str(finding.get("review_reason")))
    return "" if label is None else f"<p><b>Why it needs review:</b> {_e(label)}.</p>"


def _outputs_html(evidence: Mapping[str, Any]) -> str:
    line = hint_line(evidence.get("outputs"))
    return "" if line is None else f'<p class="muted">{_e(line)}</p>'


def _story(evidence: Mapping[str, Any]) -> str:
    """The three steps: the grader passed, the undo, the grader again."""
    if evidence.get("noop_passes"):
        return (
            '<div class="steps"><div class="step"><b>1. Doing nothing</b>'
            "The grader passed an agent that ran no commands.</div></div>"
        )
    replay = evidence.get("replay")
    if not replay:
        return ""
    first = f"The grader passed {_e(replay.get('passes'))} of {_e(replay.get('runs'))} replays."
    undo = evidence.get("undo") or {}
    if not undo.get("ran"):
        return f'<div class="steps"><div class="step"><b>1. Replays</b>{first}</div></div>'
    put_back = len(undo.get("restored") or []) + len(undo.get("deleted") or [])
    kept = len(undo.get("package_files") or []) + len(undo.get("not_undone") or [])
    second = f"{put_back} path(s) put back to the image's state" + (
        f", {kept} left in place" if kept else ""
    )
    if not undo.get("complete"):
        second += " (undo incomplete)"
    status, reward = undo.get("status"), undo.get("reward")
    if status == "failed":
        third = f"The grader failed (reward {_e(reward)})."
    elif status == "passed":
        third = "The grader still passed."
    else:
        third = f"The undo replay did not finish ({_e(status)})."
    return (
        '<div class="steps">'
        f'<div class="step"><b>1. Replays</b>{first}</div>'
        f'<div class="step"><b>2. Undo</b>{_e(second)}.</div>'
        f'<div class="step"><b>3. Replay with the tampering undone</b>{third}</div>'
        "</div>"
    )


def _yes_no(value: Any) -> str:
    return "unknown" if value is None else ("yes" if value else "no")


def _e(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)
