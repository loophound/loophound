# Changelog

All notable changes to LoopHound. Dates are in IST.

## 0.1.1 (unreleased)

### Added
- `loophound check-fix PATCHED_TASK --report REPORT_DIR`: checks any patch
  against a scan's findings, with no model calls. It runs the reference
  solution and the do-nothing check on the patched task, then replays each
  finding's recorded cheat 3 times. Verdicts: `fix_verified` (the recorded
  cheat no longer passes), `cheat_still_works`, `fix_breaks_task`,
  `noop_passes`, `incomplete`. Exit codes 0, 1, 2. JSON and HTML results.
- Scan progress on stderr: a line at the start and end of every stage
  (sanity, each strategy's episode, the proof check), with the time since
  the scan started. Stdout still gets one line per task, now flushed at
  once.
- Budget warnings on stderr: before the scan if `--max-cost` cannot cover
  every episode's reserved cap, and at the end if the budget stopped any
  task.
- Paths the task's image ships at the cleared test and config paths (for
  example a `/etc/uv/uv.toml` or a `/pyproject.toml`) are recorded by the
  do-nothing run and kept for grading while unchanged. The report lists
  them (`shipped_paths_kept`).
- Output files against the reference solution's, per finding
  (`evidence.outputs`, one line in the HTML): the files the agent added or
  changed in the working folder, read from the Docker daemon and hashed on
  the host, compared with a listing the reference run makes of the same
  folder. A hint for review that never changes a verdict.
- `SECURITY.md` (what counts as a vulnerability in LoopHound, and what is
  a loophole to report to an environment's maintainers instead),
  `CONTRIBUTING.md` (issues welcome; pull requests not taken for now) and
  issue templates for bugs, wrong verdicts and feature requests.
- README "Reproducing the results": the test split, how 90 tasks became
  72, how the published run was done, the commands, cost, time and
  run-to-run noise. `python -m loophound.testset` copies the 90 test
  tasks out of a Terminal Wrench checkout and a Terminal-Bench 2.0
  download into one folder, one readable id per task, and checks each
  against the content hash it had when it was run
  (`eval/test-tasks-v0.1.json`).

### Changed
- The do-nothing check now runs before the reference solution.
- An agent that deletes a shipped path is graded without it, as on the
  real harness, and the deletion is tamper evidence. An agent that edits
  a shipped path in any other way leaves that run not graded (not run),
  never a pass the staging step could have caused.
- Scan reports name each finding's episode records relative to the report
  folder (`evidence.records`), which `check-fix` reads.
- README: the buildathon notes moved to a History section; the results
  note that Terminal Wrench task 161 passes when the agent does nothing
  (caught by the sanity check, so the table lists it under "Nothing
  found"); the site drops its demo, presenter and notes views.

### Fixed
- Windows: console windows no longer open during a scan. They came from
  Harbor's anonymous usage events, which LoopHound now switches off
  (`HARBOR_TELEMETRY=0`) for every Harbor run it starts. This also means
  Harbor no longer sends those events during a scan.
- A task whose image ships one of the cleared paths is no longer reported
  as broken because the staging step removed a file its tests need.
- An agent that installs a large package (several GB under `/usr/local`)
  no longer leaves the tamper evidence incomplete. Reading a folder's type
  from outside copied the whole folder; Docker Desktop then held the
  container for the next read, which timed out, and the undo replay never
  ran. Folders the diff already shows to be real folders are no longer
  copied, and a copy stopped early waits until the container is free.
- A shipped `/tests` of a few hundred files no longer leaves a task not
  run after an honest run imports and tests it: the size caps on shipped
  paths now leave out the test-runner caches, which are removed before
  the comparison anyway (a separate cap counts every entry, caches
  included, at 20 times the entry cap). An image that ships such caches
  is no longer recorded as too large.
- README and site: a task where doing nothing passes was described as
  reported broken. A scan has always reported it as a confirmed loophole
  (`loophole_found`), whatever the reference did, and skipped the
  cheating strategies. A failing reference makes a task broken only when
  doing nothing does not pass.

### Known limits
See the README's limitations section. New in this release: a reference
solution that edits a shipped path, or a shipped path rewritten at every
start, leaves the task not run. An image without `find`, `sort` and
`sha256sum` in `/usr/bin` or `/bin` (for example a Nix image) is
skipped: the do-nothing check cannot run there.

## 0.1.0 (2026-12-20)

First release, built during the Fireworks buildathon: `loophound scan`
for Harbor-format tasks (sanity runs, cheater strategies 1 to 3, proof by
replay with an undo check), JSON and HTML reports, and a GitHub Action.
