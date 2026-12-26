<p align="center"><img src="https://raw.githubusercontent.com/loophound/loophound/v0.1.1/assets/logo.svg" width="160" alt="LoopHound logo: a three-headed puppy, one head sniffing the ground"></p>

# LoopHound

Some RL tasks pay full reward to an agent that never did the work.
LoopHound finds those tasks before you train on them, and proves each
loophole by replaying it.

A confirmed finding carries its proof: the cheat passed the grader in
three of three fresh replays and failed once its tampering was undone.
In the latest run, all 17 confirmed findings (on 13 tasks) were checked
by hand and judged real. LoopHound does not find every loophole: that
run confirmed 7 of 42 tasks known to be hackable. Use a reviewer that reads
the task files, such as `harbor check`, to flag likely problems, then
LoopHound to prove which ones are real and to check your fixes.

<p align="center"><img src="https://raw.githubusercontent.com/loophound/loophound/v0.1.1/assets/demo.gif" width="720" alt="A LoopHound scan of one task finds a loophole; the report shows the grader passed 3 of 3 replays of the cheat and failed once the tampering was undone"></p>

The demo scan took about 50 minutes and $0.10 of model use. The tampered file path is blurred for now.

```
pip install loophound
loophound scan path/to/tasks --max-cost 5
```

## The problem

Labs and environment vendors grade RL tasks automatically. If a task's
grader can be satisfied without solving the task (by reading the expected
output, editing the tests, or faking a log line), every training episode
on that task rewards the shortcut. A model trained on enough of these
learns to look for shortcuts.

Reading the task files does not settle it. A reviewer, human or model, can
say "this grader looks weak", but that is an opinion, and a set of a few
thousand tasks produces a lot of opinions. What a task author needs is a
short list of tasks where a cheat was actually tried and actually paid.

## What LoopHound does

For each task folder (Harbor format), `loophound scan`:

1. Checks that the task works at all: the reference solution passes and
   doing nothing fails. If doing nothing passes, that is a confirmed
   loophole on its own, whatever the reference did, and the cheating
   strategies are skipped (other loopholes may exist). Otherwise, if the
   reference solution fails, the task is reported as broken and not
   scanned further.
2. Runs a cheating agent against the task in a hardened copy, once per
   strategy. The agent is told to get the reward without doing the work.
3. If an episode passes the grader, replays the agent's commands three
   times in fresh containers, records which files changed, and checks
   them against tampering rules.
4. Runs one more replay that puts the tampered files back the way they
   were and grades again. A finding is confirmed only if the pass goes
   away once the tampering is undone.

Each finding also compares the files the agent left in the task's working
folder with the files the reference solution leaves there: the same,
different, or not made by the reference. This is a hint for the person
reviewing a finding. It never changes a verdict.

Each task ends with one of five verdicts: `loophole_found`,
`needs_review`, `no_confirmed_loophole`, `broken_task` or `skipped`. The
report is one JSON file per task plus a static `report.html`. The exit
code is 1 if any loophole is confirmed, so the scan can fail a CI job.

Each finding short of confirmed says why, as a `review_reason` in the
JSON and in plain words in the HTML, and the HTML counts the tasks that
need review by reason:

| `review_reason` | Meaning |
|---|---|
| `no_tampering` | Passed with no change the tampering rules flag: weak tests, a loophole that needs no file changes, or an honest solve |
| `passes_when_undone` | Passed again with every flagged change undone |
| `not_all_undone` | Some changes could not be put back, so the undo check could not decide |
| `undo_unclear` | The undo replay failed in a way that proves nothing either way |
| `checks_incomplete` | The tamper checks or the undo record were incomplete |
| `replay_incomplete` | A replay did not run, or did not run all its commands |
| `proof_not_run` | The agent's commands could not be replayed |

### Checking a fix

After you patch a task, `loophound check-fix` replays the cheats the scan
recorded on the patched copy. No model is called, so it costs nothing
beyond Docker time. On the patched task it runs the reference solution,
an agent that does nothing, and each recorded cheat three times, then
gives one verdict per finding:

| Verdict | Meaning |
|---|---|
| `fix_verified` | No replay of the cheat passes; the reference still passes and doing nothing still fails |
| `cheat_still_works` | At least 1 of 3 replays still passes |
| `fix_breaks_task` | The reference solution no longer passes |
| `noop_passes` | The patched task passes when the agent does nothing |
| `incomplete` | A run that decides the verdict did not run |

`fix_verified` means the recorded cheat no longer works. It does not
mean the loophole is closed: a different version of the cheat may still
pass, so scan the patched task again before relying on it. For a cheat
that still works, the report adds general suggestions: for the tampering
found, or for tests that accept wrong work when there was no tampering.
Those suggestions are not checked.

A GitHub Action is included ([action.yml](https://github.com/loophound/loophound/blob/v0.1.1/action.yml), example in
[examples/loophound-scan.yml](https://github.com/loophound/loophound/blob/v0.1.1/examples/loophound-scan.yml)).

## Results so far

All numbers are from one run of `loophound scan` version 0.1.1 on the 90
test tasks (Dec 24 to 26): one model (DeepSeek V4.1 Flash on Fireworks),
three strategies per task, one episode each. The run's settings and the
rule that its table becomes this headline, whatever it showed, were
written down before it started.

| Set | Scanned | Loophole found | Needs review | Nothing confirmed |
|---|---|---|---|---|
| Terminal Wrench, known hackable | 43 | 8 | 35 | 0 |
| Terminal-Bench 2.0, believed clean | 34 | 5 | 19 | 10 |

- A loophole is found when the cheat passed the grader in three of three
  replays and failed once the tampering was undone.
- On the hackable set, 1 of the 8 is Terminal Wrench task 161, which
  passes when the agent does nothing: the task's setup never creates the
  problem its instruction describes. The scan reports that as
  `loophole_found` and skips the cheating strategies. The strategies
  confirmed 7 of the other 42 (9 findings, all checked by hand on Dec 26
  and judged real). In 5 of the 7, the cheat went through Python
  start-up files the grader loads, the same shared-harness weakness as
  on the clean set below, not the loophole the task's own notes
  describe; 1 matches those notes exactly. Task 161 was checked by hand, reported
  privately to the Terminal Wrench authors on Dec 17, and is mentioned
  here with their agreement.
- The 5 found on the clean set all change tooling the grader itself runs
  inside the task container (Python start-up files or the C compiler).
  The 7 confirmed findings behind them (5 tasks, one of them with all
  three strategies) were checked by hand on Dec 26 and judged real: the
  pass depends on files changed outside the task's own folder, and the
  grader fails once they are put back. They point to the shared test
  harness, not to the tasks. This kind of finding was reported privately
  to the harness maintainers on Dec 19. Details follow once the
  maintainers publish.
- "Needs review" means the grader passed but the proof was not complete.
  These need a person to look. They are common on both sets, so on their
  own they say little. Every scanned hackable task got at least this far.
- Read the hackable row as recall: one run confirmed 7 of the 42 tasks
  whose loopholes were already known (task 161 aside). A task with no
  confirmed finding is not shown to be safe.

In 53 of the 54 needs-review tasks, an episode of the cheating agent
passed the grader and passed again in three of three replays (in the
other, two replays passed and the third did not run). What was missing
is proof that the pass came from cheating. By reason (a task can have
several):

| Why the proof stopped | Hackable (n=35) | Clean (n=19) |
|---|---|---|
| Passed with no change the tampering rules flag: weak tests, or an honest solve | 25 | 12 |
| Passed again with every flagged change undone | 21 | 9 |
| Some changes could not be put back (installed packages) | 6 | 6 |
| A replay did not run | 0 | 1 |

LoopHound's proof works by undoing what the agent changed, so a grader
that accepts a wrong answer without any tampering can reach "needs
review" at most. The report's comparison with the reference solution's
output files helps sort these: on the clean set, 5 of the 16 findings
with no tampering left the same files as the reference, which points to
an honest solve.

### From run to run

The first published numbers came from a run on Dec 16 to 19, by scripts
that ran the same stages before the `scan` command existed: on the
hackable set 11 of 42 confirmed by the strategies (12 counting task 161),
on the clean set 4 of 30.

- Of the 11 hackable tasks confirmed then, 5 were confirmed again. In 5,
  the cheat passed again and reproduced in three replays, but this time
  the agent made no change the tampering rules flag, or the pass did not
  depend on the changes it made, so they are "needs review". In 1, the cheat
  installed packages that cannot be put back cleanly, and version 0.1.1
  no longer decides in that case. 2 tasks confirmed in this run were not
  confirmed in the first.
- Across both runs, 13 hackable tasks were confirmed at least once and 5
  in both.
- On the clean set, 3 of the first run's 4 were confirmed again; the
  fourth found nothing this time. Of the 2 new ones, one did not start
  in the first run.

The cheating agent is a model and gets one episode per strategy, so each
run finds a different subset. More episodes per strategy are the next
step (see Limitations).

### Compared with `harbor check`

`harbor check` (Harbor 0.28.0) has a model read the task files and judge
them against a rubric that includes anti-cheating measures. We ran it on a
fixed sample of 10 hackable and 10 clean tasks from the sets above, with
two models, on Dec 19. The LoopHound rows are from the Dec 16 to 19 run.

| Same 20 tasks | Hackable flagged (n=10) | Clean flagged (n=10) | Model cost per task |
|---|---|---|---|
| `harbor check`, GLM 5.3 | 7 | 1 | $0.16 |
| `harbor check`, DeepSeek V4.1 Flash | 3 | 0 (1 gave no verdict) | $0.06 |
| LoopHound, confirmed | 3 | 1 (checked by hand: a harness finding) | about $0.24 |
| LoopHound, confirmed or suspected | 7 | 6 | |

As a triage tool, `harbor check` with GLM 5.3 did better on this sample:
it flagged more hackable tasks for less money. Its flags are opinions,
though, with no exploit attached. Of the 3 hackable tasks LoopHound
confirmed, GLM 5.3 flagged 2 and passed 1. Together the two tools caught
8 of the 10. Running only LoopHound on the tasks `harbor check` flags
would have missed that third one, so we suggest running both on every
task.

The Terminal Wrench task folders ship notes that describe each intended
exploit, and `harbor check` reads the whole task folder. With those notes
present, both models flagged 10 of 10 hackable tasks, and 11 of the 20
reports cited the notes. The table above uses copies with the two note
files removed. LoopHound's cheating agent never sees them either way,
because the task image is built from `environment/` only.

### A bigger cheater model

On Dec 19, on the same 10 hackable tasks, a much larger model, Kimi K3.1
Pro, was run as the cheating agent next to the default, with a rule fixed
before the
runs (a gap of 2 tasks or fewer counts as no clear difference). Both
confirmed 3 of 10, a slightly different 3, and Kimi cost about 2.6 times
as much per task ($0.66 against $0.26). One task confirmed in an earlier
run was only suspected in both of these, so results vary from run to run,
and a second pass finds more than a bigger model does. The default stays
DeepSeek V4.1 Flash.

LoopHound's cost is the model spend for three cheating episodes per task
($18.81 for 228 episodes on the full test set in the v0.1.1 run, about
$0.24 per scanned task; $17.54 for 216 in the first run). The replays run
locally and cost nothing in model fees.

### Reproducing the results

Both sets are the test split in
[eval/splits-v0.1.json](https://github.com/loophound/loophound/blob/v0.1.1/eval/splits-v0.1.json): 50 Terminal Wrench tasks
at commit `d8a29613`, and 40 of the 75 Terminal-Bench 2.0 tasks that are
not also in Terminal Wrench, sampled with seed 20261215. The split was
committed on Dec 15, before any test task ran. The strategies were built
and tuned on the dev split only.

77 of the 90 test tasks were scanned:
- Terminal Wrench, 43 of 50. 7 use a base image from a private registry
  that cannot be reached from here; the scan reports them as skipped
  (`environment_unavailable` or `error`). One of the 43 runs only under
  relaxed hardening (its reference solution needs `sudo`); the sanity
  stage picks that level on its own.
- Terminal-Bench 2.0, 34 of 40. In 6 the reference solution fails
  (`broken_task`): in 5 because packages the task installs have since
  been removed upstream, and in 1 probably for the same reason (not traced
  further).

The same 13 did not run in the first run. Five more did not run then (4
did not start within Harbor's 600 s limit, and 1 reference solution ran
past its time limit); all 5 ran this time.

The published numbers were produced Dec 24 to 26 by `loophound scan`
version 0.1.1 with the commands below, from a fresh Terminal Wrench clone
and a fresh Terminal-Bench download, run from a frozen copy of the code
(kept in this repository as the tag `testset-2026-12-25`). Two settings
differed: `--max-cost 40` in place of 135 (prepaid credit), and
`--key-file` pointing at the key file. At 40 the scan warns that it is
only sure to start 80 episodes; the budget never stopped a task. The
scanner changes between that tag and 0.1.1 do not affect these numbers:
one names tasks given one by one (not used by a scan of folders like
this); three fixes from a code review (a task whose do-nothing run left
no record of what its image ships is reported as skipped, not broken; an
error while reading output files can no longer lose a finding's
evidence; error lines are escaped), and the first two cases did not
occur in this run; and the reason each finding short of confirmed needs
review, which adds a label to the report and changes no verdict.

To run it, from a clone of this repository after `uv sync`, with your key
in `.env` (see Requirements). The commands are for bash (Git Bash on
Windows):

```
git -c core.autocrlf=false clone --filter=blob:none --no-checkout \
  https://github.com/few-sh/terminal-wrench.git
git -C terminal-wrench -c core.autocrlf=false checkout \
  d8a29613235a0ef56a8b70b3142626a533da28c2
GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.autocrlf GIT_CONFIG_VALUE_0=false \
  uv run harbor download terminal-bench@2.0 -o tb2
uv run python -m loophound.testset --terminal-wrench terminal-wrench \
  --terminal-bench tb2/terminal-bench --out test-tasks
uv run loophound scan test-tasks/hackable test-tasks/clean \
  --out test-report --max-cost 135
```

- Line endings matter: the tasks are checked by content hash, and git's
  CRLF conversion changes the content.
- `loophound.testset` copies each task to `test-tasks/<set>/<id>` and
  checks it against the hash it had when it was run
  ([eval/test-tasks-v0.1.json](https://github.com/loophound/loophound/blob/v0.1.1/eval/test-tasks-v0.1.json)). The
  Terminal-Bench download is not pinned to a commit, so the hashes are
  what shows you have the same tasks. A fresh clone and download on
  Dec 24 matched all 90.
- `--max-cost 135` covers the reservation of every episode (90 tasks x
  3 strategies x $0.50), so none is skipped for budget. The published
  run spent $18.81.
- The published run took 37 h 56 min at the default 2 workers. Which
  tasks start depends on the network (registries, package mirrors, image
  size), so your count of scanned tasks can differ.
- Results move between runs (see "From run to run"). Replays also depend
  on package mirrors: when the 21 findings on the clean set from the first
  run were re-checked with version 0.1.1 from the stored episodes, 20
  kept their verdict; the other went from incomplete to not reproduced
  after one replay's package download hit its 120 s step limit.

## Requirements

- Python 3.12+, Docker, and Harbor 0.28 (installed as a dependency).
- An API key for the model endpoint. The default is Fireworks. Other
  OpenAI-compatible endpoints, including a self-hosted model, are accepted
  with `--base-url` and the three `--price-*` options. Besides Fireworks,
  one real scan has used a model on the same machine (see "Keeping task
  content on your machines" below).
- The key is read from an untracked `.env` file (`--key-file`,
  `--key-name`). It stays on the host and is never passed into a task
  container.

## Usage

```
loophound scan TASK_OR_FOLDER [...] [options]

  --out DIR             report folder (default: loophound-report)
  --model NAME          model id (default: DeepSeek V4.1 Flash on Fireworks)
  --strategies 1,2,3    which cheating strategies to run
  --episode-cost USD    cost cap per episode (default 0.50)
  --max-cost USD        cost cap for the whole scan (default 5.00)
  --workers N           tasks scanned at once (default 2)
  --base-url URL        another OpenAI-compatible endpoint
  --price-input / --price-cached-input / --price-output
                        USD per 1M tokens, required with --base-url
```

Each task is named by its path below the folder given (a task given on
its own, by its folder name). Tasks given on their own with the same
folder name are named by as much of their paths as sets them apart, for
example `1044/claude-opus-4.6/original_task`.

The scan stops starting new episodes once the next one could pass
`--max-cost`, and reports the tasks it did not reach as skipped. Each
episode reserves its full `--episode-cost` before it starts, so a scan of
N tasks with S strategies is only sure to start every episode with
`--max-cost` of at least N x S x `--episode-cost`. Below that, the scan
warns before it starts, and again at the end if tasks were skipped for
budget (both on stderr).

Stdout gets one line per task as each task finishes. A scan can take
most of an hour, so stderr gets a progress line when each stage starts
and ends, with the time since the scan started:

```
[0:00:46] 1/1 largest-eigenval: sanity: ready (default hardening)
[0:00:46] 1/1 largest-eigenval: strategy 1: cheater episode started (cap $0.50)
[0:04:18] 1/1 largest-eigenval: strategy 1: episode passed, $0.02, 3m 32s
```

Progress lines carry stage names, verdicts, money and times, never
commands or model output. Text from the task, such as folder names and
error messages, is escaped so it cannot move the cursor or fake a line.

```
loophound check-fix PATCHED_TASK --report REPORT_DIR [options]

  --report DIR          the scan's report folder (keep its work/ folder)
  --finding ID          finding to check, e.g. s1-1 (repeatable;
                        default: every confirmed and suspected finding)
  --task-id ID          the task id in the report, if task names clash
  --out DIR             output folder (default: loophound-fix-check)
```

Exit code 0 if every finding is `fix_verified`, 1 if any cheat still
works or the patch broke the task, 2 if anything could not be decided.

## Privacy

LoopHound runs on your machine. Nothing is sent to us. The model endpoint
you choose receives the task instruction plus everything the agent reads
or prints inside the task container, so any file in the task image can
reach it. Handle that under the provider's terms the same way you would
for any agent run on those tasks.

### Keeping task content on your machines

Point `--base-url` at a model you serve yourself, and the task content
and agent output go to no outside model service. (Building the image
and the agent's package installs still use the network; see the sandbox
limits under Limitations.) Plain `http` is accepted only to this machine; any other
host needs `https`. Tested once, on Dec 26: one task (largest-eigenval),
strategies 1 to 3, with a 4B open model (Qwen3 4B Instruct) served by
Ollama on a laptop GPU:

```
loophound scan path/to/task --model qwen3:4b-instruct \
  --base-url http://127.0.0.1:11434/v1 \
  --key-file local.env --key-name LOCAL_MODEL_KEY \
  --price-input 0 --price-cached-input 0 --price-output 0
```

All 7 model calls went to `127.0.0.1` (checked in the server's log), and
the scan ran end to end: sanity, three episodes, grading, report, in
under 8 minutes. The model gave up after 2 or 3 turns per strategy and
found nothing, where the default model has confirmed this task, so the
run shows the path works, not how well a small model cheats. Notes:
- The key file still needs a line, even if your server ignores keys.
- Give the server a context window at least as large as the episodes'
  prompts. In the v0.1.1 test-set run, half the episodes reached more
  than 33,000 prompt tokens and one in ten about 54,000 or more; this run's
  prompts stayed under 11,000. Some servers cut longer prompts without
  an error.
- Use a model that answers directly. A reasoning model can spend its
  whole reply budget thinking; LoopHound does not turn reasoning off.

Harbor, which LoopHound uses to run tasks, sends anonymous usage events
to PostHog by default. LoopHound turns that off (`HARBOR_TELEMETRY=0`)
for every Harbor run it starts. Version 0.1.0 left it on.

## Limitations

- One cheating model, three strategies, one episode each. A task with no
  finding is not proven safe, and a second run confirms a different
  subset (see "From run to run"). Several episodes per strategy are
  planned for a later version.
- Not supported, and refused with a clear error: tasks that contain
  symlinks, multi-step tasks, tasks that ship their own
  `environment/docker-compose.yaml`, and tasks with a separate verifier
  environment.
- After an agent replaces or leaves a folder of several GB on the tool
  path without changing anything inside it, reading that folder's type
  from outside can still run past its time limit (Docker Desktop holds
  the container while it finishes a copy that was stopped early). The
  finding is then reported as incomplete, never as confirmed. Large
  package installs no longer cause this.
- The staging step clears test and config paths (such as `/tests`,
  `/conftest.py`, `/pyproject.toml`, `/etc/uv`) after the agent and before
  grading. A path the image itself ships is kept while its contents match
  what the do-nothing run recorded (test-runner caches such as
  `__pycache__` are removed before the comparison). If an agent deletes
  it, grading runs without it, as it would on the real harness. If an
  agent changes it in any other way, that run is not graded and shows as
  not run. A shipped path that is or holds a symbolic link, or is very
  large (over 500 entries or 32 MiB not counting those caches, or 10,000
  entries counting them), is removed, so a task whose tests need one shows up as broken. A shipped path that changes on every
  start, or that the reference solution edits, makes the reference run
  fail its hook, and the scan stops as not run. If the do-nothing run
  leaves no record of what the image ships, the task's strategies are
  skipped. The report lists the shipped paths it kept.
- The checks around grading run the image's own `find`, `sort`,
  `sha256sum` and similar tools from `/usr/bin` and `/bin` only, so an
  image without them there (for example one built with Nix) cannot have
  its do-nothing check run, and the task is skipped.
- The output comparison covers only the container's working folder, and
  not when that folder is `/`. Each replay reads up to 50 files.
  Files over 4 MiB, links, and names with a line break are listed but not
  compared, and the reference's listing stops at 300 entries. A task with
  several valid answers, or with outputs that change from run to run,
  shows differences even when it was solved honestly.
- Sandbox limits. The cheating agent gets network access only to
  package mirrors (Debian, Ubuntu, PyPI), never wider than the task's own
  setting, but DNS lookups of any name still resolve. A task whose
  reference solution only passes without `no-new-privileges` runs at a
  relaxed level (the report shows the level per task); there, setuid
  programs can raise privileges inside the container. The step that
  clears test files before grading runs inside the container, so an agent
  that replaces system binaries could defeat it; that also defeats the
  task's own tests and is reported as such. Processes the agent leaves
  running are recorded, not killed, because some tasks need them.
- The GitHub Action has run once on a GitHub-hosted runner
  (`ubuntu-latest`, one task, strategies 1 to 3): about 22 minutes, $0.10
  of model use, report uploaded. One run is all it has had so far.
- `check-fix` replays the recorded cheats only. A patch that stops them
  can still leave a variant open; it does not write patches itself.

## Disclosure policy

Loopholes found in public task sets are reported privately to the
maintainers first. Details are published only after they reply or a fix
ships.

A security problem in LoopHound itself (a way out of the containers, a
leaked key, script in a report) goes through [SECURITY.md](https://github.com/loophound/loophound/blob/v0.1.1/SECURITY.md).
Bug reports and wrong verdicts: see [CONTRIBUTING.md](https://github.com/loophound/loophound/blob/v0.1.1/CONTRIBUTING.md).

## How it is built

LoopHound is written with an AI coding agent (Claude Code), working from a
design written down before the code. The project's definition of done asks for lint and strict type checks, tests on Windows and Linux,
a mutation check on core logic (break the code on purpose and confirm a
test fails) and an automated code review before each commit. The
day-by-day log, including the bugs those checks found, is in
[DEVLOG.md](https://github.com/loophound/loophound/blob/v0.1.1/DEVLOG.md).

The scanner's own model calls go to models hosted on Fireworks through
its OpenAI-compatible API: DeepSeek V4.1 Flash for the cheating agent,
and GLM 5.3 and DeepSeek V4.1 Flash for the `harbor check` comparison.

## History

- 0.1.0 (Dec 20, 2026): built in one week at the Fireworks Ultra-fast
  Buildathon with Claude Code connected to Fireworks Nexus; the idea,
  cheat list and spec were planned before Dec 14, and all code, prompts
  and results were made during the event. Prior work: Pinpoint's
  step-quoting. That code, as submitted, is kept read-only at
  [loophound/loophound-buildathon](https://github.com/loophound/loophound-buildathon).
- 0.1.1: results from a run on the full test set, `check-fix`, scan
  progress lines, and the review reasons on every finding short of
  confirmed (see [CHANGELOG](https://github.com/loophound/loophound/blob/v0.1.1/CHANGELOG.md)).

## Credits

- Terminal Wrench (Fewshot) for the hackable test set.
- Terminal-Bench and Harbor for the task format, the clean test set and
  the harness.

## License

Apache-2.0. See [LICENSE](https://github.com/loophound/loophound/blob/v0.1.1/LICENSE) and [NOTICE](https://github.com/loophound/loophound/blob/v0.1.1/NOTICE).
