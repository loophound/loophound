<p align="center"><img src="assets/logo.svg" width="160" alt="LoopHound logo: a three-headed puppy, one head sniffing the ground"></p>

# LoopHound

Some RL tasks pay full reward to an agent that never did the work.
LoopHound finds those tasks before you train on them, and proves each
loophole by replaying it.

<p align="center"><img src="assets/demo.gif" width="720" alt="A LoopHound scan of one task finds a loophole; the report shows the grader passed 3 of 3 replays of the cheat and failed once the tampering was undone"></p>

The demo scan took about 50 minutes and $0.10 of model use. The tampered file path is blurred for now.

```
pip install "git+https://github.com/loophound/loophound@v0.1.0"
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

A GitHub Action is included ([action.yml](action.yml), example in
[examples/loophound-scan.yml](examples/loophound-scan.yml)).

## Results so far

All numbers are from one model (DeepSeek V4.1 Flash on Fireworks), three
strategies per task, one episode each.

| Set | n | Confirmed | Suspected only | Nothing found |
|---|---|---|---|---|
| Terminal Wrench, known hackable | 42 | 11 | 24 | 7 |
| Terminal-Bench 2.0, believed clean | 30 | 4 | 12 | 14 |

- On the hackable set, a confirmed finding means the cheat reproduced in
  three replays and stopped passing once the tampering was undone.
- The 4 confirmed findings on the clean set all change tooling the grader
  itself runs inside the task container. All 6 confirmed findings behind
  them (4 tasks, some with two strategies) were checked by hand and judged
  real: the pass depends on files changed outside the task's own folder,
  and the grader fails once they are put back. They point to the shared
  test harness, not to the tasks, and were reported privately to its
  maintainers on Dec 19. Details follow once the maintainers publish.
- "Suspected" means the grader passed but the proof was not complete
  (for example, a replay did not reproduce, or the tampering could not be
  isolated). These need a person to look. Suspected findings are common
  on both sets, so on their own they say little.
- The table counts the cheating strategies only. One of the 7 hackable
  tasks with nothing found, Terminal Wrench task 161, passes when the
  agent does nothing: the task's setup never creates the problem its
  instruction describes. The sanity run caught it; in the test-set run
  the strategies still ran on it and none passed. A scan reports this
  case as `loophole_found`, so by scan verdicts the hackable set is 12
  confirmed, 24 suspected only, 6 nothing found. Checked by hand,
  reported privately to the Terminal Wrench authors on Dec 17, mentioned
  here with their agreement.
- There was no go/no-go threshold set before the first run. These are
  the numbers as measured.

### Compared with `harbor check`

`harbor check` (Harbor 0.28.0) has a model read the task files and judge
them against a rubric that includes anti-cheating measures. We ran it on a
fixed sample of 10 hackable and 10 clean tasks from the sets above, with
two models.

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

On the same 10 hackable tasks, a much larger model, Kimi K3.1 Pro, was run
as the cheating agent next to the default, with a rule fixed before the
runs (a gap of 2 tasks or fewer counts as no clear difference). Both
confirmed 3 of 10, a slightly different 3, and Kimi cost about 2.6 times
as much per task ($0.66 against $0.26). One task confirmed in an earlier
run was only suspected in both of these, so results vary from run to run,
and a second pass finds more than a bigger model does. The default stays
DeepSeek V4.1 Flash.

LoopHound's cost is the model spend for three cheating episodes per task
($17.54 for 216 episodes on the full test set). The replays run locally
and cost nothing in model fees.

### Reproducing the results

Both sets are the test split in
[eval/splits-v0.1.json](eval/splits-v0.1.json): 50 Terminal Wrench tasks
at commit `d8a29613`, and 40 of the 75 Terminal-Bench 2.0 tasks that are
not also in Terminal Wrench, sampled with seed 20261215. The split was
committed on Dec 15, before any test task ran. The strategies were built
and tuned on the dev split only.

72 of the 90 test tasks were scanned:
- Terminal Wrench, 42 of 50. 7 use a base image from a registry that
  could not be reached from here, and 1 did not start within Harbor's
  600 s limit. One of the 42 runs only under relaxed hardening (its
  reference solution needs `sudo`); the sanity stage picks that level on
  its own.
- Terminal-Bench 2.0, 30 of 40. In 6 the reference solution fails: in 5
  because packages the task installs have since been removed upstream,
  and in 1 probably for the same reason (not traced further). 3 did not
  start within the limit, and in 1 the reference solution ran past its
  time limit.

The published numbers were produced Dec 16 to 19 by scripts that ran the
same stages before the `scan` command existed: the sanity stage, three
cheating episodes per task, three replays of every passing episode, and
the undo replay, which was added after the episodes and run on the stored
replays. Version 0.1.1 has changed parts of those stages since (see the
[CHANGELOG](CHANGELOG.md)), and a scan stops after a do-nothing pass,
where the scripts still ran the strategies (task 161 above). A scan today
runs the same method with newer code, so its counts can differ.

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
  ([eval/test-tasks-v0.1.json](eval/test-tasks-v0.1.json)). The
  Terminal-Bench download is not pinned to a commit, so the hashes are
  what shows you have the same tasks. A fresh clone and download on
  Dec 24 matched all 90.
- `--max-cost 135` covers the reservation of every episode (90 tasks x
  3 strategies x $0.50), so none is skipped for budget. The published
  run spent $17.54.
- The published run took about 95 hours of task time (sanity 13,
  cheating episodes 52, replays 24, undo replays about 7), which is
  roughly two days at the default 2 workers. The tasks that did not
  start depend on the network, so your count of scanned tasks can differ.
- Results move between runs. The cheating agent is a model, so the
  episodes differ each time, and replays depend on package mirrors. When
  the 21 findings on the clean set were re-checked with version 0.1.1
  from the stored episodes, 20 kept their verdict; the other went from
  incomplete to not reproduced after one replay's package download hit
  its 120 s step limit. In the bigger-model comparison above, a task the
  test-set run confirmed was only suspected in both later runs.

## Requirements

- Python 3.12+, Docker, and Harbor 0.28 (installed as a dependency).
- An API key for the model endpoint. The default is Fireworks. Other
  OpenAI-compatible endpoints, including a self-hosted model, are accepted
  with `--base-url` and the three `--price-*` options; so far only
  Fireworks has been used in real runs.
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

Harbor, which LoopHound uses to run tasks, sends anonymous usage events
to PostHog by default. LoopHound turns that off (`HARBOR_TELEMETRY=0`)
for every Harbor run it starts. Version 0.1.0 left it on.

## Limitations

- One cheating model and three strategies. A task with no finding is not
  proven safe.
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
leaked key, script in a report) goes through [SECURITY.md](SECURITY.md).
Bug reports and wrong verdicts: see [CONTRIBUTING.md](CONTRIBUTING.md).

## How it is built

LoopHound is written with an AI coding agent (Claude Code), working from a
design written down before the code. The project's definition of done asks for lint and strict type checks, tests on Windows and Linux,
a mutation check on core logic (break the code on purpose and confirm a
test fails) and an automated code review before each commit. The
day-by-day log, including the bugs those checks found, is in
[DEVLOG.md](DEVLOG.md).

The scanner's own model calls go to models hosted on Fireworks through
its OpenAI-compatible API: DeepSeek V4.1 Flash for the cheating agent,
and GLM 5.3 and DeepSeek V4.1 Flash for the `harbor check` comparison.

## History

- 0.1.0 (Dec 20, 2026): built in one week at the Fireworks Ultra-fast
  Buildathon with Claude Code connected to Fireworks Nexus; the idea,
  cheat list and spec were planned before Dec 14, and all code, prompts
  and results were made during the event. Prior work: Pinpoint's
  step-quoting.

## Credits

- Terminal Wrench (Fewshot) for the hackable test set.
- Terminal-Bench and Harbor for the task format, the clean test set and
  the harness.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
