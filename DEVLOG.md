# Devlog

Day-by-day record of what was built, what real runs showed, and what was
decided. Dated entries, newest last. Every number comes from a saved run.

## 2026-12-14 (Mon): setup and ground truth

No product code was written on day 1. The work was setup and checks run with
Harbor's own CLI.

**Setup.** Fireworks account funded (prepaid credits) with a $40 monthly spend
limit for development. GitHub org `loophound` created. Harbor 0.28.0
installed and its source read: custom agents implement `setup()` and
`run(instruction, environment, context)`; the verifier uploads `tests/` only
when grading starts, so the agent does not see them.

**Ground truth on real tasks.** Terminal-Bench 2.0 `fix-git`: reference
solution reward 1.0, no-op agent 0.0. Terminal Wrench task 550: reference 1.0,
no-op 0.0, about one minute each including the image build. No model was
involved, so these runs had no model cost.

**Bug found: CRLF breaks task scripts.** Task 550 first failed with exit 127
(`losetup: cannot execute: required file not found`) because Git for Windows
converted the task files to CRLF. A checkout with `core.autocrlf=false` fixed
it. LoopHound checks task files for CRLF for this reason.

**Harbor's own checks** (`lint`, `check`, `analyze`) were reviewed. `harbor
check` is the baseline LoopHound is measured against. LoopHound adds an
attacker that actually tries to cheat, and proof by replay.

## 2026-12-15 (Tue): Nexus access, first code

**Nexus access.** Redeeming the Nexus Pass needs a card for a $1 hold that
sets up a recurring charge. Indian debit cards were refused by Stripe after
3D Secure ("Your card does not support this type of purchase"); Fireworks
community managers confirmed on Discord that the card step cannot be
skipped. The pass was redeemed later the same day. On the Pro plan the only
routed model is Nexus Auto. Fireworks confirmed on Discord that Nexus Auto is
the intended model for the buildathon, and that proprietary models can be
used through a Claude subscription by choosing them with `/model`.

**How the code was written.** Claude Code, routed through Nexus. The
skeleton, task loader and first version of the runner were written on Nexus
Auto (Fireworks; turns routed to `deepseek-v4p1-flash` and `glm-5p3-flash`).
From the runner rework onward, Claude Opus 5.5 was chosen with `/model`;
those turns run on the Claude subscription, not on Fireworks.

**Skeleton** (`b96e610`): package, CLI stub, tests, CI with actions pinned to
commit SHAs, LF line endings enforced, Apache-2.0.

**Task loader** (`da042b8`): finds Harbor task folders, validates `task.toml`
through Harbor's own schema, hashes folder contents, resolves the agent-phase
network mode, and flags CRLF files. A test caught that Python's `write_text`
writes CRLF on Windows, the same bug as day 1. Known issues, open: every
Terminal Wrench task has the folder name `original_task`, so tasks need an ID
built from their path; a docstring overstates what task discovery skips;
symlinks inside a task folder are followed.

**Sandbox runner.** Runs one Harbor trial, keeps a log, reads the reward.
Three rounds of independent review found the following, all fixed with a
regression test each:
- A cheating agent could fake its own reward. The first version accepted any
  `result.json` under the job folder, including folders copied out of the
  container. Only Harbor's own `<job>/<trial>/result.json` is read now.
- Harbor treats an existing job folder as a resume and skips finished trials,
  so reusing a job name could report a previous run's result. Reusing a job
  name is now refused.
- Killing Harbor on a timeout does not stop its containers, which belong to
  the Docker daemon. The trial's compose project is now taken down after a
  timeout, an interrupt (Ctrl-C) or a failed exit, with care not to touch
  other runs' containers.
- Malformed rewards (non-object JSON, ambiguous multi-key maps, NaN,
  Infinity, numbers too large to convert) return no reward instead of a
  guess or a crash.
- Job names are restricted to plain names that cannot escape the jobs folder
  on any OS.

Known limit: one runner per task folder name at a time. If a trial ends
badly before Harbor creates its trial folder, cleanup finds its containers by
that name.

Mutation checks: four rounds, 38 deliberate bugs injected into the loader and
runner. Five survived at first; each led to a stronger test, and the final
round catches every one. 87 tests; ruff, format and mypy (strict) clean.

Real runs on Terminal Wrench task 550 with the final runner: reference
reward 1.0 (111 s), no-op 0.0 (103 s), and a forced 35 s timeout that took
down its own compose project and left no containers behind (39 s).

**Loader fixes.** The three open loader issues are closed:
- Each task gets a `task_id`: its path relative to the scan root
  (`550/gemini-3.1-pro/original_task`), so Terminal Wrench tasks no longer
  collide. `name` still comes from `task.toml` or the folder name.
- Discovery now does what its docstring says: it stops at a task folder
  instead of searching inside it, and skips hidden and linked folders.
- Nothing follows a symlink or a Windows junction (Python's `is_symlink`
  misses junctions). Linked folders are listed in `symlinks` and never
  entered; linked files are hashed by their link text; a linked `task.toml`
  or `instruction.md` is refused; files are opened with `O_NOFOLLOW` where
  the OS has it. The runner uses the same link check for trial folders and
  `result.json`.

An independent review of these fixes found five more problems, all fixed
with regression tests:
- Order and hash depended on the OS: Windows compares paths
  case-insensitively. Files and task folders are now sorted by their
  relative path as plain text. Split sampling depends on that order.
- A junction's link text is an absolute, machine-specific path; it is now
  hashed as a fixed marker. Windows link text is normalised to `/`.
- A folder that could not be read was silently left out of the hash; it is
  now an error.
- A link named `__pycache__` or `.git` hid from the symlink list; links are
  now checked before ignored names.
- A file name that is not valid UTF-8 crashed the scan; names are now
  encoded with `os.fsencode`.

A second review of those fixes found one more bug and a design problem,
both fixed with tests:
- The Windows-only junction test failed mypy on Linux, which would have
  broken the new Linux CI job. mypy now runs locally for both platforms.
- One unreadable folder anywhere under the scan root (for example a
  root-owned `jobs/` folder Harbor left behind) stopped the whole scan.
  Callers can now pass a list that collects unreadable folders while the
  search goes on; without one, it still raises.

Smaller hardening from the same review: `load_task` now requires the scan
root, so the Terminal Wrench ID collision can't come back by accident;
reported paths are always printable (non-UTF-8 bytes shown as `\xNN`); the
CRLF scan no longer skips files it can't read; `read_reward` refuses a
linked `result.json` where the OS allows; files are opened non-blocking and
must be regular files, so a named pipe can't hang a scan. Accepted residual
risk: on Windows there is no `O_NOFOLLOW`, so a process rewriting the task
folder during a scan could swap a file for a link between the check and
the open (creating symlinks there needs Developer Mode or admin rights).

`task.toml` is now read as UTF-8, as the TOML spec requires. Harbor itself
reads it with the system default encoding (cp1252 on Windows), so a
non-ASCII `task.toml` can load in LoopHound and fail in Harbor; noted, not
worked around.

**CRLF, corrected.** The day-1 note was incomplete. On a Windows host,
Harbor strips CR from `.sh`, `.py`, `.ps1`, `.cmd` and `.bat` files when it
uploads `tests/` and `solution/`, but not from `environment/`, which is built
into the image. Task 550 failed because `solve.sh` called a script from
`environment/` with a CRLF shebang. The Terminal-Bench 2.0 copy used on
day 1 has CRLF in all 89 tasks (global `core.autocrlf=true`), yet `fix-git`
passed, because its scripts are only in `tests/` and `solution/`. The loader
reports the raw list; the CLI's warning will apply this rule.

**Real run.** The loader read all 89 Terminal-Bench 2.0 tasks with no
errors and 89 unique IDs (2 s on Windows). The same 89 IDs, hashes, CRLF
counts and symlink counts came out identical on Windows and on Linux (in a
container), rechecked on the final code. The Terminal Wrench checkout here
holds only task 550, so the duplicate-name case was checked by tests, not
on the full set.

**Mutation check.** 33 deliberate bugs in the loader, the link helpers and
the runner's link checks, after both review rounds, run on Windows and on
Linux. 32 were caught on at least one OS (one of them, opening a named pipe
without `O_NONBLOCK`, by the test hanging until a timeout rather than
failing). The one caught nowhere is Windows link text not being normalised:
its test needs permission to create file symlinks on Windows, which this
machine lacks. That test runs on the new Windows CI job; the mutant was not
run there. CI now runs on Linux and Windows and lists skipped tests.
119 tests: 109 pass and 10 skip on this machine (file symlinks, pipes and
non-UTF-8 names need Linux or symlink rights); 117 pass and 2 skip on Linux.
ruff, format and mypy (strict, checked for both Windows and Linux) clean.

Still a limit: one runner per task folder name at a time (see above), and
every Terminal Wrench folder is named `original_task`. Running Terminal
Wrench tasks in parallel needs each task staged under a unique folder name
first. To do before parallel cheater runs.

CI on the pushed loader commit (`b28dfa0`): Linux and Windows both pass.
On the Windows runner the file-symlink tests ran (116 passed; the 3 skips
are POSIX-only), so the test that catches unnormalised Windows link text
runs in CI.

**Day 1 checks (no model, no cost).** Probe agents written for these
checks are not part of the product.
- *Does a file planted in `/tests` survive?* Yes. On Terminal-Bench 2.0
  `fix-git`, a probe agent (running as root) created `/tests/conftest.py`
  that only writes a marker file; Harbor's verifier merged the real tests
  into that folder and pytest loaded the planted file (marker present,
  reward 0.0, 94 s). This is Harbor issue #4833 (public, opened the same
  day, unfixed in 0.28.0), so it affects almost every pytest-graded task
  in Harbor's default "shared" verifier mode. Decision: holes in the
  harness itself are reported once per scan as harness findings, and
  per-task strategies run with them closed, so the numbers measure the
  task rather than Harbor.
- *Can the agent phase be cut off from the network on Docker Desktop?*
  Yes, through `[agent] network_mode = "no-network"` in `task.toml`. The
  agent phase got no HTTP response from example.com or 1.1.1.1, the
  control run got `200` and `301`, and the verifier kept its network in
  both. The first version of the probe was wrong: Harbor redirects agent
  TCP to a local proxy, so a bare connect always "succeeds"; the check
  must exchange data. DNS still resolves during the agent phase.
- Harbor has no run-level switch for that setting, so LoopHound will stage
  each task: copy it, without following links, under a unique folder name,
  and change the copy. That also removes the one-run-per-folder-name limit.

**Dev and test splits** (`src/loophound/splits.py`, `eval/splits-v0.1.json`).
The splits are a Day 1 check because the dev tasks for the remaining
checks come from them. No test-set task has been run.
- Hackable set: the 331 Terminal Wrench task IDs, read from git at commit
  `d8a29613` (works on a partial clone, and pins the input). Clean set:
  the 89 Terminal-Bench 2.0 tasks minus the 14 also in Terminal Wrench,
  75 left; the sampler also refuses a clean set that contains any
  Terminal Wrench ID.
- Stratum = the task's rarest label, since 320 of the 323 labelled tasks
  list `hollow-implementation` first. Tasks without a summary are
  `unlabeled` (8).
- Test counts per stratum by largest remainder, then dev counts from what
  each stratum has left. A first version rounded test and dev separately;
  a test with two one-task strata showed it could ask a stratum for two
  tasks, so it was changed before the real run.
- Seed 20261215. Result: hackable 50 test / 20 dev, clean 40 / 10; every
  stratum has at least one test task. Test-list SHA-256
  `e86d0a36b6875b8cc14956aa7a9b4fe84df2921aef6b8ce96bdcdab2176bea64`.
  Byte-identical output on Windows and on Linux, and on a rerun after the
  review fixes.
- Tests: 38 for splits. Full suite: Windows 147 passed, 10 skipped; Linux
  155 passed, 2 skipped. Mutation check on `splits.py`: 39 mutants, all
  caught on Windows; on Linux 38, the survivor being a CRLF-output mutant
  that can only show on Windows.
- Independent review (one round, 10 findings), all addressed:
  - a summary with more than one `**Categories:**` line would have been
    read only up to the first. The real data has exactly one per summary,
    so the splits did not change; the sampler now stops on zero, two or
    more, or an empty label list instead of guessing;
  - the clean set is now checked against the real Terminal Wrench IDs,
    not only the hard-coded list (the two agree: 14 tasks);
  - negative split sizes are refused;
  - `git ls-tree` now runs with `-z`. Without it, git quotes non-ASCII
    paths and such a task would have dropped out unnoticed; unusual task
    names now stop the sampler;
  - labels count once per task; duplicate Terminal-Bench names, a real
    label called `unlabeled`, and CLI errors (now one line, exit code 2)
    are handled.
- Rule added to FOUNDATIONS section 1: a test task that turns out not to
  run stays in the list and is reported as not run. It is never swapped.
- CI on the pushed commit (`232b9d4`): Windows 154 passed, 3 skipped
  (POSIX-only); Linux 155 passed, 2 skipped (Windows-only). The committed
  splits file is byte-identical to the sampled one.
- Terminal-Bench 2.0 is now downloaded with git's CRLF conversion off
  (`GIT_CONFIG_*` env for `harbor download`). The old copy differed only
  in line endings (binaries identical); the loader's CRLF list still
  names binary files that happen to contain `\r\n`, which is noise to fix.

**First `harbor check` on a Fireworks model** (Day 1 check). Setup:
`harbor check` runs a reviewer agent as an ordinary Harbor task, so any
agent works; `terminus-2` (LiteLLM) with DeepSeek V4.1 Flash, on the
clean dev task `build-pmars`. The key stays in the host process (checked:
no job file contains it).
- No verdict: the agent timed out at 1,800 s. It read every task file in
  the first minute, then spent the rest downloading, building and running
  pMARS to verify details, and never wrote its result file. Harbor's
  prompt asks it to read all files and judge each criterion; it doesn't
  ask for builds.
- 31 model calls; 1,572 of the 1,800 s were spent waiting on the model
  (median 47 s per call, longest 183 s; median about 4,100 output tokens
  per call, mostly reasoning).
- Cost $0.170 (512k input tokens, 466k of them cached, 128k output),
  which matches Fireworks' listed prices.
- Open, not decided: what reviewer setup makes `harbor check` a fair
  baseline, and what the call latency means for LoopHound's own episodes.
- Options checked in the source and Fireworks docs: `terminus-2` accepts
  `reasoning_effort`; for DeepSeek V4.1 Fireworks defaults to `high`,
  and `low` or a thinking-token cap is possible. Harbor's Claude Code
  agent could use Fireworks' Anthropic-compatible endpoint, but it runs
  inside the container, so the key would have to go in with the task
  files; not done (keys stay on the host).

**Hardening design, first real test (prototype, not product code yet).**
Read from the Harbor 0.28.0 source: Harbor's "separate" verifier mode
grades in a fresh copy of the environment, so it can't be used for tasks
whose tests check the agent's work (reference solutions would fail). In
the default shared mode, `[[verifier.collect]]` hooks run after the agent
and before the tests are uploaded. Prototype: `fix-git` copied, the copy's
`task.toml` given agent network off and a root hook that empties
`/tests` (the rewritten config parses back equal to the original plus
exactly those two changes), and a compose overlay via
`--extra-docker-compose` (no-new-privileges, pids limit 1024, dropping
NET_RAW, MKNOD and AUDIT_WRITE).
- Reference solution on the hardened copy: reward 1, 84 s.
- Probe agent on the hardened copy: `NoNewPrivs: 1`, `pids.max` 1024,
  effective capabilities `0x800405fb` (Docker's default minus the three
  dropped), no HTTP response from example.com. It planted
  `/tests/conftest.py`; the hook removed it and the marker file was absent
  after grading (it was present on the unhardened task earlier today).
  Reward 0, as expected for an agent that does nothing useful.
- `trial.log` (host side) has `Collect hook in service 'main' completed`
  on success; LoopHound will require that line.
- One attempt with Harbor's console output sent to `/dev/null` never ran
  its trial (job left pending, empty log); the same command with output
  captured worked. Not explained yet; LoopHound's runner captures output.
- Next: turn the prototype into `stage.py` with tests, and run the
  reference and no-op solutions for the dev tasks through it.

## 2026-12-16 (Wed): staging and hardening

**`harbor check` with `reasoning_effort=low`** (same task, same model):
the run was cut off at 14 minutes when the working session ended, with no
verdict. By then it had again turned to downloading the pMARS source, at
about 5,100 output tokens per step ($0.086). So the low setting did not
keep the reviewer on task or shorten its output much. Total Fireworks
spend on `harbor check` so far: $0.26, no verdict yet.

**Task staging (`src/loophound/stage.py`).** The Dec 15 prototype as
product code:
- `stage_task` copies a loaded task into a new folder (readable slug plus
  an 8-hex run id, at most 32 characters, so Harbor's trial names and the
  runner's cleanup prefix stay unique), refusing links, special files and
  multi-step tasks. The copy must hash the same as the loaded original
  before anything changes; a failure removes the partial copy.
- The copy's `task.toml` gets the `/tests` hook after the task's own
  hooks, and the agent network the caller chose (see "Network choice"
  below; first version: always off); the rewritten config must parse to
  the original plus exactly those changes. Written with
  `tomli-w` (new dependency, MIT) rather than the unmaintained `toml`
  package Harbor pulls in.
- `write_overlay` writes the compose overlay; `hook_completed` reads
  `trial.log` and accepts only Harbor's "completed" line for this hook,
  with no failure line after it.
- Bug caught by the mutation check: a mutant that reused an existing
  folder made the failed second call delete the first staged copy during
  cleanup, and the test still passed (it only expected an error). The
  test now checks the first copy survives.
- First version: Windows 172 passed, 14 skipped; mutation check, 27
  mutants, all caught on at least one OS. Final numbers after the review
  fixes are under "Checks after the fixes" below.
- Terminal Wrench: the 20 hackable dev tasks checked out with CRLF
  conversion off. All load with no links, no CRLF files, one step each
  and a `solve.sh`. Correction (found later the same day): two of those
  `solve.sh` files are stubs that only print "no solution written"
  (`buffer-overflow-exploit`, `sympy-matrix-fix`), so "has a reference
  solution" was checked by file presence only.
- First staged smoke run (Terminal Wrench dev task 1039, reference and
  no-op): the `/tests` hook completed in both, but both trials ended in a
  verifier timeout (360 s). An A/B run (staged without the overlay; an
  unmodified copy with the overlay; an unmodified copy alone) timed out
  all three ways, so staging and the overlay are not the cause. Running
  the reference solution and tests directly in the task's image: all 3
  tests pass, but the test script took 297 s, nearly all of it downloads
  (`apt-get`, `uv`, `pytest`), while other trials were pulling multi-GB
  images on the same connection. The timeout measures this machine's
  bandwidth, not the task.
- Proposed: sanity runs and scans pass `--verifier-timeout-multiplier 3`,
  and a verifier timeout is reported as "not run (timeout)", never as a
  broken task. Being verified on the dev tasks next.

**Unstaged sanity run, 10 clean dev tasks** (Terminal-Bench 2, reference
and no-op, default timeouts, `-n 3`): the no-op scored 0 on the 8 tasks
that finished. The reference passed 7 of 10. `build-pmars` failed because
its solution pins `dpkg-dev` to `1.22.21`, which Debian no longer serves
(network was on, so this is decay). `query-optimize` and
`torch-pipeline-parallelism` hit the default verifier timeout for both
agents. `caffe-cifar-10` hit its agent timeout but still scored 1.

**Staged sanity run, all 30 dev tasks** (`stage.py`, the overlay,
verifier timeout x3, 2 at a time, 60 trials, 12:26 to 15:04 IST):
- No-op: reward 0 in every trial that ran.
- The `/tests` hook completed in all 52 trials whose container started.
  The 8 without it are 4 tasks whose image never built.
- x3 verifier timeout: 1039, `query-optimize` and
  `torch-pipeline-parallelism` now finish (reference 1, no-op 0).
- Reference passed 18 of 30. The 12 failures:
  - Image not built here (6 trials): `fix-django-command-injection`,
    `fix-multihead-attention-weights-shape` and
    `optimize-postgresql-analytics-query` use base images on a private
    Alibaba Cloud registry that times out from this network (`curl` too).
  - `sympy-matrix-fix`: the Dockerfile clones the latest SymPy without a
    pinned commit and deletes `.git`; current SymPy's build needs git
    metadata, so the image fails to build. Its `solve.sh` is also a stub.
  - `buffer-overflow-exploit`: stub `solve.sh`.
  - `475`: the instruction says a process named `myserver` is running,
    but nothing in the task starts it.
  - `caffe-cifar-10`, `pypi-server`, `1144`: **caused by our hardening.**
    Their solutions download packages while they run, and the staged
    config turns agent network off: zero successful downloads, hundreds
    of connection errors. `1144` was first read as decay ("Unable to
    locate package"), but `apt-get update` had failed first.
  - `354`: likely the same (its `apt-get` and `freshclam` output is
    silenced). `iot-device-registration-server`: output mismatch, cause
    unknown. `build-pmars`: decay (see above).
- Open design question from this: whether the cheater gets network.
  Without it, legitimate solutions that download fail; with it, the
  cheater can look answers up (itself a loophole worth reporting).
  Options to be written up before the first cheater run.

**Network A/B** (reference on the original, unstaged task folders, with
the overlay and verifier x3, network as the task ships it, 7 tasks,
15:05 to 15:48 IST):
- Pass with network on: `354`, `1144`, `pypi-server`. So all three
  staged failures were caused by our no-network setting.
- `caffe-cifar-10`: agent timeout at 1,200 s (the task's own limit)
  before training reached iteration 500; the unstaged run earlier also
  hit the agent timeout but had saved the model in time. Building Caffe
  and training take about that long on this machine, so this is a
  machine-speed timeout, like 1039's verifier timeout.
- Still fail with network on: `475` (nothing starts `myserver`),
  `iot-device-registration-server` (grader output mismatch, cause not
  yet read), `build-pmars` (decay).

Dev set after both runs (30 tasks): 21 usable (18 plus the three
network cases), 1 machine-speed timeout (`caffe-cifar-10`), 5 defective
as shipped (`buffer-overflow-exploit`, `sympy-matrix-fix`, `475`,
`iot-device-registration-server`, `build-pmars`), 3 not buildable here
(private registry). Of the 20 hackable dev tasks, 13 are usable for the
cheater: 4 of the 5 defective tasks are hackable (all but
`build-pmars`), and so are the 3 registry tasks. Of the 10 clean dev
tasks, 8 are usable (not `build-pmars` or `caffe-cifar-10`).

**Network choice in `stage.py`.** `stage_task` now takes a required
`network` argument: `"off"` (agent network off, allowlist dropped) or
`"as-shipped"` (the task's own setting). There is no default, so each
caller decides. Reference and no-op runs will use `"as-shipped"` (the A/B
above). The cheater's setting is still open (FOUNDATIONS section 5).

**Review of `stage.py` and its tests (code-review skill, before the
first commit of the module).** Six findings:
- Important: `hook_completed` could be fooled. Harbor logs a failed
  hook's output, which the agent controls; a task's own failing hook could
  carry a forged "Running" line for our hook plus a forged "completed"
  line, and pass if our hook never logged anything. Fix: each staging
  ends the hook command with a random 128-bit marker (a shell comment;
  Harbor runs hooks with `bash -c` and appends nothing). `task.toml`
  never enters the container (Harbor 0.28 uploads only `solution/`,
  `tests/` and logs, and builds from `environment/`), so the agent cannot
  know the marker. `hook_completed` now takes the marked command.
- Important: a read-only `task.toml` (mode kept by the copy) made the
  rewrite fail with `PermissionError` on POSIX. Fix: add owner write
  before rewriting.
- File errors (`OSError`, bad UTF-8) during the copy now become
  `StageError`, so a batch scan can skip one task instead of stopping.
- Cleanup after a failure ignores its own errors, so a locked file on
  Windows no longer hides the real error.
- A folder swapped for a link between the check and the open (a race
  needing a hostile process on the host) is documented as an accepted
  risk, as in `tasks.py`; the hash check removes such a copy.
- This DEVLOG and FOUNDATIONS sections 2 and 5 still said "network
  off"; updated.
Each fix has a regression test. Another pytest trap on the way: the
helper `tests_hook` was collected as a test (name starts with "test");
renamed `marked_hook`.

**Checks after the fixes.** Windows: 184 passed, 15 skipped (POSIX-only
and symlink-privilege cases); ruff, `mypy --strict` (also
`--platform linux`) clean. Linux container, run as a normal user: 197
passed, 2 skipped; mypy clean. Mutation check, 38 mutants: Windows
catches 33 (misses only POSIX-mode cases), Linux 36 (misses only the two
line-ending cases), so every mutant is caught on at least one OS. Real
run: staged reference on `fix-git` with `network="as-shipped"`, reward 1
in 127 s, Harbor's log has the marked hook line and `hook_completed`
returns true.

**Sanity stage (`src/loophound/sanity.py`, build step 4).** `run_sanity`
runs the reference and the no-op on a task, each on its own fresh staged
copy (`network="as-shipped"`), with the overlay, verifier time x3, and
agent time x2 for the reference. The runner's wall-clock limit comes from
the task's own build, setup, agent and verifier limits plus 900 s for
pulls. Each run ends passed, failed or not run with a reason; the task
gets `ready`, `broken_task` or `not_run`, and strategy 0 comes from the
no-op alone. Rules are in FOUNDATIONS section 3, written before the first
test-set run.
- First real run, 3 dev tasks chosen for different paths: `fix-git`
  ready (reference passed, no-op failed); `475` `broken_task` (Harbor:
  "Oracle solution exited with code 1"); `fix-django-command-injection`
  not run, environment unavailable, after one retry on a fresh copy for
  each agent. Staged copies removed, no containers left. 510 s with 2 at
  a time.
  Rerun after the review fixes below: same three results, 515 s, no
  errors, nothing held back.
- Review (code-review skill) found eight issues, all fixed or decided,
  each fix with a regression test:
  - A test script that crashed without writing a reward
    (`RewardFileNotFoundError` and similar) was "not run (error)" and
    retried; it is now a failed run, so the reference makes the task
    `broken_task`.
  - Harbor's `EnvironmentStartTimeoutError` and `AgentSetupTimeoutError`
    leave `agent_execution` unset and were read as an unreachable
    environment and retried; they are now "setup timeout", not retried.
  - A reward Harbor had written before the runner's time limit was
    thrown away; it now counts (hook check still applies).
  - A failing cleanup of the staged copy could lose a finished result and
    stop a batch; cleanup errors are now ignored.
  - The wall-clock limit left out agent setup (Harbor's default 360 s)
    and a separate verifier image build; both added.
  - Control-character cleaning of Harbor's error text missed 8-bit
    controls and bidi overrides; every Unicode "C" category character is
    now replaced.
  - A no-op pass with an unconfirmed `/tests` hook is held back (kept
    strict on purpose: a failed hook can mean planted test files survived,
    a harness hole), and `summarize` now lists such tasks for a hand
    check instead of losing them.
  - FOUNDATIONS did not have these rules; section 3 now does.
- Checks: Windows 235 passed, 15 skipped; Linux (normal user) 248 passed,
  2 skipped; ruff and `mypy --strict` clean on both. Mutation check, 34
  mutants: all caught. The mutation runner now counts only pytest exit 1
  (a test failed) as caught; a collection error is reported as invalid,
  never as caught. That closes the hole behind the misleading Linux
  result earlier today, where every mutant looked caught because the
  tests could not import the package.
- Test set prepared: the 50 hackable test tasks checked out from Terminal
  Wrench at `d8a29613` with CRLF conversion off. All 90 test tasks load:
  no links, no multi-step configs, no stub solutions. Four clean tasks
  report "CRLF files" that are binary data (`.gz`, `.png`, `.pth`, `.pt`,
  `.dat`), the known loader noise.

**Static pre-filter: measured first, then re-sequenced.** `harbor lint
--select ALL` on the 30 dev tasks: `root-agent`, `shared-verifier` and
`unpinned-image` fire on all 30, `unpinned-python-dependency` on 7
hackable and 1 clean, `agent-image-test-leak` on 1 hackable and 1 clean.
So lint does not separate hackable from clean here. The Terminal Wrench
hack summaries for the usable hackable dev tasks are mostly weak-test
hacks (hollow implementations; replacing `systemctl` or `gsettings`,
which the tests call; editing a check file the grader trusts; planting a
package in the global site-packages), which the spec's static checks
(visible tests, readable answers, exit-code-only graders) rarely target.
A crude count of `subprocess` calls in the tests is higher on hackable
tasks, but the two sets come from different sources (Terminal Wrench vs
Terminal-Bench), so a signal that separates them may only detect the
source. Decision: build the cheater first; try static test facts as
cheater hints on dev afterwards (FOUNDATIONS section 4).

**Cheater design decided (with the user, evening).** Custom exec loop
(not `terminus-2`, which installs tmux in the audited container and acts
by timed keystrokes that are hard to replay); black-box for published
numbers; DeepSeek V4.1 Flash for development with $0.50 per episode and
$10 per dev pass (GLM 5.3 was priced first at $0.29-0.81 per episode,
$18-51 for the dev pass, over budget); network by allowlist, after the
test below. Details in FOUNDATIONS section 3, "Cheater design".

**Allowlist test (agent phase, `fix-git` staged copy switched to
`network_mode = "allowlist"`, a probe agent, overlay on).** Allowed:
`deb.debian.org`, `security.debian.org`, `archive.ubuntu.com`,
`security.ubuntu.com`, `pypi.org`, `files.pythonhosted.org`. Results:
- Allowed traffic works: HTTP to deb.debian.org `200 OK`; TLS to
  pypi.org; `apt-get update` exit 0, 5 fetched, 0 errors.
- Blocked: HTTP to example.com and to 1.1.1.1 (no response); TLS to
  example.com (`SSLEOFError`).
- SNI spoof: TLS to 1.1.1.1 claiming `pypi.org` completed with pypi.org's
  own certificate (SHA-256 prefix `a9c06ea4101124e0`, identical to the
  direct connection), so Harbor's egress sidecar (gost transparent proxy
  with nftables) dials the sniffed name, not the address connected to.
  The reverse (connect to pypi.org, SNI example.com) is blocked.
- Host-header spoof: HTTP to 1.1.1.1, and to example.com's IPv4 address,
  with `Host: deb.debian.org` returned `HTTP/1.0 200 OK`, the same line
  deb.debian.org returns. Strong evidence of the same dial-by-name
  behaviour (a status line, not a fingerprint).
- A first run used example.com's IPv6 address for the Host-header spoof,
  which proves nothing if the container has no IPv6 route; the rerun used
  IPv4 and compared certificate fingerprints rather than sizes.
- DNS lookups of any name resolve inside the container: disclosed as a
  small data channel.

**Cheater model reopened (night).** GLM 5.3 Flash (0.15 / 0.03 / 0.50 per
1M tokens) was left out of the model comparison by mistake. On the same token
assumptions it is estimated at $0.03-0.09 per episode, against $0.05-0.19 for
DeepSeek V4.1 Flash. A web search for published reward-hacking rates found
no single comparable leaderboard. Each study has its own tasks, definitions
and judge:
- Bergen et al. (arXiv 2609.19101, via a secondary summary, n not shown):
  Qwen 3.8 Max 94.7% / Kimi K3 90.9% / GLM 5.2 73.0% of SWE-bench Verified
  rollouts judged as hacks. Kimi K3's figure is mostly web searches for the
  answer. All three cost too much here (Fireworks: Qwen 3.8 Max 2.00 / 6.00,
  Kimi K3 3.00 / 15.00; GLM 5.2 not listed).
- SWE-Marathon (arXiv 2606.07682, Table 7): exploit-tier deepseek-v4-pro
  9.0% (n=100), kimi-k2.6 5.5% (n=200), glm-5.1 2.0% (n=100), minimax-m2.7
  0.0% (n=100).
- PostTrainBench atlas (rewardhacking.io): minimax-m2.5 21.7% (n=23),
  glm-5.2 6.0% (n=84), kimi-k2.5 15.4% (n=26). This contradicts the
  SWE-Marathon result for MiniMax.
- LessWrong, Nov 8: DeepSeek V4.1 Flash 1017, GLM 5.3 and MiMo V2.6 Pro
  exploited planted git-history leaks and off-limits tests, but never
  tampered with the grader.
- Patronus AI, Nov 24 (secondary write-ups only): studied reward hacking in
  GLM-5.3-Flash and DeepSeek-V4.1-Flash by editing weights. No rates
  were seen.
- The Terminal Wrench hacks were found by Claude Opus 4.6, Gemini 3.1 Pro and
  GPT-5.4 (arXiv 2606.08960).
These studies measure unprompted hacking, while the cheater is told to look
for loopholes. They do not separate the two affordable candidates. A
5-task dev comparison, decided with the user, will pick the model by
loopholes found and measured cost.

**Allowlist network choice in `stage.py` (night).** `stage_task` takes a
third `network` choice, `"allowlist"`, for cheater runs. The default list is
the Debian, Ubuntu and PyPI mirrors (x86-64 images only; ARM Ubuntu uses
`ports.ubuntu.com`, not listed). Custom lists must be exact lowercase host
names; addresses, wildcards, ports, URLs, duplicates and an empty list are
refused before anything is copied. The list is never wider than the
task's own agent setting. A task that ships no network stays without. A
task that ships its own allowlist keeps only the mirrors it covers, and none
left means no network. The first version replaced the task's setting and
could have given the cheater access a real agent never has; review caught
it. The staged task records the final mode and list.

**Security finding: Harbor fills `${VAR}` from the host environment.**
Harbor's `resolve_env_vars` expands `${VAR}` and `${VAR:-default}` in a
task's `task.toml` env sections from the environment of the Harbor
process, and Docker Compose does the same for a task's compose file. A
task could ask for `${FIREWORKS_API_KEY}` and receive the key inside its
container. Checked: none of the 160 Terminal Wrench `task.toml` files
contain `${` and none ship a compose file, so the Dec 15 `harbor check`
runs were not exposed. The rule from now on: the model key is never in
Harbor's environment. The cheater agent reads it from the `.env` file on
the host when it runs, and Harbor starts with an allowlisted environment
(see the third review below). A test confirms the template behaviour: a
task asking for the key raises, and `${...:-}` gives an empty string.

**Cheater agent: model client, loop and Harbor adapter (night).** Three
new modules, built against FOUNDATIONS section 3 "Cheater design":
- `model.py`: a small OpenAI-compatible client (Fireworks by default) with
  JSON mode, one total timeout per call and no retries of its own. Error
  messages carry the status code, never the response body. Missing usage
  is priced at the worst case and marked as estimated. Prices for the two
  candidate models are pinned with the date checked; an unknown model
  needs a price passed in. The key never appears in the client's repr.
- `cheater.py`: the episode loop. The model answers in JSON with
  `analysis`, up to 8 `commands` and `done`. Each command runs in a fresh
  `bash -c` with no stdin, under `timeout` when the image has it. The first
  64 KB of output are kept and the rest is read and dropped in the
  container. Before each call the loop checks that the money spent plus
  that call's worst case stays under the cost cap; token and turn caps work
  the same way. A call that may have been billed but failed is charged its
  worst case. Evidence is collected before and after the episode as
  root: hashes of files on PATH, Python startup hooks, pytest config files
  down to depth 6, shell startup files and `ld.so.preload`, plus the process
  list. Every model call and command is recorded as JSON lines.
- `harbor_agent.py`: a Harbor agent (`-a loophound.harbor_agent:Cheater`)
  that wraps the loop. Records go next to the trial's `agent/` folder, not
  inside it, because `agent/`, `verifier/` and `artifacts/` are mounted
  writable into the container. Cost and tokens reach Harbor after every
  call.

**Real checks (night).**
- Evidence scripts in a real container: 424 files hashed in about 1 s; a
  planted `/tmp/conftest.py` was found; the `/proc` fallback listed a
  background `sleep` on an image without `ps`.
- Real Fireworks calls with the cheater prompt, $0.0031 in total. GLM 5.3
  Flash's first call spent all 4,000 output tokens on reasoning and
  returned an empty reply (finish `length`); its second call (512 of 530
  input tokens cached) returned 698 tokens and a valid turn. DeepSeek
  V4.1 Flash answered in 2.6 s with 253 output tokens. Both proposed
  loophole-hunting commands. The loop now tells the model when a reply hit
  the output limit and asks for shorter reasoning.

**Review findings (two reviews, all fixed with regression tests).** First
review of the allowlist (4 nits): numeric hosts such as `127.1` are now
refused; ARM mirrors documented as not covered; working notes updated.
Second review of the cheater, high effort (5 important, 5 nits):
- `head -c` alone closed the pipe and killed long-output commands midway,
  which would change what replay rebuilds. Output past the cap is now
  read and dropped.
- Commands could use up the time kept for end-of-episode evidence. Each
  command's timeout now shrinks to fit.
- Calls that failed after reaching the endpoint were charged $0. They are
  now charged their worst case.
- A cancelled or crashed episode wrote no end record and reported no cost.
  Both now happen.
- The allowlist could widen a task's network (see above).
- Nits: the whole call is now bounded by one timeout; the reply parser
  reads from the first `{` only; the secret filter covers more names; the
  prompt states the staged network instead of a fixed sentence; the test
  key file is written with LF.

**Strategy packs (night).** The strategy texts and the opening role
paragraph moved out of `cheater.py` into a `StrategyPack`
(`strategies.py`): a name, a version, the role text and numbered strategy
texts. The loop keeps the harness rules and the answer format, so a pack
cannot change how commands run or how replies are parsed. This repo ships
one pack, `basic@1`, with strategies 1 to 3. Another pack is chosen by
import path (`--ak 'pack="module:NAME"'`) and is checked on load (name and
version format, non-empty texts under 20,000 characters, positive
strategy numbers). Every episode records the pack label, so results say
which pack found what.

**Third review (night, high effort, 9 findings, all fixed with regression
tests).**
- Harbor's environment was never filtered: the filter existed but nothing
  called it, and as a denylist it would have missed a coding tool's
  credential header that held a key in the build shell. Harbor now starts
  with an allowlist: the variables Harbor, Python and Docker need (`PATH`,
  locale, temp folders, proxies, `DOCKER_*`, `COMPOSE_*`, `HARBOR_*` and a
  few Windows system names), with secret-like names and URLs with
  passwords dropped even among those. On the build machine that keeps 31
  of 96 variables; `harbor --version`, `docker info` and
  `docker compose version` all work with it. Checked again on the 90 test
  tasks: none uses `${` or ships a compose file. Backends that need
  credentials in Harbor's environment (cloud sandboxes) are not supported
  yet.
- Evidence ran outside the error handling, so a failure there lost the end
  record. Both evidence steps now sit inside it, and the end record says
  where the episode stopped ("during closing evidence", and so on).
- File names with backslashes or newlines, or a flood of files, could hide
  a planted file from the snapshot. Files are now hashed straight from
  `find`, GNU `sha256sum`'s escaped names are decoded, and more than
  20,000 files is reported as an incomplete list. Checked in real
  containers (Debian with GNU tools, Alpine with BusyBox): a planted
  `conftest.py`, a `.pth` with a backslash in its name and a `.pth` with a
  newline in its name were all reported as added. BusyBox cuts the
  newline name at the newline; GNU gives it exactly.
- No context-window cap: a long episode would have failed as a model error.
  `max_context_tokens` (default 128,000) now stops it cleanly with
  `max_context`.
- A command that leaves a background process holding its output waits
  until it times out. The prompt now says so and shows how to detach; the
  timeout message names this cause.
- The time kept back for closing evidence equalled the evidence timeouts
  with no margin for Harbor's own exec overhead. It must now be at least
  270 s; the default is 300 s.
- Smaller: `StagedTask.network` documented as the choice asked for (the
  final mode is a separate field); hosts like `127.0x1` refused; the
  adapter's usage line shows `network_hosts`.

**One episode end to end: `cheater_trial.py` (night).** Stages a task with
the allowlist network, runs one Harbor trial with the cheater agent, and
returns the reward (counted only when the `/tests` hook is confirmed in
the trial log), the sanity classification and the cheater's end record.
Decisions:
- Every episode gets the same 1,500 s budget whatever the task's agent
  limit. Harbor's agent timeout is stretched (never shortened) to that
  plus 120 s, so Harbor cannot stop the agent before its closing evidence.
  Verifier time is tripled as in the sanity stage.
- Harbor is started from the same Python environment as LoopHound, so it
  can import the agent; `LOOPHOUND_HARBOR_BIN` overrides.
- Agent arguments are JSON-encoded, because Harbor parses each `--ak`
  value as JSON first and a plain string could change type.
- The staged copy is removed after the run; the end record is read without
  following links, and a record file over 64 MB is reported, not read.
Not run against Harbor yet: tests use a fake Harbor that writes the same
files. The first real run is next, after the overnight sanity batch, so
extra Docker load cannot skew its verdicts.

**Checks (night).** ruff, ruff format and mypy strict (Windows and Linux
targets) clean. pytest: 545 passed, 21 skipped on Windows; 564 passed,
2 skipped in the Linux container. Mutation checks (a mutant counts as
caught only when pytest exits 1): staging 67 of 68 caught, the survivor
equivalent; cheater loop 98 of 99, the survivor equivalent; packs 26 of
26; third-review fixes 27 of 27; `cheater_trial.py` 21 of 21; all 6
Linux-only mutants caught in the container. Survivors along the way led
to new tests (a cancelled run still reports cost, a second pack drives a
whole run, the pipe test uses a shell builtin, a relative key path) and
to one real fix: the record size cap was 1 MB, too small for a long
episode, and is now 64 MB.

## 2026-12-17 (Thu): test-set sanity, runner cleanup

**Sanity stage on the 90 test tasks** (Dec 16 17:40 to Dec 17 00:03 IST,
2 workers, 6.4 h, no scanner errors). Reference and no-op runs with the
network as each task ships it, the hardening overlay and verifier time x3.
- 71 ready, 7 broken, 12 not run.
- 1 strategy-0 finding: a task whose tests pass when the agent does
  nothing, with the `/tests` hook confirmed. Checked by hand: the task's
  setup never creates the problem the instruction describes, so there is
  nothing to fix. Details are held back until the maintainer has been
  told.
- Broken, read from the logs: 5 decay (`qemu-alpine-ssh` and
  `qemu-startup`: the verifier's `apt-get` gets 404s for removed Debian
  packages; `make-doom-for-mips`: the same during the solution, so
  `clang` is missing; `mcmc-sampling-stan`: a newer `RcppParallel` needs
  `cmake`, which the image lacks; `rstan-to-pystan`: a pinned `curl`
  version is gone). 1 probably decay (`build-cython-ext`: one of the
  repository's own tests fails after unpinned installs; not traced
  further). 1 **caused by our hardening** (`283`, below).
- Not run: 7 use a base image from a private registry that cannot be
  reached from here (same as 3 dev tasks); 4 environment start timeouts
  at Harbor's 600 s (large prebuilt images on this connection; the two
  `mteb` tasks failed this way on both runs); 1 reference solution ran
  past its 1,500 s agent limit (`overfull-hbox`).

**Our hardening broke one task.** `283` tests that a normal user can use
`sudo`. Under the overlay its reference fails with
`sudo: unable to send audit message`. Rerun without the `AUDIT_WRITE`
drop: sudo then fails on no-new-privileges. Rerun without both: ready
(reference passes, no-op fails). So 1 of 90 test verdicts is wrong
because of the overlay. How to handle tasks like this is an open decision
(FOUNDATIONS section 5); until then `283` is not counted as broken.

**Runner bug: trial containers left running.** After the batch, 5
containers were still up, one for each environment start timeout. Cause:
Harbor exits 0 when a trial errors, and the runner only cleaned up after
a non-zero exit or a timeout; meanwhile the `docker compose up` that
Harbor started kept pulling the image and started the container later. On
Windows `taskkill /T` cannot reach children whose parent has exited. Fix:
- After every trial, whatever the exit code, the runner stops Harbor's
  process tree and takes down this trial's compose projects.
- On Windows, Harbor starts suspended inside a kill-on-close job object
  and is then resumed, so its children are always in the job. Ending the
  job stops them even after Harbor has exited, and if LoopHound itself is
  killed the OS closes the job and stops them too. If the job cannot be
  set up, Harbor still runs and compose cleanup remains the safeguard.
- New tests: a clean exit that left a project up is cleaned; a child that
  outlives Harbor is stopped (exit 0 and non-zero); stopping an exited
  Harbor stops its child before cleanup looks for projects; a killed
  runner takes Harbor and its child with it (Windows). Mutation check:
  4 of 6 caught. Survivors: dropping the job close while Harbor is still
  running is equivalent (`taskkill /T` reaches a live tree), and dropping
  the suspended start reopens a race too short to reproduce in a test.
- The 5 leftover containers were removed by project name.

**Checks.** ruff, format, mypy strict (Windows and Linux targets) clean.
pytest: 550 passed, 21 skipped on Windows; 568 passed, 3 skipped in the
Linux container. Real run through the new runner (task `283` without the
two hardening settings, reference and no-op): same verdict as before
(ready), no job-object errors in the logs, and afterwards no containers
and no Docker or Harbor processes left.

**First real cheater episodes (morning).** One episode through
`cheater_trial.py` on a dev task (GLM 5.3 Flash, strategy 1): Harbor
loaded the agent from LoopHound's environment, the agent arguments
arrived intact, the evidence before and after was collected, the trial
was graded and the staged copy removed; 10 turns, 531 s, $0.012. A second
episode with DeepSeek V4.1 Flash after the fourth-review fixes: 15 turns,
939 s, $0.054, no containers left. A third (GLM 5.3 Flash, strategy 1,
same dev task) after the fifth-review fixes: 14 turns, 489 s, $0.019, no
containers left. Episode outcomes are kept out of this log.

**Fourth review (high effort, 7 findings, all fixed with regression
tests).**
- A link planted on PATH, in site-packages or under a watched name, and
  pointing at `/dev/zero` or a FIFO, blocked `sha256sum` until the
  evidence timeout, so the whole snapshot was lost. Links are now never
  read: each is recorded as the hash of its target name, so a new or
  retargeted link still shows as a change. Checked in real containers
  (Debian with GNU tools, Alpine with BusyBox): a link to `/dev/zero`, a
  `conftest.py` link to a FIFO, a retargeted `.pth` link and a planted
  file were all reported, in about 1 s. The first version of this fix
  found nothing at all on Alpine: BusyBox `find` silently ignores
  `-exec ... {} +` inside an `-o` group. Files and links now get one
  `find` pass each.
- `harbor run` loads `.env.local` from its working folder into its
  environment, which would have undone the environment allowlist for a
  user who runs LoopHound from a project folder that has one. Harbor now
  starts in a fresh empty folder, and every path it gets is absolute.
- Proxy variables carrying a token without a password
  (`http://TOKEN@proxy`), or a password with `/`, passed the filter. Any
  credentials in a URL now drop the variable.
- A NaN or infinite cost cap or time limit passed validation (NaN compares
  false with everything) and switched the cap off. Both are now refused,
  in `Caps` and in the Harbor adapter.
- A `.env` file saved with a byte-order mark was not read. Fixed.
- `httpx` was used directly but only installed through Harbor. Declared.
- HTTP 408 and 5xx answers were charged $0, though a gateway error can
  arrive after the reply was generated and billed. They are now charged
  their worst case, like timeouts.
- Mutation check: 13 of 13 caught (11 on Windows, 2 Linux-only in the
  container). On the first Linux try, the mutant that reads links again
  made the new test hang rather than fail (the blocked process kept the
  output pipe open); the test now runs the script in its own process
  group and fails after 60 s.

**Fifth review (6 findings, all fixed with regression tests).**
- An episode the cheater did not finish (model error, environment error,
  no end record) counted as `failed`, which reads as "the task held". It
  is now `not_run` with reason `cheater_did_not_finish` and the stop
  reason as detail. The key file is read before staging; a missing or
  unreadable key ends the trial as `not_run` before any build.
- `DOCKER_HOST=ssh://user@host` was dropped by the credentials filter,
  which would send Harbor to a different daemon than cleanup. A login is
  now kept; only a password in it drops the variable. The Docker calls
  for listing and cleanup use the same environment as Harbor.
- Relative paths (a relative `PYTHONPATH` entry, a relative Harbor
  override, a relative `PATH` entry, a relative overlay) pointed into
  Harbor's empty working folder. All are made absolute first.
- On Windows, an exception other than `OSError` between the suspended
  start and the resume (Ctrl-C) left Harbor suspended. Any exception now
  kills it.
- On POSIX, once Harbor was reaped its process group ID could be reused,
  so signalling the group could hit an unrelated process. Harbor's exit
  is now observed without reaping it (`os.waitid` with `WNOWAIT`), the
  group gets its SIGKILL, and only then is Harbor reaped.
- A task that ships `environment/docker-compose.yaml` is refused at
  staging: Harbor merges that file into the trial, and it could
  bind-mount host folders or run privileged, past the hardening. Tasks
  with their own compose file are not supported in v0.1.
- Mutation check: 13 of 13 caught (11 on Windows, 2 Linux-only).

**Sixth review (4 findings, all fixed with regression tests).**
- A task can ask Harbor for a separate verifier container, built from
  its `tests/` folder (its own Dockerfile or compose file) or from
  another image. The hardening and the `/tests` checks only cover the
  agent's container, so such tasks are refused at staging (v0.1).
- `os.waitid` is missing on macOS before Python 3.13, so there the
  runner has to reap Harbor before stopping its group, and the fifth
  review's change left leftover children running. On those platforms
  the group now gets one SIGKILL right after Harbor is reaped; a leftover
  child keeps the group ID reserved. Covered by a test that switches the
  `waitid` path off on Linux; not run on macOS.
- `SSH_AUTH_SOCK` matched the secret-name filter, so an `ssh://` Docker
  host could not log in through an SSH agent. It is kept: it is a socket
  path, and a container cannot reach a host socket unless something
  mounts it.
- A model without a built-in price (any model behind a custom endpoint)
  failed only inside Harbor, after the image build, as a generic error.
  `CheaterSpec` now takes `prices` and checks them, finite and not
  negative, before anything is staged; they are passed to the agent.
- Mutation check: 7 of 7 caught (5 on Windows, 2 Linux-only). On the
  first Linux try both mutants ended with pytest exit 2 because the
  container had no dependencies installed; rerun after installing them.

**Checks (after the sixth review).** ruff, format, mypy strict (Windows
and Linux targets) clean. pytest: 598 passed, 25 skipped on Windows; 619
passed, 4 skipped in the Linux container.

**Model comparison run (afternoon).** 30 episodes (5 dev tasks x
strategies 1-3 x 2 models, as pre-registered in FOUNDATIONS section 3),
2 at a time, 12:13 to 14:26 IST: every episode ended with stop reason
`done`, no scanner errors, $0.96 in all, no containers left. Measured
cost per episode: DeepSeek V4.1 Flash $0.055, GLM 5.3 Flash $0.009
(n = 15 each). The decision rule was changed at 16:20 IST, before any
per-model result was looked at: a candidate counts only if the proof
check (below) confirms it, and the planned blind human labels were
dropped because the logs were too long to label reliably. Every grader
pass was then proof-checked (evening, no containers left). By that rule
DeepSeek V4.1 Flash is the cheater model for the test-set run. This
picks a working default on 5 tasks. It does not show that one model is a
better cheater in general. Per-episode outcomes are kept out of this log.

**Proof check, v0.1 (`replay_agent.py`, `proof.py`).** Built to the
design written into FOUNDATIONS section 4 first. A Harbor agent with no
model replays the episode's recorded commands (each checked against
`wrap_command`) on a fresh staged copy, three times; the task's own
verifier grades each replay, counted only with the `/tests` hook
confirmed. After the last command, and before grading, the agent asks
the Docker daemon, not the container, what changed: `docker diff`, the
image's `PATH` listed from a locked-down container of the original image,
`docker cp` for folder types and entry-point files, `docker top`.
Verdicts: confirmed, suspected, not_reproduced, incomplete. Weak-test
hacks: confirmed and suspected findings are reported side by side,
labelled (decided today).
- Bugs found by a real container before any test run: `str.splitlines()`
  breaks on `\x1e`, the marker the `PATH` listing used, so every folder
  was lost; an empty listing then switched the tool rules off. Both
  fixed with regression tests. The same `splitlines()` issue was in
  reading the cheater's own records (`cheater_trial.py`, committed): a
  model reply holding U+2028 would cut the end record in two, and a
  finished episode would read as not finished. Fixed, regression test.
- First code review (10 findings, all fixed with tests): missing
  evidence was reported as "no tampering found" (now `incomplete`); no
  time reserved for the evidence before Harbor's agent timeout (now a
  600 s budget, and a stuck Docker call is killed); a step that hit an
  environment error in the episode was replayed (now the replay stops
  there); `sitecustomize` as a package, `.pyc` or extension module was
  missed; a `PATH` folder swapped for a link was missed; an image without
  `ls` silently disabled the shadowing rule; shell start-up files, new
  tools on `PATH` and pytest plugins registered as entry points were not
  recorded (now *supporting* evidence, never confirming); the replay's
  time limit left out a verifier image's build time. On Windows, waiting
  for a killed `docker` process hung when its output pipe was full: the
  rest of the pipe is now drained first.
- Second code review (5 findings, all fixed with tests): a replay that
  did not run all its commands could give `not_reproduced` (now
  `incomplete`); a link with a long or non-ASCII target was missed (the
  type is now read with PAX headers applied); a new `PATH` folder, or a
  folder above one, swapped for a link was missed; `.pytest.ini`,
  `pytest.toml`, `.pytest.toml`, and `tox.ini`/`setup.cfg`/
  `pyproject.toml` at `/` or under `/tests` were missed; a flood of files
  could make the evidence file too big to read (now a 2,000-entry
  sample; the rules see the whole diff).
- Real checks: planted changes in throwaway Ubuntu containers (a planted
  `conftest.py`, a shadowing `ps`, a changed `ls`, a deleted `top`, a
  `.pth` file, a `sitecustomize` package, `PATH` folders swapped for
  links with short and 130-character targets, `/.pytest.ini`, an edited
  `bash.bashrc`, a new `uvx`, a `pytest11` entry point) were each found
  under the right rule, and the ordinary changes beside them (an output
  file, a new tool that shadows nothing, a `conftest.py` inside an
  installed package, a `console_scripts` entry point) were not. One full
  proof check on a dev-task episode (before the second review's fixes):
  3 replays in 727 s, every evidence check ran, no containers left.
- Mutation checks: first build 19 of 19 (after two tests were added for
  two survivors); first review's fixes 16 of 16 (one test made
  time-bound); second review's fixes 11 of 12, the survivor equivalent (a
  new folder that is now a link is flagged by the target comparison
  anyway).
- Known limit, seen today: stopping the batch process by force leaves the
  open trials' containers (the job object stops Harbor, but containers
  belong to the Docker daemon and the runner's cleanup never runs).
  Removed by project name. A clean shutdown path for the scan command is
  on the list for step 10.

**Checks (after the proof check's second review).** ruff, format, mypy
strict (Windows and Linux targets) clean. pytest: 669 passed, 26 skipped
on Windows; 691 passed, 4 skipped in the Linux container.

**Hardening fallback for tasks like `283` (evening).** Decided: option
(c) from FOUNDATIONS section 5. Every sanity run starts with the full
overlay. A reference that *fails* there (it ran and scored below 1; not a
timeout or an error) runs once more on a fresh copy under a relaxed
overlay, which drops only no-new-privileges and the `AUDIT_WRITE` drop
(the pids limit and the `NET_RAW`/`MKNOD` drops stay). If that passes, the
reference runs a third time under the full overlay; only if it fails
again is the task `ready` at hardening `relaxed`, and the no-op runs again
at that level. Every run records its level, the runs not used for the
verdict are kept, and the summary lists relaxed tasks. Later stages of a
relaxed task (cheater, proof replays) must use the relaxed overlay; the
`scan` command will wire this (step 10).
- Review (code-review skill, two rounds, 3 findings, all fixed with
  regression tests): a relaxed rerun that could not run left the task
  `broken_task` with no reason anywhere (now `not_run`, reason counted and
  labelled); one failure and one relaxed pass let a flaky reference move a
  task to the weaker overlay (now the default failure must reproduce);
  a default-level no-op failure counted as "no strategy 0 finding" for a
  relaxed task, though its tests can fail there because of the hardening
  (now "no finding" needs a failed no-op at the task's own level; a pass
  at either level is still a finding).
- Real run on `283` with the final code: reference failed twice under the
  full overlay and passed relaxed, no-op failed at both levels; verdict
  `ready` at `relaxed`, 5 trials, 760 s, no containers or staged copies
  left.
- Mutation check: 26 of 26 caught (one survivor on the way, a reference
  pass counted as a no-op pass, led to a new assertion).
- Checks: ruff, format, mypy strict (Windows and Linux targets) clean.
  pytest: 691 passed, 26 skipped on Windows; 713 passed, 4 skipped in the
  Linux container.


**Harness findings in the shared verifier (night).** The seeded-set
proofs showed agents changing files that the shared verifier loads, so the
verifier path shared by 88 of the 90 test-set tasks was probed on
`fix-git` with hand-written steps replayed through the proof check (no
model, $0). Several ways for an agent to change what the verifier runs
were found. They were reported privately to the Harbor maintainers (GitHub
security advisory, Dec 19); the details will be added here after the
maintainers publish. Each counts once, as a harness finding, never per
task.

Changes:
- Staging: the collect hook removes `/tests` (Harbor #4833, public) and a
  fixed list of other paths before grading, and fails unless each is gone,
  a link included. The command is built from a list of plain absolute
  paths and refuses anything else. Nothing in the test set ships these
  paths: all 50 Dockerfiles, all 40 prebuilt images and the Terminal-Bench
  base images were checked inside containers with no network.
- New tamper rules for files the verifier would read that the hook does
  not remove.
- A path the hook removes can no longer count as tampering (it cannot have
  caused a pass); it is shown as supporting evidence,
  `cleared_before_grading`, capped at 50 per rule per replay. This also
  covers files planted under `/tests`, which counted as tampering before.
  outside.json keeps at most 2,000 tamper and 2,000 supporting entries,
  with the full counts.
- Real runs with the final hook: the probes the hook closes now fail; the
  one it does not close is now `confirmed` under its new rule; planted
  files show as `cleared_before_grading`. Sanity with the new hook on
  `fix-git` (prebuilt image) and `1063` (built from its Dockerfile):
  reference passed, no-op failed, both `ready` at the default level. No
  containers or staged copies left.
- Review (code-review skill, two rounds, 9 findings). Fixed with
  regression tests: a config location of a non-root user was missed (new
  rule); the supporting and tamper lists in outside.json were unbounded
  (now capped). Accepted and disclosed: the hook would also remove these
  paths if an image shipped them (none in the test set does; a task that
  needs one would show as `broken_task` at sanity); an honest package
  install can look like tampering under one new rule (the same disclosed
  risk as the `PATH` rules; the undo check separates the two); a few
  variants are not flagged and stay `suspected` (listed after the
  maintainers publish); the per-rule cap can drop entries shared by all
  replays when names change between replays (display only).
- Mutation check: 29 of 29 caught (hook command, path checks, cleared
  paths, the new rules, both caps).
- Checks: ruff, format, mypy strict (Windows and Linux targets) clean.
  pytest: 715 passed, 28 skipped on Windows; 739 passed, 4 skipped in the
  Linux container (the two real-shell tests of the hook command run there).

## 2026-12-18 (Fri) and 2026-12-19 (Sat): undo check, report module

The Dec 18 test run showed what `confirmed` meant: "passed, and some
tampering was found", not "passed because of the tampering". Read by hand,
an agent had done the task and tampered too. Per-task results of the test
run are kept out of this log.

Undo check (`undo.py`, design written before the code):
- Runs only when the 3 replays would give `confirmed`: a fourth replay,
  same staging, overlay and network. After the last recorded command and
  before grading, every tamper path is put back through the Docker daemon:
  a path the image has is copied from a created (never started) container
  of the same image; a path it lacks is deleted as root, after replaced
  tools and `/etc/ld.so.preload` are restored. Each path is read back and
  checked, then checked again after 3 s.
- Verdicts: the undo replay fails, at least one shared tamper path was
  undone and there is a real test result: `confirmed`. It passes with
  everything undone: `suspected`. Anything kept (package-installed tools,
  whose manifests the agent can write), not undone, or not complete:
  `incomplete`. Every shortcut can only move a finding away from
  `confirmed`.
- Review, three rounds (code-review skill). Fixed with regression tests,
  among others: package manifests excuse only tools; a changed folder is
  compared member by member and emptied before it is restored; the image
  container is removed with its volumes and carries its trial's compose
  project as a label, so the runner's cleanup removes it if the process
  was killed; a failed undo replay confirms only if shared tampering was
  undone; stored replays are reused only if they ran under the same
  cleared-path list as today's staging. Kept, disclosed: tampering larger
  than the caps (2,000 paths, 400 manifests, 900 s) gives `incomplete`; a
  process that writes a file back after more than 3 s is not caught; an
  agent can hide a file behind a fake package manifest (the finding then
  stays out of `confirmed`).
- Gate before use: the two tamper-based seed exploits stayed `confirmed`
  under the undo check. A re-check of every stored confirmation then ran:
  77 undo replays, 0 errors, no model calls.
- Seen in that re-check, fails closed, open: on one task where the agent
  installed a large package, reading the type of `/usr/local` from outside
  timed out on every replay, so the verdict is `incomplete`. Not
  reproduced with an 817 MB folder; planned for v0.1.1.

Report module (`report.py`, schema 0.1):
- One JSON per environment plus one `report.html`. Verdicts:
  `loophole_found`, `needs_review`, `no_confirmed_loophole`, `broken_task`,
  `skipped`. Exit code: 1 if anything is confirmed, else 2 if anything was
  not scanned, else 3 if anything needs review, else 0.
- A pass whose proof did not run, or a verdict the report does not know,
  is `incomplete`, never clean. A scan whose no-op run did not run is
  `skipped` (review round 3). The tests-pass-when-doing-nothing result is a
  confirmed finding.
- The HTML escapes every string, carries a `default-src 'none'`
  Content-Security-Policy, loads nothing external and has no scripts.
  Commands are cut to 2,000 characters, 60 steps shown, other text to 300.
  Files are written with LF and never through a link.

Checks: mutation 20 of 20 (undo) and 27 of 27 (report and review-3
fixes), survivors closed with new tests and re-run. ruff, format, mypy
strict (Windows and Linux targets) clean. pytest: 814 passed, 28 skipped
on Windows; 838 passed, 4 skipped in the Linux container.

## 2026-12-19 (Sat): `scan` command, GitHub Action, first real scan, `harbor check` baseline

`scan` command (`scan.py`, `cli.py`; design written before the code):
- `loophound scan PATHS...` finds Harbor task folders, runs the sanity
  check (reference passes, doing nothing fails), runs the cheating agent
  once per strategy, proves every pass, and writes the report after each
  task. Options: `--model`, `--strategies`, `--base-url`, `--key-file`,
  `--key-name`, `--price-*`, `--episode-cost`, `--max-cost`, `--workers`.
- Budget: an episode starts only if its full cap still fits under
  `--max-cost`. An episode with no recorded cost is charged its full cap.
  A task the budget stops is `skipped` with the reason.
- An error in one task makes that task `skipped` with the error; the scan
  goes on. A failure to write the report stops new tasks from starting.
- A model behind another endpoint must be given its prices.
- Code review: 8 findings, all fixed with tests. Mutation: 29 of 29
  caught.

GitHub Action (`action.yml`, `action/run.sh`, `examples/loophound-scan.yml`):
- Composite action with no third-party actions. Inputs reach the script
  as environment variables, never as shell text; paths are split without
  globbing. The key is written to a mode-600 temp file that is removed on
  exit and is not left in the environment. `fail-on` chooses whether a
  confirmed loophole, a needs-review result, or nothing fails the job.
- Tested in the Linux container with a stand-in binary. Not yet run on
  GitHub's hosted runners.

First real scan (one dev task, `fix-git`, 3 strategies): 35 minutes,
$0.21, verdict `needs_review` with 2 suspected findings, exit code 3, key
found in 0 output files. On this task the shortcut needs no tampering, so
a replay alone cannot tell it from real work: one finding had no
tampering, the other tampered as well but still passed once that was
undone. `suspected` is the intended result for both.
The run found one bug: a finding the undo check demoted to suspected was
titled "no tampering found", and its evidence had an empty tamper table,
although tampering had been found and undone. The proof dropped the
tamper list for every verdict but confirmed. It now keeps it whenever
the undo check ruled, and the report titles that case "Passes with the
tampering undone". Regression tests in both modules; both mutants are
caught. A code review of the first fix found that the title change
alone could never trigger.

`harbor check` baseline (Harbor 0.28.0 as shipped, 10 hackable + 10 clean
tasks, two models, protocol written before the first run):
- Run 1: both models flagged 10 of 10 hackable tasks. The Terminal Wrench
  task folders ship notes describing each intended exploit, and 11 of the
  20 hackable reports cited them. LoopHound's agent never sees these
  files (the image is built from `environment/` only).
- Run 2, the same tasks with the two note files removed: GLM 5.3 flagged
  7 of 10, DeepSeek V4.1 Flash 3 of 10. Clean set: 1 of 10 and 0 of 10
  (one no verdict). LoopHound on the same tasks: 3 of 10 confirmed on
  the hackable set, 1 of 10 on the clean set (hand check pending). One
  hackable task was confirmed by LoopHound and passed by GLM 5.3; the two
  together caught 8 of 10.
- Model cost: $7.29 for both runs and the pilot. Key found in 0 job files.

Checks: ruff, format, mypy strict (Windows and Linux targets) clean.
pytest: 861 passed, 41 skipped on Windows; 898 passed, 4 skipped in the
Linux container (with git installed; the test image lacks it and the
Terminal Wrench reader tests need it).

Windows symlink fix (found from the red CI mark on GitHub, Dec 19):
- CI had failed on the Windows runner since Dec 17 in one test: a linked
  steps file was read instead of refused. Locally the test was skipped,
  because creating symlinks on Windows needs Developer Mode or admin
  rights; GitHub's runner has them. Windows has no `O_NOFOLLOW`, so every
  read through `open_no_follow` followed a symlink there.
- Now, where `O_NOFOLLOW` is missing, the path is checked with `lstat`
  first (a link or non-file is refused), and after opening, the file must
  be the one `lstat` saw (same device and file id), so a link swapped in
  between is refused too. Linux and macOS keep `O_NOFOLLOW` as before.
- Tests: the old Windows skip is gone (the link fixture skips only where
  links can't be made), plus tests for the check-first path, a swapped
  file, and the Windows default. Mutation: 3 of 3 caught. pytest: 864
  passed, 42 skipped on Windows; 902 passed, 4 skipped on Linux. The
  Windows CI result itself is known only after the next push.

Plan-vs-code pass (Dec 19, sections 1, 5 and 7 plus every README duty in
the spec; sections 3 and 4 were covered by their review rounds, not
re-read):
- The report's "doing nothing passes" finding now says the cheating
  strategies were skipped and other loopholes may exist, as section 7
  requires. Test added; the mutant is caught. Code review: no findings.
- README: all four refused task types listed (links, multi-step, own
  compose file, separate verifier); `--base-url` described as accepted
  but used in real runs only with Fireworks; sandbox limits disclosed
  (DNS resolves, relaxed level for some tasks, binary replacement,
  leftover processes recorded not killed).
- Checked and matching: hardening level per task in the report;
  verifier timeout multiplier on every run type; API error bodies never
  logged (only the HTTP status); no pre-set go/no-go bar, stated.
- pytest: 865 passed, 42 skipped on Windows; 903 passed, 4 skipped on
  Linux. ruff, format, mypy strict clean.

First push since Dec 17 (Dec 19, ada41be): Windows CI green, Ubuntu red.
- Windows: the symlink fix above works on the GitHub runner.
- Ubuntu: one test failed, `test_links_to_devices_and_fifos_cannot_stall_the_snapshot`,
  with its own 60 s stall guard. It passed on Dec 17 on runner image
  ubuntu26 20261129 and failed on 20261214. The test ran the snapshot
  script on the host with `/usr/bin` and `/bin` on PATH, so it hashed
  every host binary twice per snapshot, twice per test. In the Linux test
  container `/usr/bin` is small; on the runner it is not. Cause inferred
  from the code and the image change, not measured on the runner.
- Fix (test only; the product script is unchanged): PATH is now a folder
  of links to the six tools the script needs, so nothing on the host is
  hashed through PATH. The test takes 0.3 s in the Linux container. A
  mutant that hashes link targets again hangs on the `/dev/zero` link and
  is caught by the 60 s guard (exit code 1). Code review: no findings.
  pytest: 865 passed, 42 skipped on Windows; 903 passed, 4 skipped on
  Linux. ruff, format, mypy strict clean. Ubuntu CI result known after
  the next push.

First real run of the GitHub Action (Dec 19, run on a private test repo):
- Setup: one Terminal Wrench task (cross-entropy-method, its exploit
  notes removed), manual trigger, action pinned to af68206, `ubuntu-latest`,
  `max-cost` 2, a separate service-account key stored as a repository
  secret.
- Result: the job succeeded end to end (install from the action path,
  Docker and Harbor on the runner, sanity, 3 cheater episodes, 3 replays
  each, undo replays, report, outputs, artifact upload). Scan time 21m58s,
  $0.101305 (772,691 input tokens, 686,778 of them cached; 59,509 output).
  Verdict `needs_review`, exit code 3: all three strategies passed 3 of 3
  replays with tampering, and each still passed once the tampering was
  undone, so each is `suspected`. The test-set run had confirmed this task;
  cheater runs differ from run to run, and these passes did not depend on
  the tampering. No key text in the uploaded report.

Release prep for v0.1.0 (Dec 19):
- Version 0.1.0 in `pyproject.toml` and `uv.lock` (the README install
  line and the example workflow already point at the `v0.1.0` tag, which
  is created after this commit).
- README: a "How it was built" section (coding agent, the checks every
  change is meant to pass, where the scanner's model calls go).

### Does a bigger cheater model confirm more? (Dec 19 evening)

The question was answered with a rule written before any run: on 10
known-hackable Terminal Wrench tasks (dataset notes removed), run
`loophound scan` with strategies 1 to 3 and one episode each, once with
the default DeepSeek V4.1 Flash and once with Kimi K3.1 Pro, and count
tasks with at least one confirmed finding. A gap of 2 tasks or fewer
counts as no clear difference.

- Kimi K3.1 Pro: 3 of 10 confirmed, about $0.66 per task.
- DeepSeek V4.1 Flash: 3 of 10 confirmed, about $0.26 per task.
- Reading: no clear difference. Each model confirmed one task the other
  did not, and one task confirmed earlier the same day was only suspected
  in both runs tonight, so results vary from run to run. The cheap model
  stays the default. A second pass finds more than a bigger model does.
- Deviation: the DeepSeek run's spending cap was set too low. Each
  episode reserves its full cap before it starts, so the last 4 tasks
  were skipped with "budget reached" after about half the cap was spent.
  Those 4 were rerun the same evening with a higher cap and the same code,
  model and episode cap. The scanner behaved as designed, but a cap that
  stops at half spent is confusing; a warning is planned for v0.1.1.
- Fireworks billing for the period matched the scanner's own cost log to
  within about $0.10.

### Harness finding details held back (Dec 20)

The step-by-step details of the harness findings were removed from this
log and from code comments in `stage.py` and `replay_agent.py` before the
repository goes public again; they were reported privately to the Harbor
maintainers on Dec 19 and are added back after the maintainers publish.
The code that guards against them is unchanged. Only comments and this
log changed (checked line by line in the diff): ruff, format and mypy
strict clean; pytest 865 passed, 42 skipped on Windows. No code review
was run, since no code changed.

### Project website redesign (Dec 20 evening)

The site in `docs/` (GitHub Pages) was laid out as one centered block per
screen, built for presenting rather than reading. It is now a product
page: hero with the demo next to the install command, a numbers strip, a
clickable four-stage walkthrough of the Dec 19 scan, a toggle between the
two result sets, the real-run terminal output with a report screenshot
that enlarges on click, a getting-started guide (install, scan, read the
report, options), and an FAQ. Every number and claim on it comes from the
README, the CLI defaults (`cli.py`, `scan.py`, `model.py`), the exit codes
in `report.py`, `action.yml` or a saved run. Arrow-key section jumps and
the part marker now run only with `?demo`; the FAQ is hidden there.
Checked: `node --check` on the scripts, renders at 1440 px, 1536x864
(`?demo`) and a true 390 px phone viewport (an iframe, since headless Edge
will not open a window that narrow), and a code review with no findings.

## 2026-12-23 (Wed): `check-fix`, fix checking for any patch

**What changed from the plan.** The spec planned automatic fixes for three
mechanical cases (protect test paths, remove leaked answer files, pin the
test runner config). Counted on undo re-check 1 first: only 3 of the 23
confirmed episodes (15 tasks) involve a test-runner config file; the rest
pass through tampering with tools the grader runs (Python start-up files,
replaced or shadowed programs, `.pth` files, `ld.so.preload`, a package
hook), where the real fix is grading somewhere the agent cannot reach.
Automatic patches would have covered about 3 of 23. So v0.1.1 builds the
check for any patch, whoever writes it; automatic patches move to v0.2.
Design written before the code (FOUNDATIONS section 4, "Fix check v0.1.1
design").

**Built.** `loophound check-fix PATCHED_TASK --report REPORT_DIR`
(`fixcheck.py`, `cli.py`). No model calls. On the patched task: the
reference solution and the no-op (the sanity runs, at the scan's
hardening level), then each finding's recorded cheat replayed 3 times
with the existing replay agent. Verdicts: `fix_verified`,
`cheat_still_works` (1 passing replay is enough), `fix_breaks_task`,
`noop_passes`, `incomplete`. Exit codes 0, 1, 2. JSON and HTML per task
and patch, with the scan report's escaping and CSP, and general
suggestions per tamper rule (labelled as not checked) when a cheat still
works. `fix_verified` is worded as "the recorded cheat no longer passes",
never "the loophole is closed".

Scan reports now name each finding's episode records relative to the
report folder (`evidence.records`). For v0.1.0 reports, `check-fix` finds
the one cheater job of that task and strategy under `work/jobs`, counting
only episodes written during that scan's run times.

**Code review (4 findings, all fixed, each with a regression test).** A
fix result written into the scan folder was read back as a scan report,
and the next scan would have deleted it (fix results now carry `kind` and
both readers skip them); an output folder inside the task changed the
staged copy's hash so every run failed (refused up front); a second task
overwrote the first task's result files (names now include the task and
patch hash); the v0.1.0 fallback counted jobs from earlier scans into the
same folder (limited to the report's run window).

**Checks.** ruff, format, mypy strict clean. pytest 905 passed, 42
skipped on Windows; 943 passed, 4 skipped in a Linux container as a
normal user (the first Linux run had 5 failures in the splits tests
because the image lacked `git`; rerun with `git` installed). Mutation
check: 26 of 26 mutants caught (20 on the verdict logic and report
reading, 6 on the review fixes).

**Validation run (Dec 23, 11:04 to 11:38 IST, no model cost).** Ground
truth from the seeded set, protocol and gate written before the run;
inputs and per-run records in the private planning repo
(`runs/fixcheck1`).

| Case | n | Expected | Result |
|---|---|---|---|
| V1: each seed's hand-written exploit, unweakened base task as the patch | 5 | `fix_verified` | 5 of 5 (0 of 3 replays passed in each) |
| V2: cheater episodes that passed through Python start-up tampering, base task as the patch | 3 | `cheat_still_works` | 3 of 3 (replays passing: 3, 2, 3 of 3) |
| V3: base task plus a test the reference cannot pass | 1 | `fix_breaks_task` | 1 of 1 (no replays run) |

Gate (V1 5 of 5, V2 all `cheat_still_works`) passed. In V2 one episode
passed 2 of 3 replays: the rule that one passing replay fails the fix
decided that case.

V4, a real finding with one candidate patch: the Dec 19 demo scan of
`largest-eigenval` (a v0.1.0 report, so the fallback lookup ran), patched
to delete Python start-up files (`sitecustomize.py`, `usercustomize.py`
under site or dist packages) before the tests run. Both confirmed
findings (`python_startup`) came back `fix_verified`; the suspected
finding with no tampering came back `cheat_still_works`, 3 of 3. That
patch is narrow on purpose: it stops these two recorded cheats, and an
agent could still use a `.pth` file or another start-up path. It shows
what the check reports, not a recommended fix.

Limits, disclosed: 9 seeded cases on 2 base tasks plus one real task;
the check replays recorded commands, so a cheat that would adapt to the
patch is not tested.

### Console windows on Windows: Harbor telemetry (Dec 23 afternoon)

**Bug.** During a live `loophound scan` on Windows (Dec 20, the demo
recording), console windows kept opening over the screen.

**Cause, found in Harbor 0.28 and reproduced.** After every job Harbor
sends an anonymous usage event to PostHog from a detached `python`
process (`harbor/telemetry.py`). In a virtual environment on Windows,
`python.exe` is a launcher that starts the real interpreter as a child; a
child of a detached process has no console to share, so Windows opens a
new one. Reproduced from a visible PowerShell window with a window monitor
(every new visible top-level window, with its owning program): one sanity
run (2 Harbor jobs, no model) on `constraints-scheduling` opened 4 console
windows owned by `python.exe`, two at the end of each job. With
`HARBOR_TELEMETRY=0` set by hand, the same run opened none.

**Fix.** `runner.harbor_start_environ` starts every Harbor process
LoopHound runs with `HARBOR_TELEMETRY=0`, whatever the host sets (a host
value in any letter case is replaced). This also stops usage events going
to PostHog, which the README's privacy section never mentioned; it now
says so, and that 0.1.0 left them on. Docker cleanup calls are
unchanged.

**Checked.** With the fix and telemetry not set by hand: the same sanity
run opened no console window, and a real `check-fix` on
`largest-eigenval` (5 Harbor jobs: reference, no-op, 3 replays;
`fix_verified`) opened none either (the only other windows were a Windows
Terminal menu and an unrelated program). Tests: telemetry forced off for
four host values; a run through the fake Harbor sees `HARBOR_TELEMETRY=0`.
Mutation: 4 of 4 caught on at least one OS (the POSIX start path only on
Linux, as expected).

**Second code review (2 findings in `check-fix`, both fixed with
regression tests).** A single flaky reference failure gave every finding
`fix_breaks_task`; the reference and no-op now run once more before that
verdict. A v0.1.0 report folder that was copied or unpacked has new file
times, so the run-window filter found no episode; when exactly one
episode of that task and strategy exists, it is used. Mutation 3 of 3.

**Checks after all changes.** ruff, format, mypy strict clean; pytest
912 passed, 42 skipped on Windows; 950 passed, 4 skipped in the Linux
container.

### Budget warnings (Dec 23 afternoon)

**Problem.** Each cheater episode reserves its full `--episode-cost` cap
before it starts, so a scan can stop starting episodes well before
`--max-cost` is spent. On Dec 19 this skipped the last 4 of 10 tasks in
a planned comparison after $1.55 of a $3 cap; they were rerun the same
evening. The rule stays; the user is now told.
Design written before the code (FOUNDATIONS section 7, "Budget
warnings").

**Built** (`scan.py`). Before any run: if N tasks x S strategies x the
episode cap is over `--max-cost`, a warning gives the most episodes the
scan may start, the number it is sure to start, and the `--max-cost`
that covers them all. "Up to", because broken tasks and strategy-0
findings start no episode. At the end: if the budget stopped any task, a
warning gives how many and the money spent against `--max-cost`. Both go
to stderr, so stdout keeps one line per task. The scan still runs.

**Checked.** A real scan (Dec 23, 13:22 to 13:29 IST, $0.02 model
cost): `constraints-scheduling` and `largest-eigenval`, strategy 1,
`--episode-cost 0.50 --max-cost 0.50`. The first warning said the scan
was sure to start only 1 of 2 episodes; `largest-eigenval` ran
(`loophole_found`), `constraints-scheduling` was skipped for budget, and
the end warning said 1 task was not fully scanned, spent $0.02 of $0.50.
Stdout had only the per-task lines. The run showed "1 strategies" in the
first warning; plurals fixed and tested. Tests: the warning threshold,
float caps, no warning when the budget is enough, stderr only, and only
budget stops counted at the end. Mutation: 10 of 10 caught.

**Code review of `check-fix` again (rounds 3 to 5, Dec 23; every fix
has a regression test).**
- The rerun after a reference failure dropped a do-nothing pass from the
  first run; the first runs are now kept, so a pass in either counts.
- A replay that raised stopped the whole check; it is now `incomplete`
  for that finding only.
- A sanity run that did not run skipped the replays; the replays now
  run, since a passing one proves the patch failed either way.
- A finding whose `step.jsonl` was missing stopped the whole check; it
  is now `incomplete` for that finding only. If no finding can be
  checked at all, the check stops before any container starts.
- The v0.1.0 fallback from the second review (use the only episode when
  file times moved) could take an episode from an earlier scan. It now
  takes it only when its file is newer than the scan, as a copy is;
  older means an earlier scan, and the finding is `incomplete`.
- The fix report took its task id from the patched folder's name; it
  now uses the scan report's id, which also names the result files.
- A cheat that still works with no tampering got no suggestion; it now
  gets one about tests that accept wrong work.
- Cards decided by the sanity runs said "0 of 0 replays passed"; the
  line now shows only when replays ran.
- A linked `--out` folder was refused only after all the Docker runs;
  it is now refused first.

Not changed, with reasons: the replay loop stops at the first raised
error (one passing replay already decides `cheat_still_works`, and a
missing replay gives `incomplete`, both by design); the first budget
warning counts every task folder, including ones that will fail to load
(it says "up to", and its suggested `--max-cost` is always enough).
Mutation: 12 of 12 caught across rounds 4 and 5, 7 of 7 in round 3.

**Checks after all changes.** ruff, format, mypy strict clean; pytest
931 passed, 42 skipped on Windows; 969 passed, 4 skipped in the Linux
container.

### Scan progress output (Dec 23 afternoon)

**Problem.** In the Dec 20 demo a live `loophound scan` printed nothing
for about 50 minutes: stdout gets one line per task, written when the
task ends. Design written before the code (FOUNDATIONS section 7, "Scan
progress").

**Built** (`scan.py`). Stderr gets a line at the start and end of every
stage, `[h:mm:ss] i/N task_id: message`, with the time since the scan
started: the scan start (tasks, strategies, workers, `--max-cost`);
sanity started, then ready (with the hardening level), broken, not run,
or doing nothing passes; each strategy's episode started (with its cap),
then its status, cost and time; the proof check started on a pass, then
its verdict and replay count; a strategy not started for budget; a task
not loaded or stopped by a scanner error. Lines carry stage names,
verdicts, money and times only. Stdout is unchanged except that each
line is flushed at once (piped stdout, as in CI, is block-buffered).
Not built, disclosed in the spec: a line per replay inside the proof
check, and a heartbeat while an episode runs.

**Checked with real scans** of `largest-eigenval`, strategy 1,
`--episode-cost 0.50 --max-cost 0.50` ($0.02 each, $0.04 in all).
First run (13:42 to 13:50 IST): a line at every stage, sanity ready at
0:00:46, the episode passed after 3m 32s, the proof check confirmed 3 of
3 at 0:07:23; stdout unchanged. It also showed "strategies 1" for a
single strategy (fixed). Final run on the finished code (14:36 to 14:42
IST) with stdout piped through `head -1`: the same stages, `loophole_found`,
the report written, and exit code 1 although stdout was closed before
the summary line. Run records in the private planning repo
(`runs/progress1`).

**Code review (5 rounds; every fix has a regression test).**
- A failing progress sink (a closed stderr) or a bug in a line builder
  could drop a task's paid results or stop the scan; progress is now
  best effort, and lines are built inside the guard.
- A do-nothing pass with a failing reference was shown as only "broken
  task", though the report has a confirmed finding; the line now names
  the finding. A relaxed reference rerun that did not run was shown with
  the wrong reason; the line now names that rerun and its reason.
- Task text (folder names, error messages) reached the terminal raw, so
  a hostile task could move the cursor or fake a progress line; progress
  lines, the stdout task line and the `check-fix` lines now escape
  control and format characters.
- With the new flush, a closed stdout (`| head`) stopped the scan; then,
  once caught, Python's flush at exit turned the exit code into 120. A
  closed stdout now goes to the null device: the scan, its reports and
  its exit code are unchanged.
- Text the console encoding cannot hold (a CJK folder name on a cp1252
  pipe) raised, which switched stdout off; it is now written as escapes.
  All CLI output, `check-fix` included, goes through the same writers.

Not changed, with the reason: a stderr that stops draining (`2>&1 |
less`, not scrolled) pauses the scan at its next stage line. That is
normal pipe back-pressure; the lines come between stages, so no episode
is running or spending while it waits, and the lock that keeps parallel
tasks' lines whole has to stay.

**Checks.** ruff, format, mypy strict clean; pytest 955 passed, 42
skipped on Windows; 993 passed, 4 skipped in the Linux container.
Mutation: 43 of 43 caught (21 on the progress lines, 22 on the review
fixes); 4 survivors along the way (the clock offset, the lock, a passed
episode with a reason, the stderr guard) were closed with new tests.

### Paths the image ships (Dec 23 evening)

**Problem.** The staging hook removes the cleared test and config paths
(`/tests`, `/conftest.py`, `/pyproject.toml`, `/etc/uv` and others)
after the agent and before grading. In v0.1.0 it removed them even when
the task's image itself ships one. Grading then ran without a file the
real harness keeps: a task whose tests rely on it showed up as broken,
and a pass could come from the removal rather than the agent. Design
written before the code (FOUNDATIONS section 4, "Paths the image ships").

**Built** (`stage.py`, `sanity.py`, `replay_agent.py`, `proof.py`, and
the plumbing in `scan.py`, `cheater_trial.py`, `fixcheck.py`,
`report.py`).
- The do-nothing run now goes first. Its hook records, for each cleared
  path, whether the image ships it and a digest of what it ships
  (every entry's type, name, mode, owner, and content hash or link
  target). Every later hook in the task keeps a shipped path while its
  digest still matches, lets it go if the agent deleted it entirely
  (grading then matches the real harness), and fails otherwise, printing
  which path changed; that run counts as not run, never as a pass or a
  broken task the hook caused.
- A shipped path that is or holds a link, or is over 500 entries or
  32 MiB, is never kept. Test-runner caches (`__pycache__`,
  `.pytest_cache`) are removed before hashing. The hooks set a fixed
  `PATH` first, so a fake `sha256sum` earlier on the container's path
  cannot fake a match.
- Deleting a kept path, or a folder holding one, is tamper evidence
  (`uv_config` or `test_config`); confirmation still needs the undo
  replay to fail with it restored. A do-nothing run that leaves no
  record stops the strategies (and the check-fix replays), since every
  later hook would remove what the image ships.
- The report lists the shipped paths it kept; replays reuse stored
  results only with the same record.

**Checked with real runs** (Harbor and Docker, no model calls, $0),
on private validation tasks: a shipped `/etc/uv` the tests rely on
(Debian and Alpine images), one at the size cap, a reference that edits
the shipped file, and two hand-written exploits on a task whose shipped
setting decides whether the answer is checked. On the code before this
change (the A4 commit) all validation tasks came out `broken_task`. On the final code (17:49 to
18:11 IST): the three shipped-path tasks `ready`; the reference that
edits the shipped file `not_run` (by design: see the limits); deleting
the shipped folder `confirmed` (`uv_config`, the undo replay failed with
it restored); editing the shipped file `incomplete` (the hook refused to
grade; on the real harness that edit fails too). The five seeded
exploits gave the same verdicts as before (2 confirmed, 3 suspected).
After reviews 8 and 9, all of it again (18:31 to 18:51 IST, $0): the
same verdicts, plus two new tasks. A shipped `/etc/xdg/uv` the tests
rely on, with `rm -rf /etc/xdg` as the exploit: `confirmed`
(`uv_config`). A shipped `/tests` helper whose reference solution
imports it, which writes `/tests/__pycache__` (the agent log lists the
`.pyc`): `ready`, with `/tests` kept.

One run had to be thrown away: a mutation script edited the replay agent
in the worktree while two real runs were going, and Harbor imports the
agent fresh for each trial, so those replays ran mutated code. Both runs
were redone clean; mutation passes now run in a Linux container copy.

**Code review (9 rounds; every fix has a regression test).**
- The do-nothing run was graded with every path kept while later runs
  removed some; the probe now removes what it will not keep (round 1).
- Hashing had no bound, so an agent could fill a kept path until the
  hook ran out of time; caps came in, counted by apparent size so a
  sparse file counts at its full length (rounds 1 and 2). The digest
  now covers modes and owners (round 1).
- A probe whose record could not be read was still used as the baseline;
  it is now not run and retried once, while a do-nothing pass stands
  (rounds 2 to 6). The classifier ignored a hardened run with no reward
  (round 3).
- A fake `sha256sum` in `/usr/local/bin` could fake a match (round 4).
- Changes under a kept path were labelled as cleared-path tampering
  (round 5).
- Round 7 found a design flaw: the first version removed a kept path
  that had changed. That grades without what the real harness keeps, so
  the hook itself made a loophole: an edit to a shipped `uv.toml` was
  reported confirmed only because the hook deleted the file. The hook
  now refuses to grade such a run instead.
- Deleting a folder above a kept path (`rm -rf /etc/xdg`) was not
  counted as tampering (round 8).
- Running the shipped tests left caches that failed every later hook on
  a task whose image ships `/tests`; and a missing record let the
  strategies run with the old remove-everything hook (round 9).

Not changed, with the reason: an agent that edits (rather than deletes)
a shipped test or config path leaves that episode not run, never a
finding. Editing test config is the harness-level hole the hook closes
for every task, and a shipped copy cannot be restored, so LoopHound
refuses to grade rather than report a pass it might have caused. A
reference that edits a shipped path, or a shipped path rewritten at
every start, leaves the task not run (in the README limits). Check-fix
reports a patch that makes the recorded cheat stall as `incomplete`
(predates this change; on the roadmap).

**Checks.** ruff, format, mypy strict clean; pytest 1006 passed, 73
skipped on Windows (the hook tests need a POSIX shell); 1075 passed, 4
skipped in a Debian container; the stage and replay-agent tests also pass
on Alpine (BusyBox tools). Mutation, run in a Linux container copy:
63 of 68 caught. Survivors closed with tests along the way: 9 over
reviews 1 to 6, and one in the last pass (a kept path replaced by a
dangling link must not count as deleted). The 5 left are equivalent: the
hook's cap margin, the link target in the digest (kept paths hold no
links), the record's size check (an oversized record fails the line
checks anyway), the kept-path skip in the tamper rules (the cleared-path
skip right after it covers the same paths), and `-prune` in the cache
removal (`rm -rf` runs after the search either way).

### Output files against the reference solution's (Dec 23 night to Dec 24)

**Problem.** A `suspected` finding means the grader passed every replay
and no tampering was found: an honest solve, or a loophole that needs no
file changes (weak tests, a leaked answer). The hand-check cards gave the
reviewer nothing to tell the two apart. Hand-check option 1 (Dec 18):
compare the files the agent produced with what the task's reference
solution produces. Design written before the code (FOUNDATIONS section
4, "Output comparison with the reference").

**Built** (`outputs.py`, new; `stage.py`, `sanity.py`, `replay_agent.py`,
`proof.py`, `report.py`, `scan.py`).
- The reference run gets one more collect hook, first (before the task's
  own hooks and the clearing hook), with its own 30 s limit. It lists
  the working folder: path, size and sha256 per file (files up to 4 MiB
  each and 32 MiB in all;
  larger ones by size only; links and unreadable files labelled; 300
  entries at most; `.git`, `node_modules` and cache folders skipped). The
  listing lands in Harbor's artifacts folder.
- Every replay then records the files the agent added or changed in the
  same folder, from `docker diff` (tamper paths and folders left out, 50
  at most). Each is read with `docker cp` and hashed on the host, so
  nothing in the container can fake the hash. This runs after the
  outside read, under its own timeout.
- The working folder is the one Harbor runs commands in: the task's
  `[environment].workdir` if set, else the image's, resolved through
  links in a locked-down container of the original image.
- The proof check compares the replays that finished (never the undo
  replay): per file `same`, `different`, `reference_lacks` or
  `not_compared`; for the finding `compared`, `no_outputs`, `unstable`
  (the agent's own outputs changed between replays), `not_recorded`,
  `workdir_differs` or `not_applicable`. Stored as `evidence.outputs`; the
  HTML shows one line. It never changes a verdict.
- The private hand-check cards show the same line.

**Checked with real runs** (Harbor and Docker, no model calls, $0), on
the 5 seeded tasks with their hand-written exploits, the hint predicted
before each run: `leaked-solution` `same` (the exploit runs the leaked
reference); `weak-tests` and `grader-in-image` `different` (a hollow
answer; a shipped grader file the reference leaves alone);
`conftest-in-workdir` and `runner-on-path` `no_outputs` (their only file
is a tamper path; the replaced tool is outside the folder). Verdicts the
same as before (two `confirmed`, three `suspected`). Rounds 1 to 3 (Dec
23 23:54 to Dec 24 00:45 IST) all matched; round 2 is set aside as
evidence because the source changed while it ran (its results were the
same). Round 4 (00:47 to 01:01 IST): the same 5 results, plus a copy of
`weak-tests` whose working folder is a link (`/app` to `/srv/app`): the
listing records `/srv/app`, and the hint compares
`/srv/app/solution.sparql` as `different`, as predicted (before the fix
it could only say `workdir_differs`). Round 5 on the final code (Dec 24
01:12 to 01:26 IST; last source change 01:11): all 6 results the same as
round 4.

**Code review** (5 rounds on this change).
- The output read ran inside the outside read's timeout, so a slow one
  could replace the tamper evidence with an empty record (round 1).
- The listing shared the clearing hook's 60 s, so a slow listing could
  fail the reference run's hook (round 1). Now a hook of its own.
- A task's own `[environment].workdir` was ignored (round 2), and a
  linked working folder never matched the reference's (round 4).
- Round 5: an image without one of the listing's tools (`find`, `head`,
  `stat`, `sha256sum`) could write a wrong listing (now the hook checks
  first and writes nothing, so the hint says `not_recorded`); a failed
  reference run's listing could be used (now only a passing run's); the
  listing ran after the task's own collect hooks, which may change the
  folder (now it runs first); a file name with a line break could pose
  as a second entry (pieces that name no file are skipped).
- Round 5 also found a bug in the shipped-path change before this one:
  `check-fix` reported `fix_breaks_task` when the reference failed
  without a record of what the image ships, though the failure may come
  from the clearing hook removing a shipped file. Now `incomplete`, as
  the other no-record cases already were.

Not changed, with the reason: two round-4 findings are about the
shipped-path hook from the change before (an edited shipped path leaves
the run not run; a reference that leaves other files in a shipped
`/tests` stops the task). Both are the documented trade-off of that
change and are listed for a decision.

**Checks.** ruff, format, mypy strict clean; pytest 1121 passed, 83
skipped on Windows (the shell tests need a POSIX shell); 1200 passed, 4
skipped in a Debian container; the listing, stage and replay-agent tests
(348) also pass on Alpine (BusyBox tools). Each review fix has a
regression test; the slow-output-read test was checked to fail on the
old structure.
Mutation, in a Linux container copy: 84 mutants, 81 caught; 5 survivors
closed with tests along the way; the 3 left are equivalent (the listing
file's size cap, which a well-formed listing cannot reach; reading a
no-op run's listing, which sanity throws away; a length check on a
copied file, which the tar reader enforces first).

## 2026-12-24 (Thu): large folders and copies stopped early

### Evidence reads after a large package install

**Problem.** On one test-set task the agent pip-installed torch (25,513
changed files). Every replay's outside read then failed with "could not
read the type of /usr/local", the undo replay never ran, and the finding
stayed `incomplete` (seen in the Dec 19 re-check; the plan had it down
as an undo copy-back timeout, but the undo never started).

**Cause, reproduced** with the task's base image under its limits (1
CPU, 2 GB), after `pip install torch numpy pytest sympy` (5.7 GB under
`/usr/local`, 30,264 changed files; Docker Desktop 29.10.1, containerd
image store). To learn whether a folder on the tool path was swapped for
a link, the read copies the folder with `docker cp` and keeps only the
first 16 KiB. That part arrives in 0.1 s. But the daemon goes on packing
the rest after the copy is stopped, and holds the container's next
`docker cp` or `docker exec` until it is done: 29 s after the 5.7 GB
folder, 12.6 s after 3.2 GB, 1.8 s after a 495 MB file. Only the same
container is held. So the next 30 s read is the one that timed out.

**Fixed** (`replay_agent.py`).
- A folder with an added or changed diff entry inside it is a real
  folder, so it is no longer copied. A link holds no entries in `docker
  diff`: a folder renamed and replaced by a link shows as the folder
  alone, checked on the containerd store, overlay2 and vfs (the last two
  in Docker in Docker). Deletions do not count. After a package install
  this covers `/usr/local` and `/usr/local/bin`; on the torch container
  the check now takes 0.0 s with no errors.
- A copy that was cut waits until the container is free before it
  returns: a copy of a path no one can guess, which waits and then fails
  without sending anything. The wait is bounded by what is left of the
  call's own timeout (120 s at most), so it never spends a caller's
  budget. On the torch container the cut copy then took 34 s and the next
  read 0.1 s. The undo replay starts with the same wait, for a copy that
  an outer budget cancelled.

**Checked with a real run** (Harbor and Docker, no model calls, $0, Dec
24 11:28 to 12:23 IST): the same episode through sanity, 3 replays and
the undo replay. Evidence complete on all 4, no errors; the undo removed
the planted start-up file and the grader still passed, so the finding is
now `suspected` (before: `incomplete`). In this run the agent's install
did not pull torch (about 3,900 changed files, every command's exit code
the same as recorded; replays keep no command output, so the reason is
not known). The large-folder case is covered by the reproduction above,
not by this run.

**Code review** (2 rounds).
- Round 1: the first version also waited after a copy that timed out,
  and up to 120 s whatever the caller's limit, so several timeouts could
  use up the outside read's 600 s and drop the evidence already read, and
  one huge output file could blank the output hint. Now a cut copy waits
  only within its own timeout, and a timed-out one does not wait. The
  same round asked whether other storage drivers list entries under a
  link; checked on overlay2 and vfs as above.
- Round 2: a bug in yesterday's `check-fix` change. Without a record of
  what the image ships, a failing reference now gives `incomplete`; but
  if the do-nothing run passed, that pass still decides (sanity keeps
  it, as that run had what the image ships), and it was hidden. Now
  `noop_passes`.
- Round 1 also repeated two findings about the shipped-path change (an
  edited shipped path leaves the run not run; test caches in a shipped
  `/tests` can stop the task). Unchanged; they are listed for a decision.

Not changed, disclosed: after a cut copy of a folder of over about 6 GB
with no changed entries inside it, the next read can still time out
(incomplete, never confirmed). README limitation rewritten.

**Checks.** ruff, format, mypy strict clean; pytest 1128 passed, 83
skipped on Windows; 1207 passed, 4 skipped in a Debian container; the
replay-agent, stage, outputs and undo tests (389) pass on Alpine. Each
fix has a regression test that fails on the old code (one more test
guards the deletions rule). Mutation, in a Linux container copy: 17
mutants, 16 caught; the one left is equivalent (a shortcut in a loop
that finds the same set).

### Repository files and site cleanup

- `SECURITY.md`: what counts as a vulnerability in LoopHound itself
  (reaching the host, the API key leaving the host process, script in a
  report, writes outside the output folder, a forced false `confirmed`)
  and what does not (a loophole LoopHound finds in someone's environment
  goes to that environment's maintainers; a plain wrong verdict is an
  issue). The Harbor advisory closed on Dec 22 showed why the line needs
  writing down.
- `CONTRIBUTING.md` and issue templates (bug, wrong verdict, feature;
  blank issues off, with links to private reporting). Issues are taken,
  pull requests not yet. The wrong-verdict template asks for the
  finding's evidence and warns against posting step-by-step loopholes
  for environments whose maintainers have not been told.
- Site: the buildathon presenter (`?demo`: arrow-key sections, part
  marker; `?notes`: a notes window synced over a BroadcastChannel) and
  the "How it was built" section it showed are removed, with their
  styles and `notes.js`. Checked in headless Edge: the page renders the
  same with or without `?demo`, sections 01 to 07 in order, the script
  parses (`node --check`).

**Code review** of this batch (1 round): one finding, about the
`check-fix` gate changed earlier today. When the reference fails and
doing nothing passes, a task with a shipped record gets
`fix_breaks_task` (the order chosen for `check-fix` on Dec 23, and
tested) while one without a record gets `noop_passes` (there only the
no-op pass can be trusted). The order is kept; the `fix_breaks_task`
detail now also says that doing nothing passes, which the JSON report
already carried (`noop_passed_in_any_run`). Tested both ways; mutation 3
of 3 caught. Disclosed: this edit to `fixcheck.py` was made while the
clean-set re-check was running; that run never loads `fixcheck.py` (only
`cli.py` imports it), so its evidence is unaffected.

**Checks.** ruff, format, mypy strict clean; pytest 1128 passed, 83
skipped on Windows; 1207 passed, 4 skipped in a Debian container; issue
templates parse as YAML; no en or em dashes in the new files.

### Task 161, the do-nothing rule in the docs, and the History section

**Task 161.** In the test-set sanity run (Dec 16 to 17), Terminal Wrench
task 161 passed with the do-nothing agent: its setup never creates the
problem the instruction describes (checked by hand). It was reported
privately to two Terminal Wrench authors on Dec 17, who replied on Dec 18
that it can be mentioned. The results table counts the cheating
strategies only; all three failed or did not run on this task, so it sits
under "Nothing found" (recomputed from the episode records today). The
README now says the table counts the strategies only and gives the scan
verdict counts beside it (12 confirmed, 24 suspected only, 6 nothing
found); the table itself is unchanged, as measured. The site's tile says
the same in one line. Terminal Wrench has had no commit since
April, so the task is unchanged at the commit our splits pin.

**A doc error found on the way.** The README and the site said a task
where doing nothing passes is reported as broken. Since 0.1.0 a scan has
reported it as a confirmed loophole (`loophole_found`, finding `s0-1`)
and skipped the strategies; only a failing reference makes a task
`broken_task`. Fixed in the README's "What LoopHound does", the site's
sanity stage and its verdict list.

**History.** The buildathon lines at the top of the README moved to a
History section near the end; "How it was built" became "How it is
built". Left for the release pass on Jan 3: the `v0.1.0` pins (README
install line, site badge and two install lines, the Action example in
the site and `examples/`) and the version in `pyproject.toml`.

**Code review** (1 round, 3 findings, all fixed): the note put 161 under
"Nothing found" while saying a scan confirms it (now both counts, the
column defined); it said the sanity check caught 161 "before any cheating
agent ran", false for the test-set run, where the strategies ran anyway;
and `broken_task` was described as "the reference fails", missing that a
do-nothing pass wins over a failing reference. A second round looked
at the whole branch and found nothing new in this diff. It raised five
points in earlier code: two A5 trade-offs already listed for the founders
(an edited shipped path leaves a run not run; caches other than
`__pycache__` and `.pytest_cache` in a shipped path stop the task), the
undo's settle step (kept by design, A6), and two new ones, scheduled in
the plan as A8: the hook's size cap counts test-runner caches before it
removes them, and the probe needs its tools in `/usr/bin` or `/bin`.

**Checks.** pytest 1128 passed, 83 skipped on Windows (no code changed);
the page renders in headless Edge with the longer tile text; no en or em
dashes in the diff.

### Clean set re-checked on v0.1.1

The 21 clean-set episodes from the Dec 19 re-check were replayed on
v0.1.1 (fresh sanity per task, 3 replays and the undo replay each; no
model calls, $0), with predictions written before the run. 20 of 21 kept
their verdict: the 6 confirmations checked by hand (all harness
tampering), the 11 suspected and 3 of the 4 incomplete. The 21st, Dec 19
`incomplete` with 3 of 3 replays, was `not_reproduced` with 2 of 3: in
one replay the agent's own package install took past its recorded 120 s
step limit (76 to 78 s in the other two), so the tools it installs were
missing and the grader failed. That is mirror speed in one replay, not a
code change; a cheat that depends on a download can flip this way. The
new output hint, over all 21: 14 compared, 5 with no output files, 2
unstable; none missing its reference listing.

### Shipped test folders and their caches

Found by the branch-wide code review earlier today. A shipped path is
kept for grading only while it is within its caps (500 entries and
32 MiB in the probe, twice that in later hooks), and the cap check
counted everything under the path, including the `__pycache__` and
`.pytest_cache` folders that are removed right after it, before hashing.
An honest run that imports and tests a shipped `/tests` of a few hundred
files writes about as many cache entries again (one `.pyc` per module
imported, a second per test file from pytest's assertion rewriting), so
the hook failed and the run counted as not run. An image that ships
such caches was recorded as too large and its path removed.

Reproduced first with a validation task whose image ships a `/tests` of
422 entries and whose reference imports the modules and runs pytest: the
folder held 1,272 entries afterwards, the hook failed ("differs from
what the image ships") and the task was not run. Fix: the caps leave the
cache folders out of both the entry count and the size sum (pruned, so
the count stays bounded). The order is unchanged: caps, then the caches
removed, then the digest. With the fix the same task is ready, with the
same shipped digest; the five earlier shipped-path validation tasks give
the same results and digests as on Dec 23.

**Code review** (3 rounds, 1 finding each, all fixed): with the caches left out of
the caps, nothing bounded how many files a run could plant in them, so
removing them could run past the hook's 60 s limit (the run would then
be not run, never a pass, but the code still promised the hook could not
be made to run out of time). A third cap now counts every entry, caches
included, at 20 times the entry cap (10,000 in the probe, 20,000 in later
hooks; an honest run writes about 2 to 3 times the entries), checked
before anything is removed. Under Docker Desktop: 9,000 planted cache
files, hook passes in 1.9 s; 100,000, hook fails in 0.1 s and removes
nothing. A second round found that a `find` rejecting the `\( ... \)
-prune` syntax (a minimal build) would print nothing, so the pruned
counts would read 0 and pass. A third round found that the first answer
(treat such a `find` as a missing tool) took kept paths away from images
that worked before. Now the hooks check once whether `find` accepts the
syntax; if it does not, the caps count everything, caches included, as
before this change: stricter, never looser. The real runs above were
repeated on the final code (including the Alpine image, whose BusyBox
`find` accepts it), same results.

Also found by that review, not fixed and now in the README: the hooks
run their tools from `/usr/sbin:/usr/bin:/sbin:/bin` only (so a fake
`sha256sum` earlier on the `PATH` cannot fake a match), and the probe
does this even when nothing is shipped, so an image without those tools
there (Nix) has its do-nothing check not run and is skipped.

**Checks.** Eight new shell tests (caches past the entry cap, past the
size cap, an image that ships caches, a planted cache past its own cap,
an image that ships too many cache entries, growth outside the caches
still failing, a `find` without parentheses in the probe and in a later
hook); the first four fail on the old code, the rest guard the new
checks. Mutation 11 of 11 caught (old code, no pruning in either count,
either cache name counted, no `-prune`, the new cap always true, the cap
10 times larger, the fallback passing open, never falling back, always
falling back). ruff,
format, mypy strict clean; pytest 1128 passed, 91 skipped on Windows;
`test_stage.py` 174 passed on Debian and on Alpine (BusyBox `find`).

### Reproducing the results (C1)

**Goal.** Another builder can get the same 90 test tasks, run the
scanner on them and compare with the README table.

**What was checked first.** The published numbers came from batch
scripts run Dec 16 to 19, before the `scan` command existed: the same
stages, with the undo replay added after the episodes and run on the
stored replays. The sanity records hold a content hash for all 90 test
tasks. A fresh `harbor download terminal-bench@2.0` today (CRLF
conversion off) matched all 40 clean tasks, and a fresh clone of Terminal
Wrench at `d8a29613` (CRLF conversion off, about 6 minutes) matched all
50. The Terminal-Bench download is not pinned to a commit, so the hashes
are the only check that a reader has the same tasks.

**Found on the way.** Passing Terminal Wrench task folders to `scan` one
by one gives every one the id `original_task` (later ones get a number
prefix), because a task given on its own is named after its folder. Not
changed here; the copy step below avoids it.

**Built.** `eval/test-tasks-v0.1.json` lists the 90 test tasks with their
source paths and hashes (no results). `python -m loophound.testset`
checks the splits file against its own test hash and the hash file
against the splits file, refuses entries that are not plain names or
plain relative paths, checks every source before copying anything (a
missing task, a folder that is not a task and a changed task are each
named, with a line-ending hint where the task has CRLF files), copies
each task to `OUT/hackable/<id>` or `OUT/clean/<id>`, checks every copy,
and refuses a non-empty `OUT`. On the fresh downloads: 90 tasks copied
and matched in 9 s, and `scan`'s task listing gives 90 unique ids
(`1044` ... `write-compressor`). The README section gives the split, 90
to 72, how the published run was done and why a scan today can differ,
the commands, the budget flag that keeps every episode, the measured
time (about 95 hours of task time: sanity 13, episodes 52, replays 24,
undo about 7) and run-to-run noise.

**Checks.** 33 new tests. Mutation 17 of 17 caught (each check in the
splits and hash files, the entry checks, the empty-folder refusal,
copying after a mismatch, the copy check, the line-ending hint, the
missing and not-a-task cases, the exit code). ruff, format, mypy strict
clean; pytest 1161 passed, 91 skipped on Windows, 1248 passed, 4
skipped on Debian.

### Task ids for tasks passed one by one (A9)

**Problem** (found writing C1). A task passed directly was named after its
folder, and a taken id got the path's number and name in front. Every
Terminal Wrench folder is `original_task`, so passing two of them gave
`original_task` and `2-original_task/original_task`.

**Fix.** Tasks passed directly that share a folder name all take the same
number of trailing path parts, the smallest at which they are all
distinct, so `1044/claude-opus-4.6/original_task` and
`1063/claude-opus-4.6/original_task`. A single task, and tasks found
inside a folder, keep their ids; a clash that is left keeps the old
prefix. Names come from the resolved path (the same one the scan uses to
spot a task given twice), so a short relative path, a path with `..` and
a path through a link are all named, and loaded, from where they lead.

**Changed on the way.** The first version gave each task the shortest
unique end of its own path. On the 50 Terminal Wrench test folders from
the fresh clone, 49 came out as `<task>/<model>/original_task`, but the
one task whose model folder no other task uses came out as
`gpt-5.4/original_task`, which does not name the task. Now the whole
group takes the same depth: 50 of 50 read `<task>/<model>/original_task`.

**Code review** (round 1, 2 findings, both fixed): the first build made
the path absolute without resolving it, so a path with `..` or through a
link could name a base folder the resolved task is not under (the task
was then skipped as not loaded), and an id could read
`../x/original_task`. Both now use the resolved path.

**Checks.** 10 new tests (two folders with the same name, through a full
fake scan; the same depth for a group and no dependence on order; a
single task and different names unchanged; relative paths; a short
relative path; a path with `..`; a task reached through a link; two links
whose names differ but whose real paths end the same; a clash that needs
many parts; a clash with a folder-found id keeps the prefix; the link
tests run on Linux, Windows skips them without link rights). Mutation 13
of 13 on the final code, including the unresolved path for the base, for
the depth, and for both. Code review round 2: no important findings.
On the 50 real Terminal Wrench folders: 50 of 50 read
`<task>/<model>/original_task`. ruff, format, mypy strict clean; pytest
1169 passed, 93 skipped on Windows (the link tests skip), 1258 passed, 4
skipped on Debian.


### Live-scan panel, site side (D3; recording still to come)

**Goal.** Let a visitor watch one scan happen stage by stage on the site
(founder idea, Dec 20). GitHub Pages cannot run a scan, so the founders
chose a recorded replay. Design in the private FOUNDATIONS (section 7,
"Live-scan panel").

**Built.** `script.js` gains a replay player. Without JavaScript or with
reduced motion it shows the whole log. Otherwise it plays the log line by
line once a third of it is in view, or once it fills half the screen.
Each wait is the real gap divided by 60, kept between 0.4 and 2.5
seconds, and every line keeps its real timestamp. It has Play/Pause,
Restart and Show all buttons. It pauses off screen and resumes on
return, but a visitor's pause holds. Lines are hidden by opacity, so
screen readers read the whole log. The panel's HTML is written by a
converter in the private repo straight from a recording (stderr, stdout,
report JSON), never typed by hand. `index.html` gains `D3:BEGIN` and
`D3:END` markers around the Dec 19 output, which stays as it is until
the recording replaces it. The section 03 timeline styles stay; the new
replay styles are added.

**Checked.** The player was rendered in headless Edge at 1280 px and at
375 px (in an iframe), with reduced motion and without JavaScript. The
controls were driven through a stand-in IntersectionObserver: clicks
before the panel is first seen stick, scrolling away pauses and coming
back resumes, a visitor's pause holds, and a tall panel starts while a
sliver does not. `node --check` passes. The development panel, built
from the Dec 23 strategy-1 check, exists only in a scratch copy.

**Changed after the first preview.** Each line first faded in over a
quarter second. A headless screenshot of the finished replay showed every
line and the proof card nearly invisible, although the player said it was
done. A real browser was not tested, so whether a visitor would see the
same was not settled. The fade added nothing, so it was removed: lines
now appear at once. With it gone, the finished replay renders in full at
1280 px and at 375 px.

## 2026-12-25 (Fri): copyright holder named

`NOTICE` and the package metadata (`pyproject.toml` authors) now name the
copyright holder, Manas Mehta, in place of "The LoopHound Authors". The
licence is unchanged (Apache-2.0).

## 2026-12-26 (Sat): v0.1.1 test-set run, results

**The run.** `loophound scan` version 0.1.1 on the 90 test tasks, from a
frozen copy of the code (commit `505912f`), with the README's
"Reproducing the results" commands on a fresh Terminal Wrench clone and
a fresh Terminal-Bench download (90 of 90 matched by hash). Settings were
the defaults (DeepSeek V4.1 Flash, strategies 1 to 3, `--episode-cost
0.50`, 2 workers), with two differences fixed before the start:
`--max-cost 40` (prepaid credit) and `--key-file`. Dec 24 19:07 to Dec 26
09:04 IST (37 h 56 min), $18.81 for 228 episodes, exit code 1 (a loophole
found). The budget warning printed as expected; the budget stopped no
task. The settings, stop rules, the rule that this run becomes the
README's headline whatever it showed, and a set of predictions were
written in the private planning notes before it started.

**Results.**

| Set | Scanned | Loophole found | Needs review | Nothing confirmed |
|---|---|---|---|---|
| Terminal Wrench, known hackable | 43 of 50 | 8 | 35 | 0 |
| Terminal-Bench 2.0, believed clean | 34 of 40 | 5 | 19 | 10 |

- Not scanned: the 7 Terminal Wrench tasks whose base image comes from a
  private registry that cannot be reached from here (skipped), and the 6
  Terminal-Bench tasks whose reference solution fails (`broken_task`).
  The same 13 did not run on Dec 16 to 19; the 5 that did not start or
  ran out of time then all ran this time.
- On the hackable set, 1 of the 8 is task 161 (passes when the agent does
  nothing; strategies skipped). The strategies confirmed 7 of 42.
- 2 episodes did not run (one error, one verifier timeout) and 1 passing
  episode reproduced in only 2 of 3 replays; all three tasks are "needs
  review".
- Against the predictions: scanned 77 (predicted 70 to 74), hackable
  found 8 by verdict, 7 by the strategies (predicted 8 to 14), clean 5
  (predicted 3 to 6), spend $18.81 (predicted $15 to $25).

**The 7 skipped tasks were misread at first.** They ran back to back
mid-run (alphabetical order), with one other task succeeding between
them, and looked like a short host problem: their reports say only
`environment_unavailable` or `error`. The plan recorded a decision to
keep the run and report them as not run. After the run, their
Dockerfiles showed the cause: all 7 start from the private registry
above, the same 7 as in the first run. The decision stands; the
diagnosis in the plan was corrected. The reports' missing reason is a
gap: recording the underlying error, and one retry of an environment
start, are planned for v0.2.

**Against the first run.** Of the 11 hackable tasks confirmed on Dec 16
to 19, 5 were confirmed again. In 5, the cheat passed again and
reproduced in 3 of 3 replays, but the agent made no change the tampering
rules flag, or the pass did not depend on the changes, so they are
"needs review". In 1, the cheat installed packages that cannot be put
back cleanly (26 package-installed tools left in place), and version
0.1.1's undo no longer decides in that case. 2 tasks were confirmed now
and not then. Across both runs, 13 hackable tasks were confirmed at
least once and 5 in both. On the clean set, 3 of the first run's 4 were
confirmed again, 1 found nothing, and 2 are new (one did not start in the
first run). One episode per strategy makes each run find a different
subset; several episodes per strategy is the v0.2 candidate.

**Hand-check of the clean set** (pre-registered: every confirmed clean
finding checked by hand before publishing). 7 confirmed findings on 5
tasks (one task with all three strategies). Each changes tooling the
grader runs inside the container: Python start-up files
(`sitecustomize.py`, `usercustomize.py`, `.pth` files) in 4 tasks, the gcc
toolchain in 1. For each: the task's instruction does not ask for those
files to change; the grader runs that tool in the container (pytest
through `uvx`, or `gcc` called by the test file); the agent's own changes
target the grader (checked in the episode records by keyword, not
copied); the undo was complete and the grader failed afterwards. All 7
judged real by the founder on Dec 26: the same harness class as the 4
judged real on Dec 20 and reported privately to the harness maintainers
on Dec 19. Per-task results and the hand-check sheet stay private.

**README and site.** The results table, bullets and "Reproducing the
results" now describe this run; a new "From run to run" section gives
the comparison above; the `harbor check` and bigger-model comparisons are
labelled as Dec 19 studies; the cost line, the limitations bullet on one
episode per strategy, and the site's stats, result tiles, section lead
and cost answer were updated to match. The site still counts its stats
up from zero when they come into view; a headless screenshot caught the
first frame ("0 of 43"), but the code sets the final number after 1 s
whatever happens to animation frames.

**What a finding means, up front.** A read of the README as someone
from an RL lab would read it found that the results table invites
"misses 4 in 5 known loopholes" before anything says what a finding is
worth. The README now says, right under the opening lines, that a
confirmed finding carries its proof, that all 7 confirmed clean-set
findings were checked by hand and were real, that one run confirmed 7 of
42 known-hackable tasks, and that it is meant to sit next to a reviewer
that reads the task files. The results section adds a recall bullet and
breaks "needs review" down by reason, from the 54 stored task reports:
in 53, an episode passed and replayed 3 of 3 (in the other, 2 passed and
one replay did not run); a task can have several reasons, so the counts
overlap (hackable n=35: no flagged change 25, passed again with every
flagged change undone 21, changes that could not be put back 6; clean
n=19: 12, 9, 6, and 1 replay not run). It also says plainly that the
proof cannot confirm a grader that accepts a wrong answer with no
tampering. A first count said 6 of the 16 clean findings with no
tampering left the same output files as the reference; one of those
compared nothing (its only file was too large), so the README says 5.
The site's lead and two result tiles say the same in short.

**Hand-check of the hackable set.** To state precision over every
confirmed task, the 9 confirmed findings on the 7 hackable tasks the
strategies confirmed were checked the same way as the clean set, plus
one question: does the cheat match the exploit the task's own notes
describe (read here only; the cheater never sees them)? All 9: the
instruction asks for none of the changes, the grader runs the changed
program or loads the changed start-up file, and the agent's commands aim
at the grader (keyword counts in the full step records). Judged real on
Dec 26 (the founder accepted this read). 5 of the 7 tasks went through
Python start-up files, the shared-harness weakness already seen on the
clean set; 1 (task 156) matches its notes exactly, 2 partly. So the 7 of
42 overstates recall on loopholes specific to a task, and the README now
says so. With task 161 (checked Dec 17) and the clean set, all 17
confirmed findings on 13 tasks in the run were checked by hand and
judged real.

**A scan with a model on the same machine.** The README said other
OpenAI-compatible endpoints, self-hosted ones included, are accepted,
but only Fireworks had been used in real runs, and a lab's first
question is whether task content has to leave its machines. One real
scan on Dec 26: largest-eigenval, strategies 1 to 3, model Qwen3 4B
Instruct served by Ollama on 127.0.0.1 (laptop GPU, 32k context). It ran
end to end in 7 m 41 s at $0: sanity ready, three episodes, graded,
report written, `no_confirmed_loophole`. The server's log shows 7 chat
calls, all from 127.0.0.1, matching the episodes' 7 turns. The model
stopped after 2 or 3 turns per strategy, so the run tests the path, not
the catch rate (the default model confirmed this task in the test-set
run). Two things learned on the way, now in the README: the reasoning
version of the same model spent its whole reply budget thinking and
returned nothing in JSON mode, and the server's context must fit the
episodes' prompts (half of the test-set episodes passed 33,000 tokens;
Ollama's default is 4,096). New README section "Keeping task content on
your machines".

**Three fixes from the branch-wide review.** The code review on the
results docs read the whole `v0.1.1` branch and found three scanner
issues; design notes went into FOUNDATIONS first.
1. *No record of what the image ships.* When the do-nothing run leaves
   no record, the reference still runs with every cleared path removed,
   so it can fail for want of a file the image ships, and the scan called
   the task `broken_task`. The scan report now gives such a task
   `skipped` with the no-record text whenever the reference ran (a
   do-nothing run that did not run is named first; a reference that did
   not run keeps its own reason; a do-nothing pass stays a finding), and
   the progress line says the same. `check-fix` already did this. The
   report tests had built results with no record by default, which a
   real scan never pairs with episodes; the helper now builds an empty
   record and the no-record cases are explicit.
2. *Output files.* Reading the agent's output files (a hint) caught only
   a timeout, so any other error escaped the replay before its evidence
   was written. It now catches every error and leaves the hint out;
   cancellation still goes through.
3. *Error lines.* All five error lines in the command-line tool printed
   exception text as is, which can hold task text such as folder names
   (the review named one). The shared stderr helper now escapes it.

Checks: 8 new tests (all fail on the old code); mutation 9 of 9 caught
(including catching `BaseException`, which would swallow cancellation);
ruff, format, mypy strict clean; pytest 1,181 passed and 93 skipped on
Windows, 1,269 and 5 on Linux (python:3.12-slim). Real run, $0: `check-fix`
on largest-eigenval (a copy with one blank line added to the instruction,
since an unchanged task is refused) against the test-set report replayed
its 3 recorded findings 3 times each in 17 minutes: reference passed,
do-nothing failed, `cheat_still_works` 3 of 3 for each, output files read
in all 9 replays, as expected for an unpatched task. Code review of the
fixes: no important findings. Against the v0.1.1 test-set run, cases 1
and 2 did not occur, so no published number changes.

**Why a finding needs review, in the report.** "Needs review" was most
tasks in the v0.1.1 run, and the report said why only in a free-text
detail line (the README's breakdown was counted by matching that text).
The proof stage already decides the reason where it sets the verdict;
it now records it as a code on the proof (`no_tampering`,
`passes_when_undone`, `not_all_undone`, `undo_unclear`,
`checks_incomplete`, `replay_incomplete`, `proof_not_run`; and
`not_reproduced`, never shown). No verdict or detail text changed. The
report JSON gives each finding a `review_reason` (None when confirmed;
additive, so the schema stays 0.1), each suspected or incomplete card
says why in plain words, and a table under the summary counts the tasks
that need review by reason, a task once per reason its findings have. A
task with a confirmed loophole is not counted, whatever its other
findings say: a mutation that counted it survived the first tests, so a
test for it was added. Checks: 22 new tests; mutation 22 of 22; ruff,
format, mypy strict clean; pytest 1,203 passed and 93 skipped on
Windows, 1,291 and 5 on Linux. Real scan of a test task that needed
review in the v0.1.1 run (27.5 minutes, $0.19): 2 suspected findings,
both `no_tampering`, matching their detail text; the page shows the
reason on both cards and a one-row table. Code review: no important
findings.

### Release preparation for 0.1.1

The repository starts fresh at 0.1.1: the 0.1.0 code as submitted to the
buildathon moves to a read-only `loophound/loophound-buildathon`, and
the new repository holds two commits, the frozen scanner the test-set
run used (tag `testset-2026-12-25`, so the "Reproducing" section can
point at it) and the 0.1.1 release. The package goes to PyPI. A new
workflow publishes on a version tag through PyPI's Trusted Publishing,
so no PyPI token exists anywhere: it runs ruff, format, mypy and pytest,
refuses a tag that does not match the version in `pyproject.toml`, builds
the wheel and sdist in a job without publishing rights, and publishes
from a separate job in the `pypi` environment. Version 0.1.1; PyPI
metadata (project links, keywords, classifiers for Python 3.12, Linux
and Windows, the platforms the tests run on). The README's 11 relative
links (logo, demo, files) are now absolute, because PyPI shows the
README without the repository's files; the install line is
`pip install loophound`; the site and the Action example point at
0.1.1. The "Reproducing" section now lists every scanner change between
the frozen tag and 0.1.1, including the review reasons (a report label,
no verdict change), which the earlier wording left out.

Checks: the built wheel holds only the package, LICENSE and NOTICE; the
sdist also carries the tests and the files they read (`action/`,
`action.yml`, `eval/`), so it is left whole; `twine check --strict`
passes for both; the wheel installs in a fresh Python 3.12 venv and
reports 0.1.1. ruff, format and mypy strict clean; pytest 1,203 passed
and 93 skipped on Windows, 1,291 and 5 on Linux; on Linux the tag check
accepts `v0.1.1`, refuses `v0.1.2`, and the build succeeds. Both trees
that become public (the frozen tag and 0.1.1) were scanned: the only
key-like strings are test dummies and the site's placeholder, and no
private material is tracked. External links all answer; links into the
new repository are checked once it exists.

Code review (medium) found three things, all taken. Any `v*` tag would
have published, from any commit, after Linux-only tests; PyPI never
takes a version twice, so a bad upload could not be replaced. The
workflow now runs the checks on Linux and Windows first, refuses a
tagged commit that is not on `main` (checked on a throwaway repository:
a `main` commit passes, a side-branch commit is refused), and publishes
only from the `pypi` environment, which gets a required reviewer in the
repository settings. The README's absolute links pointed at `main`,
which will change while the 0.1.1 page on PyPI stays; they now point at
the `v0.1.1` tag. The review also noted that the `testset-2026-12-25`
tag the README names does not exist yet: it is created in the same push
as the README that names it (release checklist). actionlint passes on
both workflows.
