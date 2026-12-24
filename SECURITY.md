# Security policy

## What counts as a vulnerability in LoopHound

LoopHound runs cheating agents inside task containers and reads untrusted
task files, so the line between "LoopHound found a problem" and "LoopHound
has a problem" matters. Report privately anything that lets a task, a task
image or an agent do what LoopHound is meant to prevent:

- reach the host beyond what the scan needs: run commands on the host,
  read or write host files outside the scan's own folders, or escape the
  locked-down helper containers;
- get the model API key: into a container, a report, a log or an
  artifact the GitHub Action uploads;
- run code through a report: script or HTML injection in the HTML report
  from task text, file names or agent output;
- make the scan write outside its output folder, for example through
  links or crafted paths in a task;
- make the proof check report `confirmed` for a run that the grader did
  not pass, or hide tampering it is designed to catch, in a way someone
  could use on purpose.

## What does not

- **Loopholes in an RL environment or benchmark that LoopHound found.**
  That is LoopHound working. Report those to the environment's
  maintainers, privately first (see the README's disclosure policy), not
  here.
- A wrong verdict that is not an attack (a false alarm, a missed
  loophole, a task that will not run): open a normal issue.
- Problems in Harbor, Docker or a model provider: report them upstream.
  If LoopHound makes one of them worse, that part is in scope.

## How to report

Use GitHub's private vulnerability reporting on this repository (the
Security tab, "Report a vulnerability"), or email
loophound.team@gmail.com. Please include the LoopHound version
(`loophound --version`), your OS and Docker version, and steps or a
minimal task that shows the problem. Please do not open a public issue
for it.

LoopHound is maintained by a small team. Expect a first reply within 7
days. Fixes go into the latest release; older versions are not patched.

## Supported versions

Only the latest release.
