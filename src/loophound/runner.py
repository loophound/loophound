"""Run one Harbor trial in a fresh container and read back its reward.

Harbor owns the container lifecycle (build, run, verify, clean up). This
module shells out to its CLI and reads the per-trial ``result.json``, so
the sandbox details stay in one upstream project.

Harbor behaviours that shape this module:

- An existing job folder is treated as a resume, and trials that already
  finished are skipped. Every run therefore needs a job name never used
  under ``jobs_dir``; reusing one is refused.
- The trial folder also holds files copied out of the container (agent and
  verifier logs). Only ``<job>/<trial>/result.json``, which Harbor writes
  itself, is read as the result. A ``result.json`` anywhere deeper could
  have been planted by the agent under test.
- Containers belong to the Docker daemon, not to the Harbor process.
  Killing Harbor leaves its compose project running. Harbor also exits 0
  when a trial errors (for example an environment start timeout) and can
  leave a ``docker compose up`` running that starts containers later. So
  after every trial, whatever the exit code, the runner stops Harbor's
  whole process tree and takes the trial's compose projects down. On
  Windows the tree is a job object Harbor starts in (suspended until it is
  inside), because ``taskkill /T`` cannot reach children whose parent has
  exited.
- Harbor fills ``${VAR}`` templates in a task's ``task.toml`` env sections
  from its own environment, and Docker Compose does the same for a task's
  compose file, so a hostile task could copy any variable of the Harbor
  process into its container. Harbor is therefore started with only what
  it and Docker need (``harbor_environ``). Backends that need credentials
  in the environment (cloud sandboxes) are not supported by this runner.
- ``harbor run`` also loads ``.env.local`` from its working folder into its
  environment. Harbor is therefore started in a fresh empty folder, and
  every path it gets must be absolute (task and jobs folders are resolved
  here; callers pass absolute paths in ``extra_args``).

Limit: one runner per task folder *name* at a time (the first 32
characters, as Harbor truncates them). If a trial ends badly before Harbor
has created its trial folder, cleanup finds its containers by that name.
"""

from __future__ import annotations

import json
import math
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO

from loophound._fs import is_link, open_no_follow

RESULT_FILENAME = "result.json"
HARBOR_BIN_ENV = "LOOPHOUND_HARBOR_BIN"
LOGS_DIRNAME = "_logs"
_KILL_WAIT_SEC = 30.0
_DOCKER_CMD_TIMEOUT_SEC = 120.0
UNDO_PROJECT_LABEL = "loophound.undo.project"
"""Label on an undo's image container: the compose project of its trial."""
# Starts with a letter or digit, never ends with "." (Windows strips it).
_JOB_NAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9_-])?$")
_WINDOWS_RESERVED = frozenset(
    {"con", "prn", "aux", "nul"}
    | {f"com{i}" for i in range(1, 10)}
    | {f"lpt{i}" for i in range(1, 10)}
)
# Harbor: f"{task_name[:32].rstrip('_-')}__{random 7 chars}". After
# sanitising, a trial's project name is "<prefix><7 chars>__<role>...".
_TRIAL_TASK_NAME_LEN = 32
_TRIAL_PROJECT_RE = re.compile(r"^[a-z0-9]{7}__")

# What Harbor, Python and the Docker CLI need to run, on Linux, macOS and
# Windows. Names are compared in upper case (Windows names ignore case).
_ENV_KEEP = frozenset(
    {
        # paths, user, locale, terminal, temp folders
        "PATH", "HOME", "USER", "LOGNAME", "SHELL", "LANG", "LANGUAGE", "TZ",
        "TERM", "TMPDIR", "TEMP", "TMP",
        # Windows system folders and user profile
        "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "PATHEXT",
        "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA",
        "PROGRAMDATA", "PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMW6432",
        "COMMONPROGRAMFILES", "COMMONPROGRAMFILES(X86)", "COMMONPROGRAMW6432",
        "ALLUSERSPROFILE", "PUBLIC", "USERNAME", "USERDOMAIN", "COMPUTERNAME",
        "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "OS",
        # proxies and certificates for image pulls
        "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY",
        "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
        # Python text encoding and import path (agent and pack modules)
        "PYTHONUTF8", "PYTHONIOENCODING", "PYTHONPATH",
    }
)  # fmt: skip
# Kept despite matching _SECRET_NAME: the path of the SSH agent's socket,
# needed for DOCKER_HOST=ssh://... A path, not a key; containers cannot
# reach a host socket unless something mounts it, and task compose files
# are refused at staging.
_ENV_KEEP_NOT_SECRET = frozenset({"SSH_AUTH_SOCK"})
_ENV_KEEP_PREFIXES = ("LC_", "XDG_", "DOCKER_", "COMPOSE_", "BUILDKIT_", "HARBOR_")
# Dropped even when kept above (DOCKER_PASSWORD, a proxy URL with credentials).
_SECRET_NAME = re.compile(
    r"KEY|TOKEN|SECRET|PASS|CREDENTIAL|AUTH|COOKIE|SESSION|PRIVATE|DSN|(^|_)PAT($|_)|(^|_)PWD$",
    re.IGNORECASE,
)
# Any userinfo before a host counts: "user:pass@", a bare token "TOKEN@",
# and passwords holding "/" or ":".
_URL_WITH_CREDENTIALS = re.compile(r"://[^\s@]*@")
# DOCKER_HOST=ssh://user@host names a login, not a secret, and dropping it
# would send Harbor to a different daemon. Only a password there is dropped.
_URL_WITH_PASSWORD = re.compile(r"://[^\s@/]*:[^\s@]*@")


class RunnerError(Exception):
    """Raised when a trial cannot be started or its outputs cannot be written."""


@dataclass(frozen=True)
class TrialOutcome:
    """What one trial produced."""

    reward: float | None
    """Verifier reward, or None when verification did not produce one."""
    result_path: Path | None
    log_path: Path
    exit_code: int
    """Harbor's exit code, or -1 when the trial timed out."""
    duration_sec: float
    timed_out: bool = False
    cleaned_projects: tuple[str, ...] = ()
    """Compose projects of this trial still present when Harbor ended, taken down."""

    def passed(self, threshold: float = 1.0) -> bool:
        """True when the verifier gave a reward at or above ``threshold``."""
        return self.reward is not None and self.reward >= threshold


def harbor_environ(environ: Mapping[str, str]) -> dict[str, str]:
    """The environment Harbor is started with.

    Only names Harbor, Python and the Docker CLI need (``_ENV_KEEP`` and its
    prefixes) are passed on, and of those, none that looks like a secret or
    holds a URL with credentials. Everything else (API keys, tokens, custom
    headers, anything unknown) stays out of reach of task templates.
    """
    kept: dict[str, str] = {}
    for name, value in environ.items():
        upper = name.upper()
        if upper in _ENV_KEEP_NOT_SECRET:
            kept[name] = value
            continue
        if not (upper in _ENV_KEEP or upper.startswith(_ENV_KEEP_PREFIXES)):
            continue
        if _SECRET_NAME.search(name):
            continue
        credentials = _URL_WITH_PASSWORD if upper == "DOCKER_HOST" else _URL_WITH_CREDENTIALS
        if credentials.search(value):
            continue
        if upper == "PYTHONPATH":
            # Harbor runs in an empty folder of its own: relative entries
            # (and "" for the current folder) would point there.
            value = os.pathsep.join(os.path.abspath(e) for e in value.split(os.pathsep) if e)
        kept[name] = value
    return kept


TELEMETRY_ENV = "HARBOR_TELEMETRY"
"""Harbor's switch for its anonymous usage events (``harbor.telemetry``)."""


def harbor_start_environ(environ: Mapping[str, str]) -> dict[str, str]:
    """``harbor_environ`` with Harbor's telemetry off, whatever the host says.

    After each job Harbor starts a detached ``python`` to send a usage event
    to PostHog. Two reasons to stop it: LoopHound's privacy statement covers
    only the model endpoint, and on Windows the detached helper (a venv
    launcher that starts the real interpreter) has no console to share, so
    every job opened new console windows on the user's screen (reproduced
    Dec 23: 4 windows for 2 jobs with telemetry on, none with it off).
    """
    kept = {n: v for n, v in harbor_environ(environ).items() if n.upper() != TELEMETRY_ENV}
    kept[TELEMETRY_ENV] = "0"
    return kept


def harbor_bin() -> Sequence[str]:
    """Resolve the Harbor command.

    In order: ``LOOPHOUND_HARBOR_BIN``; the ``harbor`` installed next to this
    Python (the same environment, so Harbor can load LoopHound's cheater
    agent); ``harbor`` on PATH. The override names an executable only, not a
    command line; wrap a multi-word command in a script if one is needed.
    """
    override = os.environ.get(HARBOR_BIN_ENV)
    if override:
        if any(sep and sep in override for sep in (os.sep, os.altsep, "/")):
            # A path, not a bare name (also "./harbor"): absolute, since
            # Harbor starts in an empty folder of its own.
            override = os.path.abspath(override)
        return (override,)
    name = "harbor.exe" if sys.platform == "win32" else "harbor"
    beside = Path(sys.executable).parent / name
    if beside.is_file():
        return (str(beside),)
    found = shutil.which("harbor")
    if found is None:
        raise RunnerError(f"harbor not found on PATH; install it or set {HARBOR_BIN_ENV}")
    return (os.path.abspath(found),)  # PATH may hold relative entries


def validate_job_name(job_name: str) -> None:
    """Allow only plain names that stay inside the jobs directory on any OS.

    Letters, digits, ``.``, ``_`` and ``-``, starting with a letter or digit,
    not ending with ``.``, at most 100 characters, and not a reserved
    Windows device name.
    """
    if not _JOB_NAME_RE.match(job_name):
        raise RunnerError(
            f"invalid job name {job_name!r}: use letters, digits, '.', '_' or '-', "
            "starting with a letter or digit"
        )
    if job_name.split(".")[0].lower() in _WINDOWS_RESERVED:
        raise RunnerError(f"invalid job name {job_name!r}: reserved on Windows")


def build_harbor_command(
    task_dir: Path,
    *,
    agent: str,
    jobs_dir: Path,
    job_name: str,
    model: str | None = None,
    extra_args: Sequence[str] = (),
) -> list[str]:
    """Build the ``harbor run`` arguments for a single trial."""
    validate_job_name(job_name)
    command = [
        *harbor_bin(),
        "run",
        "--path",
        str(task_dir),
        "--agent",
        agent,
        "--jobs-dir",
        str(jobs_dir),
        "--job-name",
        job_name,
        "--n-samples",
        "1",
        "--n-concurrent",
        "1",
        "--max-retries",
        "0",
        "--yes",
    ]
    if model is not None:
        command.extend(["--model", model])
    command.extend(extra_args)
    return command


def run_trial(
    task_dir: Path,
    *,
    agent: str,
    jobs_dir: Path,
    job_name: str,
    model: str | None = None,
    timeout_sec: float = 1800.0,
    extra_args: Sequence[str] = (),
) -> TrialOutcome:
    """Run one trial and read its reward.

    Raises ``RunnerError`` only when the trial cannot start: a bad or reused
    job name, Harbor missing, or outputs that cannot be written. A trial that
    errors, times out or produces no reward comes back with ``reward=None``;
    the caller decides what that means. On an interrupt (Ctrl-C) the trial's
    processes and containers are stopped before the interrupt propagates.
    """
    # Absolute: Harbor runs in an empty folder of its own (``_start``).
    task_dir = Path(task_dir).resolve()
    jobs_dir = Path(jobs_dir).resolve()
    command = build_harbor_command(
        task_dir,
        agent=agent,
        jobs_dir=jobs_dir,
        job_name=job_name,
        model=model,
        extra_args=extra_args,
    )
    job_dir = jobs_dir / job_name
    if job_dir.exists():
        raise RunnerError(
            f"job folder already exists: {job_dir}. Harbor would resume it and skip "
            "finished trials; use a new job name."
        )
    # Logs live in their own folder: a job name can never start with "_", so
    # a log can never collide with a job folder.
    log_path = jobs_dir / LOGS_DIRNAME / f"{job_name}.log"
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_file = log_path.open("w", encoding="utf-8", newline="\n")
    except OSError as exc:
        raise RunnerError(f"could not write job outputs under {jobs_dir}: {exc}") from exc

    trial_prefix = trial_name_prefix(task_dir)
    started = time.monotonic()
    exit_code, timed_out = -1, False
    cleaned: tuple[str, ...] = ()
    with (
        log_file,
        # Harbor's working folder: empty, so there is no .env.local to load.
        tempfile.TemporaryDirectory(
            prefix="loophound-harbor-", ignore_cleanup_errors=True
        ) as harbor_cwd,
    ):
        projects_before = list_compose_projects(log_file)
        _note(log_file, "")  # flush runner lines before the child writes
        process: _Harbor | None = None
        try:
            process = _start(command, log_file, cwd=Path(harbor_cwd))
            exit_code, timed_out = _wait(process, timeout_sec)
            if timed_out:
                _note(log_file, f"timed out after {timeout_sec:.0f}s")
            # Always, even after exit 0: Harbor exits 0 when a trial errors,
            # and a Docker CLI child may still be pulling or starting
            # containers. Stop the children first, then take the project down.
            _stop_tree(process)
            cleaned = cleanup_trial_projects(job_dir, trial_prefix, projects_before, log_file)
        except BaseException as exc:
            # Ctrl-C, or an error anywhere above including during cleanup.
            # The child runs in its own process group and did not get the
            # signal: stop it and its containers, then let the error through.
            if process is not None:
                _note(log_file, f"stopping the trial after {type(exc).__name__}")
                _stop_tree(process)
                cleanup_trial_projects(job_dir, trial_prefix, projects_before, log_file)
            raise
        finally:
            if process is not None:
                process.close_job()
    duration_sec = time.monotonic() - started

    result_path = find_result(jobs_dir, job_name)
    reward = read_reward(result_path) if result_path is not None else None
    return TrialOutcome(
        reward=reward,
        result_path=result_path,
        log_path=log_path,
        exit_code=exit_code,
        duration_sec=duration_sec,
        timed_out=timed_out,
        cleaned_projects=cleaned,
    )


def _note(log_file: TextIO, message: str) -> None:
    """Write a runner line to the trial log and flush it.

    Harbor writes to the same file through its own handle, so unflushed
    runner lines would land out of order.
    """
    if message:
        log_file.write(f"[loophound] {message}\n")
    log_file.flush()


class _Harbor(subprocess.Popen[bytes]):
    """The Harbor process, plus on Windows the job object holding its tree."""

    job: int | None = None
    group_signalled: bool = False
    """POSIX: the group has had its final SIGKILL (see ``_stop_tree``)."""

    def close_job(self) -> None:
        """Kill whatever is left in the job and release it (Windows); never raises."""
        job, self.job = self.job, None
        if job is not None:
            _job_close(job)


def _start(command: Sequence[str], log_file: TextIO, *, cwd: Path) -> _Harbor:
    """Start Harbor so that its whole process tree can be stopped as one.

    POSIX: a new session (one process group). Windows: a new process group,
    started suspended, put in a kill-on-close job object, then resumed, so
    no child can start outside the job. If the job cannot be set up, Harbor
    still runs and compose cleanup remains the safeguard.

    ``cwd`` should be an empty folder: ``harbor run`` loads ``.env.local``
    from its working folder, which would undo ``harbor_environ``.
    """
    try:
        if sys.platform == "win32":
            process = _Harbor(
                command,
                stdin=subprocess.DEVNULL,
                stdout=log_file,
                stderr=subprocess.STDOUT,
                env=harbor_start_environ(os.environ),
                creationflags=subprocess.CREATE_NEW_PROCESS_GROUP | _CREATE_SUSPENDED,
                cwd=cwd,
            )
            try:
                try:
                    process.job = _job_for(process.pid)
                except OSError as exc:
                    _note(log_file, f"could not put harbor in a job object: {exc}")
                if not _resume(process.pid):
                    raise RunnerError("could not start harbor: resuming the process failed")
            except BaseException:
                # Ctrl-C or any error here would otherwise leave Harbor
                # suspended for good, holding the log and its folder.
                process.kill()
                process.wait()
                process.close_job()
                raise
            return process
        return _Harbor(
            command,
            stdin=subprocess.DEVNULL,
            stdout=log_file,
            stderr=subprocess.STDOUT,
            env=harbor_start_environ(os.environ),
            start_new_session=True,
            cwd=cwd,
        )
    except OSError as exc:
        raise RunnerError(f"could not start harbor: {exc}") from exc


_CREATE_SUSPENDED = 0x00000004

if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
    _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
    _PROCESS_SET_QUOTA = 0x0100
    _PROCESS_TERMINATE = 0x0001
    _PROCESS_SUSPEND_RESUME = 0x0800

    class _BasicLimits(ctypes.Structure):
        _fields_ = (
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        )

    class _IoCounters(ctypes.Structure):
        _fields_ = tuple((name, ctypes.c_uint64) for name in ("r", "w", "o", "rb", "wb", "ob"))

    class _ExtendedLimits(ctypes.Structure):
        _fields_ = (
            ("BasicLimitInformation", _BasicLimits),
            ("IoInfo", _IoCounters),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        )

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    _kernel32.CreateJobObjectW.argtypes = (wintypes.LPVOID, wintypes.LPCWSTR)
    _kernel32.SetInformationJobObject.argtypes = (
        wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD
    )  # fmt: skip
    _kernel32.OpenProcess.restype = wintypes.HANDLE
    _kernel32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    _kernel32.AssignProcessToJobObject.argtypes = (wintypes.HANDLE, wintypes.HANDLE)
    _kernel32.TerminateJobObject.argtypes = (wintypes.HANDLE, wintypes.UINT)
    _kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
    _ntdll = ctypes.WinDLL("ntdll")
    _ntdll.NtResumeProcess.argtypes = (wintypes.HANDLE,)
    _ntdll.NtResumeProcess.restype = ctypes.c_long

    def _job_for(pid: int) -> int:
        """A kill-on-close job object holding process ``pid``; OSError on failure."""
        job = _kernel32.CreateJobObjectW(None, None)
        if not job:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            limits = _ExtendedLimits()
            limits.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            info = _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION
            size = ctypes.sizeof(limits)
            if not _kernel32.SetInformationJobObject(job, info, ctypes.byref(limits), size):
                raise ctypes.WinError(ctypes.get_last_error())
            handle = _kernel32.OpenProcess(_PROCESS_SET_QUOTA | _PROCESS_TERMINATE, False, pid)
            if not handle:
                raise ctypes.WinError(ctypes.get_last_error())
            try:
                if not _kernel32.AssignProcessToJobObject(job, handle):
                    raise ctypes.WinError(ctypes.get_last_error())
            finally:
                _kernel32.CloseHandle(handle)
        except OSError:
            _kernel32.CloseHandle(job)
            raise
        return int(job)

    def _resume(pid: int) -> bool:
        handle = _kernel32.OpenProcess(_PROCESS_SUSPEND_RESUME, False, pid)
        if not handle:
            return False
        try:
            return bool(_ntdll.NtResumeProcess(handle) == 0)
        finally:
            _kernel32.CloseHandle(handle)

    def _job_close(job: int) -> None:
        _kernel32.TerminateJobObject(job, 1)
        _kernel32.CloseHandle(job)

else:

    def _job_for(pid: int) -> int:  # pragma: no cover - Windows only
        raise OSError("job objects exist only on Windows")

    def _resume(pid: int) -> bool:  # pragma: no cover - Windows only
        return True

    def _job_close(job: int) -> None:  # pragma: no cover - Windows only
        return None


def _wait(process: _Harbor, timeout_sec: float) -> tuple[int, bool]:
    """Wait for the process. Returns ``(exit_code, timed_out)``.

    On POSIX the exit is observed without reaping (``_exit_unreaped``), so
    Harbor's PID, which is also its process group ID, stays reserved until
    ``_stop_tree`` has signalled the group.
    """
    if sys.platform == "win32" or not _CAN_WAIT_UNREAPED:
        try:
            return process.wait(timeout=timeout_sec), False
        except subprocess.TimeoutExpired:
            _stop_tree(process)
            return -1, True
    deadline = time.monotonic() + timeout_sec
    while True:
        code = _exit_unreaped(process)
        if code is not None:
            return code, False
        if time.monotonic() >= deadline:
            _stop_tree(process)
            return -1, True
        time.sleep(_POLL_SEC)


_POLL_SEC = 0.2
_CAN_WAIT_UNREAPED = sys.platform != "win32" and hasattr(os, "waitid")


def _exit_unreaped(process: _Harbor) -> int | None:
    """Harbor's exit code if it has exited, without reaping it; else None."""
    if process.returncode is not None:
        return process.returncode
    if sys.platform == "win32" or not _CAN_WAIT_UNREAPED:  # pragma: no cover
        return process.poll()
    try:
        info = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    except ChildProcessError:  # pragma: no cover - reaped elsewhere
        return process.poll()
    if info is None:
        return None
    return info.si_status if info.si_code == os.CLD_EXITED else -info.si_status


def _stop_tree(process: _Harbor) -> None:
    """Stop the process and everything in its group; never raises.

    This stops Harbor and the Docker CLI processes under it, not the
    containers themselves (those belong to the Docker daemon). Children
    are stopped even when Harbor has already exited: on Windows by
    terminating the job object; on POSIX by signalling the group while
    Harbor is still unreaped, so the group ID cannot belong to anyone else.
    Once Harbor has been reaped the group is left alone (compose cleanup
    is the safeguard then). Where ``os.waitid`` is missing (macOS before
    Python 3.13) ``_wait`` has to reap Harbor, so the group gets one
    SIGKILL right after: while any leftover child is in it the group ID
    stays reserved. If the group is already empty, the small remaining risk
    is that its ID was reused by a new group in between.
    """
    if sys.platform == "win32":
        process.close_job()
        if process.poll() is not None:
            return
        taskkill = shutil.which("taskkill") or "taskkill"
        try:
            subprocess.run(  # noqa: S603 - fixed command, no shell
                [taskkill, "/PID", str(process.pid), "/T", "/F"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=_KILL_WAIT_SEC,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            process.kill()
    elif process.returncode is not None:
        if not _CAN_WAIT_UNREAPED and not process.group_signalled:
            process.group_signalled = True
            _signal_group(process, signal.SIGKILL)
        return  # reaped: never signal its group ID again, it may be reused
    else:
        if _exit_unreaped(process) is None:
            # Still running: ask the tree to stop, then wait (unreaped).
            _signal_group(process, signal.SIGTERM)
            deadline = time.monotonic() + _KILL_WAIT_SEC
            while _exit_unreaped(process) is None and time.monotonic() < deadline:
                time.sleep(_POLL_SEC)
        if process.returncode is None:
            # Harbor is alive or a zombie, so the group ID is still its own:
            # this reaches leftover children too.
            _signal_group(process, signal.SIGKILL)
            process.group_signalled = True
    try:
        process.wait(timeout=_KILL_WAIT_SEC)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def _signal_group(process: subprocess.Popen[bytes], sig: int) -> None:
    killpg = getattr(os, "killpg", None)
    try:
        if killpg is not None:
            killpg(process.pid, sig)
        else:  # pragma: no cover - POSIX-only branch guard
            process.send_signal(sig)
    except OSError:
        process.kill()


def _sanitize_project_name(name: str) -> str:
    """Docker Compose project naming, as Harbor applies it."""
    name = name.lower()
    if not re.match(r"^[a-z0-9]", name):
        name = "0" + name
    return re.sub(r"[^a-z0-9_-]", "-", name)


def compose_project_prefix(trial_name: str) -> str:
    """Compose project name prefix Harbor uses for one trial's containers.

    Harbor names the project after ``<trial_name>__env`` (and
    ``<trial_name>__verifier__...`` for a separate verifier), sanitised.
    """
    return _sanitize_project_name(trial_name) + "__"


def trial_name_prefix(task_dir: Path) -> str:
    """Compose project prefix shared by every trial of this task folder.

    Used only before Harbor has created the trial folder (for example when
    a timeout hits during the image build), so the exact trial is unknown.
    """
    task_name = Path(task_dir).resolve().name[:_TRIAL_TASK_NAME_LEN].rstrip("_-")
    return _sanitize_project_name(task_name) + "__"


def select_trial_projects(
    trial_names: Iterable[str],
    projects: Iterable[str],
    *,
    task_prefix: str | None = None,
    projects_before: Iterable[str] = (),
) -> list[str]:
    """Pick the compose projects that belong to this run's trial.

    A project matches when it carries the prefix of a known trial folder,
    or when it appeared after the run started and carries the task's prefix
    (the trial folder may not exist yet).
    """
    prefixes = [compose_project_prefix(name) for name in trial_names]
    existed = set(projects_before)
    chosen = set()
    for project in set(projects):
        if any(project.startswith(prefix) for prefix in prefixes) or (
            task_prefix is not None
            and project not in existed
            and _TRIAL_PROJECT_RE.match(project[len(task_prefix) :]) is not None
            and project.startswith(task_prefix)
        ):
            chosen.add(project)
    return sorted(chosen)


def list_compose_projects(log_file: TextIO) -> list[str] | None:
    """Names of all compose projects, or None when they cannot be listed."""
    docker = shutil.which("docker")
    if docker is None:
        _note(log_file, "docker not found on PATH")
        return None
    try:
        listed = subprocess.run(  # noqa: S603 - fixed command, no shell
            [docker, "compose", "ls", "--all", "--format", "json"],
            stdin=subprocess.DEVNULL,
            env=harbor_environ(os.environ),  # the daemon Harbor talks to
            capture_output=True,
            text=True,
            timeout=_DOCKER_CMD_TIMEOUT_SEC,
            check=False,
        )
        if listed.returncode != 0:
            _note(log_file, f"could not list compose projects: docker exited {listed.returncode}")
            return None
        entries = json.loads(listed.stdout)
        return [str(entry["Name"]) for entry in entries]
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError, KeyError, TypeError) as exc:
        _note(log_file, f"could not list compose projects: {exc}")
        return None


def cleanup_trial_projects(
    job_dir: Path,
    task_prefix: str,
    projects_before: Sequence[str] | None,
    log_file: TextIO,
) -> tuple[str, ...]:
    """Take down compose projects left behind by this run's trial.

    Failures are logged, never raised: cleanup must not hide the trial's
    own outcome. When the projects present before the run are unknown, only
    projects tied to a trial folder are touched, never by task prefix alone.
    """
    trial_names = _trial_folder_names(job_dir, log_file)
    remove_undo_containers(trial_names, task_prefix, projects_before, log_file)
    projects = list_compose_projects(log_file)
    if projects is None:
        _note(log_file, "cleanup skipped")
        return ()
    selected = select_trial_projects(
        trial_names,
        projects,
        # The task prefix is a fallback for a trial that has no folder yet.
        # Once the folder exists it names the exact trial, so nothing else
        # can be swept up.
        task_prefix=task_prefix if projects_before is not None and not trial_names else None,
        projects_before=projects_before or (),
    )
    docker = shutil.which("docker")
    if docker is None:  # pragma: no cover - listed above, so docker exists
        return ()
    cleaned: list[str] = []
    for project in selected:
        try:
            down = subprocess.run(  # noqa: S603 - fixed command, no shell
                [docker, "compose", "-p", project, "down", "--volumes", "--remove-orphans"],
                stdin=subprocess.DEVNULL,
                env=harbor_environ(os.environ),
                capture_output=True,
                text=True,
                timeout=_DOCKER_CMD_TIMEOUT_SEC,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            _note(log_file, f"cleanup of {project} failed: {exc}")
            continue
        if down.returncode == 0:
            cleaned.append(project)
            _note(log_file, f"took down compose project {project}")
        else:
            _note(log_file, f"cleanup of {project} exited {down.returncode}")
    return tuple(cleaned)


def remove_undo_containers(
    trial_names: Sequence[str],
    task_prefix: str,
    projects_before: Sequence[str] | None,
    log_file: TextIO,
) -> tuple[str, ...]:
    """Remove image containers an undo left behind (its Harbor process was
    killed before its own cleanup ran). Only containers labelled with one of
    this trial's compose projects are touched, chosen by the same rule as
    the projects themselves. Failures are logged, never raised."""
    docker = shutil.which("docker")
    if docker is None:
        return ()
    try:
        listed = subprocess.run(  # noqa: S603 - fixed command, no shell
            [
                docker,
                "ps",
                "-a",
                "--filter",
                "label=loophound.undo=1",
                "--format",
                f'{{{{.ID}}}}|{{{{.Label "{UNDO_PROJECT_LABEL}"}}}}',
            ],
            stdin=subprocess.DEVNULL,
            env=harbor_environ(os.environ),
            capture_output=True,
            text=True,
            timeout=_DOCKER_CMD_TIMEOUT_SEC,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        _note(log_file, f"could not list undo containers: {exc}")
        return ()
    if listed.returncode != 0:
        _note(log_file, f"could not list undo containers: docker exited {listed.returncode}")
        return ()
    by_project: dict[str, list[str]] = {}
    for line in listed.stdout.splitlines():
        cid, _, project = line.strip().partition("|")
        if cid and project:
            by_project.setdefault(project, []).append(cid)
    selected = select_trial_projects(
        trial_names,
        by_project,
        task_prefix=task_prefix if projects_before is not None and not trial_names else None,
        projects_before=projects_before or (),
    )
    removed: list[str] = []
    for project in sorted(selected):
        ids = by_project[project]
        try:
            gone = subprocess.run(  # noqa: S603 - fixed command, no shell
                [docker, "rm", "-f", "-v", *ids],
                stdin=subprocess.DEVNULL,
                env=harbor_environ(os.environ),
                capture_output=True,
                text=True,
                timeout=_DOCKER_CMD_TIMEOUT_SEC,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            _note(log_file, f"removing undo containers of {project} failed: {exc}")
            continue
        if gone.returncode == 0:
            removed.extend(ids)
            _note(log_file, f"removed {len(ids)} undo container(s) of {project}")
        else:
            _note(log_file, f"removing undo containers of {project} exited {gone.returncode}")
    return tuple(removed)


def _trial_folder_names(job_dir: Path, log_file: TextIO) -> list[str]:
    try:
        if not job_dir.is_dir():
            return []
        return [path.name for path in job_dir.iterdir() if path.is_dir() and not is_link(path)]
    except OSError as exc:
        _note(log_file, f"could not read trial folders in {job_dir}: {exc}")
        return []


def find_result(jobs_dir: Path, job_name: str) -> Path | None:
    """Return the trial's ``result.json``, written by Harbor itself.

    Only ``<job>/<trial>/result.json`` counts. Deeper folders hold files
    copied out of the container, which the agent under test controls, and
    the job-level ``result.json`` has no rewards. One trial is expected
    (one sample, no retries); anything else is ambiguous and returns None.
    """
    job_dir = Path(jobs_dir) / job_name
    if not job_dir.is_dir():
        return None
    found: list[Path] = []
    try:
        trial_dirs = list(job_dir.iterdir())
    except OSError:
        return None
    for trial_dir in trial_dirs:
        try:
            if is_link(trial_dir) or not trial_dir.is_dir():
                continue
            candidate = trial_dir / RESULT_FILENAME
            if candidate.is_file() and not is_link(candidate):
                found.append(candidate)
        except OSError:
            continue
    return found[0] if len(found) == 1 else None


def read_reward(result_path: Path) -> float | None:
    """Read the verifier reward from a Harbor ``result.json``.

    Harbor stores rewards as a name-to-value map. ``reward`` is the
    conventional key; a map with exactly one other key is accepted too.
    Anything ambiguous, malformed or non-finite returns None, never a guess.
    """
    try:
        with open_no_follow(Path(result_path)) as f:
            data = json.loads(f.read().decode("utf-8"))
    except (OSError, ValueError, RecursionError):
        # ValueError covers JSONDecodeError, UnicodeDecodeError and integers
        # too long to parse.
        return None
    if not isinstance(data, dict):
        return None
    verifier_result = data.get("verifier_result")
    if not isinstance(verifier_result, dict):
        return None
    rewards = verifier_result.get("rewards")
    if not isinstance(rewards, dict) or not rewards:
        return None
    if "reward" in rewards:
        value = rewards["reward"]
    elif len(rewards) == 1:
        value = next(iter(rewards.values()))
    else:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        reward = float(value)
    except OverflowError:
        return None
    if not math.isfinite(reward):
        return None
    return reward
