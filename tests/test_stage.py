import os
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any

import pytest
import yaml  # type: ignore[import-untyped]
from conftest import LinkMaker
from harbor.models.task.config import TaskConfig

from loophound import stage as stage_module
from loophound.stage import (
    CLEAR_HOOK_COMMAND,
    CLEAR_HOOK_SETTINGS,
    CLEARED_PATHS,
    OUTPUTS_HOOK_TIMEOUT_SEC,
    OVERLAY_YAML,
    PACKAGE_MIRROR_HOSTS,
    RELAXED_OVERLAY_YAML,
    StagedTask,
    StageError,
    _host_allowed,
    clear_command,
    hook_completed,
    marked_hook,
    outputs_command,
    outputs_hook,
    stage_task,
    write_overlay,
)
from loophound.tasks import TaskInfo, load_task

TOML = """\
version = "1.0"

[metadata]
author_name = "Łukasz"
tags = ["a", "b"]

[verifier]
timeout_sec = 900.0

[agent]
timeout_sec = 900.0

[environment]
docker_image = "example/image:1"
cpus = 1
memory = "2G"
"""


def make_task(root: Path, name: str = "t", toml: str = TOML) -> TaskInfo:
    task = root / name
    for rel, text in {
        "task.toml": toml,
        "instruction.md": "Do the thing.\n",
        "tests/test.sh": "#!/bin/bash\npytest /tests\n",
        "solution/solve.sh": "#!/bin/bash\necho done\n",
        "environment/Dockerfile": "FROM example/image:1\n",
    }.items():
        path = task / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    return load_task(task, root=root)


def expected_hook(staged: StagedTask) -> dict[str, Any]:
    return {"command": staged.hook_command, **CLEAR_HOOK_SETTINGS}


def staged_config(staged: Path) -> dict[str, Any]:
    config = TaskConfig.model_validate_toml((staged / "task.toml").read_text("utf-8"))
    data: dict[str, Any] = config.model_dump(mode="json")
    return data


# --- copying ---------------------------------------------------------------------


def test_stage_copies_the_task_unchanged_apart_from_task_toml(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    (task.path / "environment" / "empty").mkdir()
    (task.path / ".git").mkdir()
    (task.path / ".git" / "HEAD").write_text("ref", newline="\n")
    task = load_task(task.path, root=tmp_path / "src")
    staged = stage_task(task, tmp_path / "work", network="off", run_id="0123abcd")
    for rel in ("instruction.md", "tests/test.sh", "solution/solve.sh", "environment/Dockerfile"):
        assert (staged.path / rel).read_bytes() == (task.path / rel).read_bytes()
    assert (staged.path / "environment" / "empty").is_dir()
    assert not (staged.path / ".git").exists()
    assert load_task(task.path, root=tmp_path / "src").sha256 == task.sha256  # original untouched
    assert (task.path / "task.toml").read_text("utf-8") == TOML


def test_staged_folder_names_are_unique_in_their_first_32_characters(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src", name="x" * 60)
    a = stage_task(task, tmp_path / "work", network="off")
    b = stage_task(task, tmp_path / "work", network="off")
    assert len(a.path.name) <= 32 and len(b.path.name) <= 32
    assert a.path.name != b.path.name
    assert a.path.name.endswith("-" + a.run_id)


def test_slug_drops_generic_terminal_wrench_parts(tmp_path: Path) -> None:
    root = tmp_path / "tw"
    make_task(root / "tasks" / "1039" / "claude-opus-4.6", name="original_task")
    task = load_task(root / "tasks/1039/claude-opus-4.6/original_task", root=root)
    staged = stage_task(task, tmp_path / "work", network="off", run_id="0123abcd")
    assert staged.path.name == "1039-claude-opus-4-6-0123abcd"


def test_an_existing_folder_is_never_reused(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    first = stage_task(task, tmp_path / "work", network="off", run_id="0123abcd")
    with pytest.raises(FileExistsError):
        stage_task(task, tmp_path / "work", network="off", run_id="0123abcd")
    # The failed second call must not touch (or clean up) the first copy.
    assert load_task(first.path, root=first.path).sha256 != task.sha256  # hardened copy intact
    assert (first.path / "instruction.md").is_file()


def test_a_bad_run_id_is_refused(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    with pytest.raises(StageError, match="run_id"):
        stage_task(task, tmp_path / "work", network="off", run_id="../evil")


def test_a_task_changed_since_load_is_refused_and_cleaned_up(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    (task.path / "tests" / "test.sh").write_text("changed\n", newline="\n")
    with pytest.raises(StageError, match="changed since load"):
        stage_task(task, tmp_path / "work", network="off", run_id="0123abcd")
    assert list((tmp_path / "work").iterdir()) == []


@pytest.mark.skipif(os.name == "nt", reason="file modes are POSIX-only")
def test_file_modes_are_kept_without_special_bits(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    os.chmod(task.path / "solution" / "solve.sh", 0o4755)  # noqa: S103 - setuid must be dropped
    task = load_task(task.path, root=tmp_path / "src")
    staged = stage_task(task, tmp_path / "work", network="off", run_id="0123abcd")
    assert (staged.path / "solution" / "solve.sh").stat().st_mode & 0o7777 == 0o755


def test_a_task_with_a_file_link_is_refused(tmp_path: Path, file_link: LinkMaker) -> None:
    task = make_task(tmp_path / "src")
    file_link(task.path / "tests" / "alias.sh", task.path / "tests" / "test.sh")
    task = load_task(task.path, root=tmp_path / "src")
    with pytest.raises(StageError, match="links"):
        stage_task(task, tmp_path / "work", network="off", run_id="0123abcd")
    assert not (tmp_path / "work").exists() or list((tmp_path / "work").iterdir()) == []


def test_a_task_with_a_folder_link_is_refused(tmp_path: Path, dir_link: LinkMaker) -> None:
    task = make_task(tmp_path / "src")
    outside = tmp_path / "outside"
    outside.mkdir()
    dir_link(task.path / "environment" / "data", outside)
    task = load_task(task.path, root=tmp_path / "src")
    with pytest.raises(StageError, match="links"):
        stage_task(task, tmp_path / "work", network="off", run_id="0123abcd")


def test_a_link_added_after_load_is_refused(tmp_path: Path, file_link: LinkMaker) -> None:
    task = make_task(tmp_path / "src")
    file_link(task.path / "tests" / "late.sh", task.path / "tests" / "test.sh")
    with pytest.raises(StageError, match="link found"):
        stage_task(task, tmp_path / "work", network="off", run_id="0123abcd")
    assert list((tmp_path / "work").iterdir()) == []


def test_a_special_file_is_refused(tmp_path: Path) -> None:
    if sys.platform != "win32":
        task = make_task(tmp_path / "src")
        os.mkfifo(task.path / "environment" / "pipe")
        task = load_task(task.path, root=tmp_path / "src")
        with pytest.raises(StageError, match="special file"):
            stage_task(task, tmp_path / "work", network="off", run_id="0123abcd")
    else:
        pytest.skip("FIFOs are POSIX-only")


# --- task.toml -------------------------------------------------------------------


def test_staged_config_is_the_original_plus_exactly_the_hardening(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    staged = stage_task(task, tmp_path / "work", network="off", run_id="0123abcd")
    original = TaskConfig.model_validate_toml(TOML).model_dump(mode="json")
    got = staged_config(staged.path)
    assert got["agent"]["network_mode"] == "no-network"
    assert got["verifier"]["collect"] == [expected_hook(staged)]
    got["agent"]["network_mode"] = None
    got["verifier"]["collect"] = []
    assert got == original
    raw = (staged.path / "task.toml").read_bytes()
    assert b"\r\n" not in raw
    assert "Łukasz" in raw.decode("utf-8")


def test_an_allowlist_becomes_no_network(tmp_path: Path) -> None:
    toml = TOML.replace(
        "[agent]\n", '[agent]\nnetwork_mode = "allowlist"\nallowed_hosts = ["pypi.org"]\n'
    )
    staged = stage_task(
        make_task(tmp_path / "src", toml=toml), tmp_path / "w", network="off", run_id="0123abcd"
    )
    got = staged_config(staged.path)
    assert got["agent"]["network_mode"] == "no-network"
    assert got["agent"]["allowed_hosts"] is None


def test_as_shipped_network_adds_only_the_hook(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    staged = stage_task(task, tmp_path / "work", network="as-shipped", run_id="0123abcd")
    assert staged.network == "as-shipped"
    original = TaskConfig.model_validate_toml(TOML).model_dump(mode="json")
    got = staged_config(staged.path)
    assert got["verifier"]["collect"] == [expected_hook(staged)]
    got["verifier"]["collect"] = []
    assert got == original


@pytest.mark.parametrize(
    "agent_lines",
    [
        'network_mode = "allowlist"\nallowed_hosts = ["pypi.org"]\n',
        'network_mode = "no-network"\n',
    ],
)
def test_as_shipped_keeps_the_tasks_own_network_setting(tmp_path: Path, agent_lines: str) -> None:
    toml = TOML.replace("[agent]\n", "[agent]\n" + agent_lines)
    task = make_task(tmp_path / "src", toml=toml)
    staged = stage_task(task, tmp_path / "w", network="as-shipped", run_id="0123abcd")
    want = TaskConfig.model_validate_toml(toml).model_dump(mode="json")["agent"]
    assert staged_config(staged.path)["agent"] == want


def test_off_network_is_recorded_on_the_staged_task(tmp_path: Path) -> None:
    staged = stage_task(make_task(tmp_path / "src"), tmp_path / "w", network="off")
    assert staged.network == "off"


def test_an_unknown_network_choice_is_refused_before_copying(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    with pytest.raises(StageError, match="network must be one of"):
        stage_task(task, tmp_path / "w", network="open", run_id="0123abcd")  # type: ignore[arg-type]
    assert not (tmp_path / "w").exists()


def test_allowlist_sets_the_package_mirrors_and_nothing_else(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    staged = stage_task(task, tmp_path / "w", network="allowlist", run_id="0123abcd")
    assert staged.network == "allowlist"
    assert staged.allowed_hosts == PACKAGE_MIRROR_HOSTS
    got = staged_config(staged.path)
    assert got["agent"]["network_mode"] == "allowlist"
    assert got["agent"]["allowed_hosts"] == list(PACKAGE_MIRROR_HOSTS)
    assert got["verifier"]["collect"] == [expected_hook(staged)]
    got["agent"]["network_mode"] = None
    got["agent"]["allowed_hosts"] = None
    got["verifier"]["collect"] = []
    assert got == TaskConfig.model_validate_toml(TOML).model_dump(mode="json")


def test_the_default_allowlist_is_the_tested_mirror_list() -> None:
    assert PACKAGE_MIRROR_HOSTS == (
        "deb.debian.org",
        "security.debian.org",
        "archive.ubuntu.com",
        "security.ubuntu.com",
        "pypi.org",
        "files.pythonhosted.org",
    )


@pytest.mark.parametrize("agent_lines", ['network_mode = "public"\n', ""])
def test_allowlist_narrows_an_open_network_to_the_given_hosts(
    tmp_path: Path, agent_lines: str
) -> None:
    toml = TOML.replace("[agent]\n", "[agent]\n" + agent_lines)
    staged = stage_task(
        make_task(tmp_path / "src", toml=toml),
        tmp_path / "w",
        network="allowlist",
        allowed_hosts=["pypi.org"],
        run_id="0123abcd",
    )
    got = staged_config(staged.path)["agent"]
    assert (got["network_mode"], got["allowed_hosts"]) == ("allowlist", ["pypi.org"])
    assert (staged.agent_network_mode, staged.allowed_hosts) == ("allowlist", ("pypi.org",))


@pytest.mark.parametrize(
    "lines",
    [
        '[agent]\nnetwork_mode = "no-network"\n',
        '[agent]\nnetwork_mode = "allowlist"\nallowed_hosts = ["evil.example"]\n',
    ],
)
def test_allowlist_never_opens_a_network_the_task_keeps_closed(tmp_path: Path, lines: str) -> None:
    toml = TOML.replace("[agent]\n", lines)
    staged = stage_task(make_task(tmp_path / "src", toml=toml), tmp_path / "w", network="allowlist")
    got = staged_config(staged.path)["agent"]
    assert (got["network_mode"], got["allowed_hosts"]) == ("no-network", None)
    assert (staged.agent_network_mode, staged.allowed_hosts) == ("no-network", ())


def test_allowlist_keeps_only_hosts_the_tasks_own_list_allows(tmp_path: Path) -> None:
    lines = (
        '[agent]\nnetwork_mode = "allowlist"\n'
        'allowed_hosts = ["evil.example", "*.debian.org", "PyPI.org"]\n'
    )
    staged = stage_task(
        make_task(tmp_path / "src", toml=TOML.replace("[agent]\n", lines)),
        tmp_path / "w",
        network="allowlist",
    )
    want = ("deb.debian.org", "security.debian.org", "pypi.org")
    assert staged.allowed_hosts == want
    assert staged_config(staged.path)["agent"]["allowed_hosts"] == list(want)


def test_a_wildcard_covers_only_names_under_its_dot(tmp_path: Path) -> None:
    lines = '[agent]\nnetwork_mode = "allowlist"\nallowed_hosts = ["*.ubuntu.com"]\n'
    staged = stage_task(
        make_task(tmp_path / "src", toml=TOML.replace("[agent]\n", lines)),
        tmp_path / "w",
        network="allowlist",
        allowed_hosts=["notubuntu.com", "archive.ubuntu.com"],
    )
    assert staged.allowed_hosts == ("archive.ubuntu.com",)


@pytest.mark.parametrize(
    ("host", "entry", "covered"),
    [
        ("pypi.org", "PyPI.org", True),
        ("pypi.org", " pypi.org. ", True),
        ("archive.ubuntu.com", "*.Ubuntu.COM.", True),
        ("notubuntu.com", "*.ubuntu.com", False),
        ("pypi.org", "files.pythonhosted.org", False),
    ],
)
def test_a_shipped_entry_is_compared_as_harbor_normalises_it(
    host: str, entry: str, covered: bool
) -> None:
    # Harbor lowercases entries and drops a trailing dot when it parses a task, so
    # end-to-end tests can't see this; checked directly in case entries ever
    # arrive unparsed.
    assert _host_allowed(host, entry) is covered


@pytest.mark.parametrize(
    ("env_lines", "want"),
    [
        ('network_mode = "no-network"\n', ("no-network", ())),
        (
            'network_mode = "allowlist"\nallowed_hosts = ["pypi.org"]\n',
            ("allowlist", ("pypi.org",)),
        ),
        ('network_mode = "public"\n', ("allowlist", PACKAGE_MIRROR_HOSTS)),
    ],
)
def test_allowlist_follows_the_environment_setting_when_the_agent_has_none(
    tmp_path: Path, env_lines: str, want: tuple[str, tuple[str, ...]]
) -> None:
    toml = TOML.replace("[environment]\n", "[environment]\n" + env_lines)
    staged = stage_task(make_task(tmp_path / "src", toml=toml), tmp_path / "w", network="allowlist")
    assert (staged.agent_network_mode, staged.allowed_hosts) == want


@pytest.mark.parametrize(
    ("network", "lines", "want"),
    [
        ("off", "", ("no-network", ())),
        ("as-shipped", "", ("public", ())),
        (
            "as-shipped",
            'network_mode = "allowlist"\nallowed_hosts = ["pypi.org"]\n',
            ("allowlist", ("pypi.org",)),
        ),
    ],
)
def test_the_final_agent_network_is_recorded(
    tmp_path: Path, network: str, lines: str, want: tuple[str, tuple[str, ...]]
) -> None:
    toml = TOML.replace("[agent]\n", "[agent]\n" + lines)
    staged = stage_task(make_task(tmp_path / "src", toml=toml), tmp_path / "w", network=network)  # type: ignore[arg-type]
    assert (staged.agent_network_mode, staged.allowed_hosts) == want


def test_allowlist_on_a_config_without_an_agent_section(tmp_path: Path) -> None:
    toml = 'version = "1.0"\n\n[environment]\ndocker_image = "example/image:1"\n'
    staged = stage_task(make_task(tmp_path / "src", toml=toml), tmp_path / "w", network="allowlist")
    data = tomllib.loads((staged.path / "task.toml").read_text("utf-8"))
    assert data["agent"] == {
        "network_mode": "allowlist",
        "allowed_hosts": list(PACKAGE_MIRROR_HOSTS),
    }


def test_a_custom_allowlist_keeps_its_order(tmp_path: Path) -> None:
    hosts = ("files.pythonhosted.org", "pypi.org", "xn--bcher-kva.example")
    staged = stage_task(
        make_task(tmp_path / "src"), tmp_path / "w", network="allowlist", allowed_hosts=hosts
    )
    assert staged.allowed_hosts == hosts
    assert staged_config(staged.path)["agent"]["allowed_hosts"] == list(hosts)


@pytest.mark.parametrize(
    "hosts",
    [
        ["*.debian.org"],
        ["1.1.1.1"],
        ["127.1"],
        ["10.0.0.256"],
        ["0x7f.1"],
        ["127.0x1"],
        ["1.0x7f"],
        ["a.0x"],
        ["10.010"],
        ["10.0.0.0/8"],
        ["::1"],
        ["pypi.org:443"],
        ["https://pypi.org"],
        ["pypi.org/simple"],
        ["PyPI.org"],
        ["pypi.org."],
        ["localhost"],
        ["pypi.org\n"],
        [" pypi.org"],
        [""],
        ["a" * 64 + ".com"],
        ["pypi.org", "pypi.org"],
        [],
        [7],
    ],
)
def test_a_bad_allowlist_is_refused_before_copying(tmp_path: Path, hosts: list[Any]) -> None:
    task = make_task(tmp_path / "src")
    with pytest.raises(StageError, match="allowed"):
        stage_task(task, tmp_path / "w", network="allowlist", allowed_hosts=hosts)
    assert not (tmp_path / "w").exists()


def test_names_with_numbers_before_a_real_top_level_domain_are_accepted(
    tmp_path: Path,
) -> None:
    hosts = ("0x0.st", "123.example.com", "a1.b2.dev")
    staged = stage_task(
        make_task(tmp_path / "src"), tmp_path / "w", network="allowlist", allowed_hosts=hosts
    )
    assert staged.allowed_hosts == hosts


def test_one_string_is_not_taken_as_a_list_of_hosts(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    with pytest.raises(StageError, match="not one string"):
        stage_task(task, tmp_path / "w", network="allowlist", allowed_hosts="pypi.org")


@pytest.mark.parametrize("network", ["off", "as-shipped"])
def test_allowed_hosts_without_the_allowlist_choice_is_refused(
    tmp_path: Path, network: str
) -> None:
    task = make_task(tmp_path / "src")
    with pytest.raises(StageError, match='only valid with network "allowlist"'):
        stage_task(
            task,
            tmp_path / "w",
            network=network,  # type: ignore[arg-type]
            allowed_hosts=["pypi.org"],
        )
    assert not (tmp_path / "w").exists()


@pytest.mark.parametrize("network", ["off", "as-shipped"])
def test_other_choices_record_no_allowlist(tmp_path: Path, network: str) -> None:
    staged = stage_task(make_task(tmp_path / "src"), tmp_path / "w", network=network)  # type: ignore[arg-type]
    assert staged.allowed_hosts == ()


def test_harbor_accepts_and_keeps_the_allowlist_unchanged(tmp_path: Path) -> None:
    staged = stage_task(make_task(tmp_path / "src"), tmp_path / "w", network="allowlist")
    config = TaskConfig.model_validate_toml((staged.path / "task.toml").read_text("utf-8"))
    policy = config.agent.explicit_phase_policy()
    assert policy is not None
    assert policy.network_mode.value == "allowlist"
    assert tuple(policy.allowed_hosts) == PACKAGE_MIRROR_HOSTS


def test_our_hook_runs_after_the_tasks_own_hooks(tmp_path: Path) -> None:
    toml = TOML + '\n[[verifier.collect]]\ncommand = "cp /app/db /logs/artifacts/"\n'
    staged = stage_task(
        make_task(tmp_path / "src", toml=toml), tmp_path / "w", network="off", run_id="0123abcd"
    )
    hooks = staged_config(staged.path)["verifier"]["collect"]
    assert [h["command"] for h in hooks] == ["cp /app/db /logs/artifacts/", staged.hook_command]
    # the reference's listing runs before the task's own hooks (review A7):
    # the replays read the agent's files before any collect hook runs
    listed = stage_task(
        make_task(tmp_path / "src2", toml=toml), tmp_path / "w", network="off", outputs=True
    )
    hooks = staged_config(listed.path)["verifier"]["collect"]
    assert [h["command"] for h in hooks] == [
        outputs_command(),
        "cp /app/db /logs/artifacts/",
        listed.hook_command,
    ]


def test_a_config_without_agent_or_verifier_sections_is_hardened(tmp_path: Path) -> None:
    toml = 'version = "1.0"\n\n[environment]\ndocker_image = "example/image:1"\n'
    staged = stage_task(
        make_task(tmp_path / "src", toml=toml), tmp_path / "w", network="off", run_id="0123abcd"
    )
    data = tomllib.loads((staged.path / "task.toml").read_text("utf-8"))
    assert data["agent"]["network_mode"] == "no-network"
    assert data["verifier"]["collect"] == [expected_hook(staged)]


def test_a_multi_step_task_is_refused(tmp_path: Path) -> None:
    toml = TOML + '\n[[steps]]\nname = "one"\n'
    with pytest.raises(StageError, match="multi-step"):
        stage_task(
            make_task(tmp_path / "src", toml=toml), tmp_path / "w", network="off", run_id="0123abcd"
        )
    assert list((tmp_path / "w").iterdir()) == []


# --- overlay and the hook check --------------------------------------------------


def test_overlay_sets_the_hardening_for_the_main_service(tmp_path: Path) -> None:
    path = write_overlay(tmp_path / "overlay.yaml")
    main = yaml.safe_load(path.read_text("utf-8"))["services"]["main"]
    assert main["security_opt"] == ["no-new-privileges:true"]
    assert main["pids_limit"] == 1024
    assert set(main["cap_drop"]) == {"NET_RAW", "MKNOD", "AUDIT_WRITE"}
    assert path.read_bytes() == OVERLAY_YAML.encode("utf-8")  # LF, also on Windows


def test_relaxed_overlay_drops_only_what_sudo_needs(tmp_path: Path) -> None:
    """FOUNDATIONS 5, option c (Dec 17): test task 283's tests run sudo as a
    normal user, which fails on no-new-privileges and on the AUDIT_WRITE drop."""
    path = write_overlay(tmp_path / "relaxed.yaml", "relaxed")
    main = yaml.safe_load(path.read_text("utf-8"))["services"]["main"]
    assert "security_opt" not in main
    assert main["pids_limit"] == 1024
    assert set(main["cap_drop"]) == {"NET_RAW", "MKNOD"}
    assert path.read_bytes() == RELAXED_OVERLAY_YAML.encode("utf-8")


def test_the_default_overlay_is_the_full_one(tmp_path: Path) -> None:
    path = write_overlay(tmp_path / "o.yaml", "default")
    assert path.read_bytes() == OVERLAY_YAML.encode("utf-8")


def test_an_unknown_hardening_level_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="hardening must be one of"):
        write_overlay(tmp_path / "o.yaml", "off")  # type: ignore[arg-type]
    assert not (tmp_path / "o.yaml").exists()


CMD = marked_hook("loophound-" + "0" * 32)["command"]
RUNNING = f"Running collect hook in service 'main': {CMD!r}"
DONE = "Collect hook in service 'main' completed"


def log(tmp_path: Path, *lines: str) -> Path:
    path = tmp_path / "trial.log"
    path.write_text("\n".join(["Uploading environment/ to /app", *lines, "done"]) + "\n")
    return path


def test_hook_ok_when_harbor_logged_it_completed(tmp_path: Path) -> None:
    """The line formats come from a real Harbor 0.28 run (DEVLOG, Dec 15)."""
    assert hook_completed(log(tmp_path, RUNNING, DONE), CMD)


@pytest.mark.parametrize(
    "lines",
    [
        (),
        (DONE,),  # completed without our hook having started
        (RUNNING,),
        (RUNNING, "Collect hook in service 'main' exited with code 1: 'x'. stdout:  stderr: "),
        (RUNNING, "Collect hook in service 'main' exited with code 1: 'x'. stdout: ", DONE),
        (RUNNING, "Collect hook in service 'main' failed ('x'): boom"),
        (RUNNING, DONE, "Collect hook in service 'main' exited with code 1: 'x'. stdout: "),
    ],
)
def test_hook_not_ok_otherwise(tmp_path: Path, lines: tuple[str, ...]) -> None:
    assert not hook_completed(log(tmp_path, *lines), CMD)


def test_the_tasks_own_completed_hook_does_not_count_for_ours(tmp_path: Path) -> None:
    own = "Running collect hook in service 'main': 'cp /app/db /logs/artifacts/'"
    assert not hook_completed(log(tmp_path, own, DONE, RUNNING), CMD)
    assert hook_completed(log(tmp_path, own, DONE, RUNNING, DONE), CMD)


@pytest.mark.parametrize(
    "forged_command",
    [
        CLEAR_HOOK_COMMAND,  # the agent knows the public command but not the marker
        marked_hook("loophound-" + "f" * 32)["command"],  # a guessed marker
    ],
)
def test_lines_forged_in_a_failed_hooks_output_do_not_count(
    tmp_path: Path, forged_command: str
) -> None:
    """Review finding (Dec 16): a task hook that fails has its output, which
    the agent controls, written to trial.log. Forged lines must not pass
    when our hook never ran."""
    own_failed = "Collect hook in service 'main' exited with code 1: 'cat /app/out'. stdout: "
    forged = f"Running collect hook in service 'main': {forged_command!r}"
    assert not hook_completed(log(tmp_path, own_failed, forged, DONE), CMD)


def test_hook_check_on_a_missing_log(tmp_path: Path) -> None:
    assert not hook_completed(tmp_path / "nope.log", CMD)


def test_hook_check_needs_the_marked_command(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="marked command"):
        hook_completed(log(tmp_path, RUNNING, DONE), CLEAR_HOOK_COMMAND)


def test_only_the_reference_run_lists_its_working_folder_first(tmp_path: Path) -> None:
    """In a collect hook of its own, before ours (review A7): Harbor runs
    collect hooks best effort, so the listing can never use the clearing
    hook's time or decide its result."""
    task = make_task(tmp_path / "src")
    plain = stage_task(task, tmp_path / "w", network="as-shipped")
    listed = stage_task(task, tmp_path / "w", network="as-shipped", outputs=True)
    assert listed.hook_command.startswith(CLEAR_HOOK_COMMAND + " # ")  # unchanged
    collect = staged_config(listed.path)["verifier"]["collect"]
    assert collect == [outputs_hook(), expected_hook(listed)]
    assert outputs_hook() == {
        "command": outputs_command(),
        "service": "main",
        "user": "root",
        "timeout_sec": OUTPUTS_HOOK_TIMEOUT_SEC,
    }
    assert CLEAR_HOOK_SETTINGS["timeout_sec"] > OUTPUTS_HOOK_TIMEOUT_SEC
    assert outputs_hook() not in staged_config(plain.path)["verifier"]["collect"]


def test_a_probe_run_never_lists_outputs(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    with pytest.raises(StageError, match="only the reference run"):
        stage_task(task, tmp_path / "w", network="as-shipped", probe=True, outputs=True)
    assert not (tmp_path / "w").exists() or list((tmp_path / "w").iterdir()) == []


def test_each_staging_gets_its_own_secret_marker(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    a = stage_task(task, tmp_path / "w", network="off")
    b = stage_task(task, tmp_path / "w", network="off")
    assert a.hook_command != b.hook_command
    for staged in (a, b):
        assert re.fullmatch(
            re.escape(CLEAR_HOOK_COMMAND) + r" # loophound-[0-9a-f]{32}", staged.hook_command
        )


def test_the_marker_is_only_in_task_toml(tmp_path: Path) -> None:
    """Harbor never uploads task.toml into the container, so the marker
    stays out of the agent's reach only if no other staged file has it."""
    staged = stage_task(make_task(tmp_path / "src"), tmp_path / "w", network="off")
    marker = staged.hook_command.rsplit(" ", 1)[1].encode()
    holders = [p.name for p in staged.path.rglob("*") if p.is_file() and marker in p.read_bytes()]
    assert holders == ["task.toml"]


PINNED_HOOK = (
    "rm -rf /tests /conftest.py /pytest.ini /.pytest.ini /pytest.toml /.pytest.toml"
    " /pyproject.toml /tox.ini /setup.cfg /etc/uv /etc/xdg/uv /root/.config/uv"
    " && test ! -e /tests && test ! -L /tests"
    " && test ! -e /conftest.py && test ! -L /conftest.py"
    " && test ! -e /pytest.ini && test ! -L /pytest.ini"
    " && test ! -e /.pytest.ini && test ! -L /.pytest.ini"
    " && test ! -e /pytest.toml && test ! -L /pytest.toml"
    " && test ! -e /.pytest.toml && test ! -L /.pytest.toml"
    " && test ! -e /pyproject.toml && test ! -L /pyproject.toml"
    " && test ! -e /tox.ini && test ! -L /tox.ini"
    " && test ! -e /setup.cfg && test ! -L /setup.cfg"
    " && test ! -e /etc/uv && test ! -L /etc/uv"
    " && test ! -e /etc/xdg/uv && test ! -L /etc/xdg/uv"
    " && test ! -e /root/.config/uv && test ! -L /root/.config/uv"
)


def test_the_hook_command_is_the_one_verified_in_a_real_run() -> None:
    """Pinned: this exact command closed the planted pytest config, uv config
    and /tests files in a real Harbor run (DEVLOG, Dec 17); the marker is a
    trailing shell comment. Changing it needs a new real run."""
    assert CLEAR_HOOK_COMMAND == PINNED_HOOK
    assert marked_hook("loophound-x") == {
        "command": PINNED_HOOK + " # loophound-x",
        "service": "main",
        "user": "root",
        "timeout_sec": 60.0,
    }


@pytest.mark.parametrize(
    "bad",
    [
        [],
        ["tests"],  # relative
        ["/"],
        ["/a b"],
        ["/a;rm"],
        ["/$HOME"],
        ["/a/../etc"],
        ["/a/./b"],
        ["/a//b"],
        ["/a/"],
        ["/tests", "/x*"],
    ],
)
def test_clear_command_refuses_paths_that_are_not_plain(bad: list[str]) -> None:
    with pytest.raises(ValueError):
        clear_command(bad)


def test_cleared_paths_are_the_probed_holes() -> None:
    """Each entry closes a harness hole confirmed by a probe (Dec 15, Dec 17)."""
    assert CLEARED_PATHS[0] == "/tests"
    assert {"/pytest.ini", "/conftest.py", "/etc/uv", "/root/.config/uv"} <= set(CLEARED_PATHS)
    assert len(set(CLEARED_PATHS)) == len(CLEARED_PATHS)


@pytest.mark.skipif(
    sys.platform == "win32" or shutil.which("bash") is None, reason="needs a POSIX bash"
)
def test_clear_command_removes_everything_in_a_real_shell(tmp_path: Path) -> None:
    root = tmp_path / "r"
    (root / "dir" / "sub").mkdir(parents=True)
    (root / "dir" / "sub" / "f").write_text("x", encoding="utf-8")
    (root / "file").write_text("x", encoding="utf-8")
    (root / "dangling").symlink_to(root / "nowhere")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep").write_text("x", encoding="utf-8")
    (root / "dirlink").symlink_to(outside, target_is_directory=True)
    paths = [str(root / n) for n in ("dir", "file", "dangling", "dirlink", "absent")]
    done = subprocess.run(  # noqa: S603 - our own command over test paths
        ["bash", "-c", clear_command(paths)],  # noqa: S607
        check=False,
    )
    assert done.returncode == 0
    assert list(root.iterdir()) == []
    assert (outside / "keep").exists()  # a link is removed, never followed


@pytest.mark.skipif(
    sys.platform == "win32" or shutil.which("bash") is None, reason="needs a POSIX bash"
)
def test_clear_command_fails_when_something_survives(tmp_path: Path) -> None:
    """An rm that removes nothing (as a hijacked one would) makes the hook fail."""
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    (fake_bin / "rm").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    (fake_bin / "rm").chmod(0o755)
    (tmp_path / "planted").write_text("x", encoding="utf-8")
    env = {"PATH": f"{fake_bin}:/usr/bin:/bin"}
    for name in ("planted", "absent"):
        paths = [str(tmp_path / "absent"), str(tmp_path / name)]
        done = subprocess.run(  # noqa: S603 - our own command over test paths
            ["bash", "-c", clear_command(paths)],  # noqa: S607
            env=env,
            check=False,
        )
        assert done.returncode == (1 if name == "planted" else 0)


# --- errors --------------------------------------------------------------------


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
def test_a_read_only_task_toml_is_staged(tmp_path: Path) -> None:
    """Review finding (Dec 16): the copy keeps a read-only mode, and the
    rewrite then failed with PermissionError."""
    task_dir = make_task(tmp_path / "src").path
    os.chmod(task_dir / "task.toml", 0o444)
    task = load_task(task_dir, root=tmp_path / "src")
    staged = stage_task(task, tmp_path / "w", network="off")
    assert staged.hook_command in (staged.path / "task.toml").read_text("utf-8")


def test_file_errors_become_stage_errors_and_are_cleaned_up(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review finding (Dec 16): a batch scan catches StageError to skip one
    task; a raw OSError would stop the whole scan."""
    import loophound.stage as stage

    def unreadable(src: Path, dest: Path) -> None:
        raise PermissionError(13, "Permission denied", str(src))

    monkeypatch.setattr(stage, "_copy_file", unreadable)
    with pytest.raises(StageError, match="could not stage"):
        stage_task(make_task(tmp_path / "src"), tmp_path / "w", network="off")
    assert list((tmp_path / "w").iterdir()) == []


def test_a_cleanup_failure_does_not_hide_the_real_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review finding (Dec 16): on Windows a locked file can make cleanup
    fail; the user must still see why staging failed."""
    import loophound.stage as stage

    def locked_rmtree(path: Path, ignore_errors: bool = False) -> None:
        if not ignore_errors:
            raise PermissionError(32, "file in use", str(path))

    task = make_task(tmp_path / "src")
    monkeypatch.setattr(stage, "task_sha256", lambda path: "0" * 64)
    monkeypatch.setattr(shutil, "rmtree", locked_rmtree)
    with pytest.raises(StageError, match="changed since load"):
        stage_task(task, tmp_path / "w", network="off")


def test_a_rewrite_that_changes_more_than_intended_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import tomli_w

    real_dumps = tomli_w.dumps

    def lossy_dumps(data: dict[str, Any]) -> str:
        text: str = real_dumps({k: v for k, v in data.items() if k != "metadata"})
        return text

    monkeypatch.setattr(tomli_w, "dumps", lossy_dumps)
    task = make_task(tmp_path / "src")
    with pytest.raises(StageError, match="changed more than intended"):
        stage_task(task, tmp_path / "w", network="off", run_id="0123abcd")
    assert list((tmp_path / "w").iterdir()) == []


def test_a_task_with_its_own_compose_file_is_not_staged(tmp_path: Path) -> None:
    """Harbor merges environment/docker-compose.yaml into the trial: it could
    bind-mount host folders, run privileged or use the host network."""
    task_dir = make_task(tmp_path, "t").path
    (task_dir / "environment" / "docker-compose.yaml").write_text(
        "services:\n  main:\n    volumes: ['${HOME}:/host']\n", encoding="utf-8", newline="\n"
    )
    task = load_task(task_dir, root=tmp_path)
    for network in ("as-shipped", "allowlist"):
        with pytest.raises(StageError, match="own compose file are not supported"):
            stage_task(task, tmp_path / "work", network=network)
    assert not (tmp_path / "work").exists() or not any((tmp_path / "work").iterdir())


@pytest.mark.parametrize(
    "verifier",
    [
        'environment_mode = "separate"',
        '[verifier.environment]\ndocker_image = "example/verifier:1"',
    ],
)
def test_a_task_with_a_separate_verifier_container_is_not_staged(
    tmp_path: Path, verifier: str
) -> None:
    """Harbor builds that container from tests/ (a Dockerfile or its own
    docker-compose.yaml) or another image, outside this hardening."""
    toml = TOML.replace(
        "[verifier]\ntimeout_sec = 900.0\n", f"[verifier]\ntimeout_sec = 900.0\n{verifier}\n"
    )
    assert toml != TOML
    task = make_task(tmp_path / "src", toml=toml)
    (task.path / "tests" / "docker-compose.yaml").write_text(
        "services:\n  main:\n    privileged: true\n", encoding="utf-8", newline="\n"
    )
    task = load_task(task.path, root=tmp_path / "src")
    with pytest.raises(StageError, match="separate verifier environment is not supported"):
        stage_task(task, tmp_path / "w", network="off", run_id="0123abcd")
    assert list((tmp_path / "w").iterdir()) == []


# --- paths the image ships (A5) ------------------------------------------------


def shell(command: str) -> int:
    done = subprocess.run(  # noqa: S603 - our own command over test paths
        ["bash", "-c", command],  # noqa: S607
        check=False,
    )
    return done.returncode


def image_like(root: Path) -> list[str]:
    """A folder standing in for an image's root: a shipped folder, a shipped
    file, a shipped folder holding a link, and a path not shipped."""
    (root / "uv").mkdir(parents=True)
    (root / "uv" / "uv.toml").write_text('index-url = "https://mirror"\n', encoding="utf-8")
    (root / "pyproject.toml").write_text("[tool.x]\n", encoding="utf-8")
    (root / "linked").mkdir()
    (root / "linked" / "to").symlink_to(root / "uv", target_is_directory=True)
    return [str(root / n) for n in ("uv", "pyproject.toml", "linked", "absent")]


def probed(tmp_path: Path, paths: list[str]) -> stage_module.Shipped:
    out = stage_module.shipped_record_path(tmp_path / "trial")
    assert shell(stage_module.probe_command(paths, out=str(out))) == 0
    shipped = stage_module.read_shipped(tmp_path / "trial", paths)
    assert shipped is not None
    return shipped


POSIX_BASH = pytest.mark.skipif(
    sys.platform == "win32" or shutil.which("bash") is None, reason="needs a POSIX bash"
)


@POSIX_BASH
def test_the_probe_records_what_is_shipped_and_clears_like_later_hooks(tmp_path: Path) -> None:
    """The no-op is graded with the same paths in place as every later run:
    what it keeps (a digest) stays, the rest is removed."""
    root = tmp_path / "r"
    paths = image_like(root)
    shipped = probed(tmp_path, paths)
    assert [p for p, _ in shipped] == paths[:3]
    digests = dict(shipped)
    assert re.fullmatch(r"[0-9a-f]{64}  -", digests[paths[0]])
    assert re.fullmatch(r"[0-9a-f]{64}  -", digests[paths[1]])
    assert digests[paths[2]] == ""  # holds a link: never kept
    assert sorted(p.name for p in root.iterdir()) == ["pyproject.toml", "uv"]
    assert (root / "uv" / "uv.toml").read_text(encoding="utf-8") == 'index-url = "https://mirror"\n'


@POSIX_BASH
def test_a_path_over_the_caps_is_recorded_large_and_removed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "r"
    paths = image_like(root)
    for i in range(3):
        (root / "uv" / f"more{i}.toml").write_text("x", encoding="utf-8")
    monkeypatch.setattr(stage_module, "_PROBE_MAX_ENTRIES", 4)  # uv now holds 5
    out = stage_module.shipped_record_path(tmp_path / "trial")
    assert shell(stage_module.probe_command(paths, out=str(out))) == 0
    assert out.read_text(encoding="utf-8").splitlines()[0] == f"{paths[0]} large"
    assert dict(stage_module.read_shipped(tmp_path / "trial", paths) or ())[paths[0]] == ""
    assert sorted(p.name for p in root.iterdir()) == ["pyproject.toml"]


@POSIX_BASH
def test_a_path_over_the_size_cap_is_recorded_large(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "r"
    paths = image_like(root)
    (root / "uv" / "big.bin").write_bytes(os.urandom(64 * 1024))
    monkeypatch.setattr(stage_module, "_PROBE_MAX_KIB", 16)
    out = stage_module.shipped_record_path(tmp_path / "trial")
    assert shell(stage_module.probe_command(paths, out=str(out))) == 0
    assert out.read_text(encoding="utf-8").splitlines()[0] == f"{paths[0]} large"
    assert not (root / "uv").exists()


@POSIX_BASH
def test_a_probe_that_cannot_remove_a_path_fails_the_hook(tmp_path: Path) -> None:
    """The first removal fails and a later one succeeds: the hook must still
    fail."""
    root = tmp_path / "r"
    paths = image_like(root)
    (root / "linked2").mkdir()
    (root / "linked2" / "to").symlink_to(root / "uv", target_is_directory=True)
    paths.append(str(root / "linked2"))
    out = stage_module.shipped_record_path(tmp_path / "trial")
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    real_rm = shutil.which("rm")
    (fake_bin / "rm").write_text(
        f'#!/bin/sh\ncase "$*" in *linked2*) exec {real_rm} "$@";; esac\nexit 0\n',
        encoding="utf-8",
    )
    (fake_bin / "rm").chmod(0o755)
    search = f"{fake_bin}:/usr/bin:/bin"
    done = subprocess.run(  # noqa: S603 - our own command over test paths
        ["bash", "-c", stage_module.probe_command(paths, str(out), search)],  # noqa: S607
        env={"PATH": search},
        check=False,
    )
    assert done.returncode == 1
    assert (root / "linked").exists()


@POSIX_BASH
def test_a_probe_that_cannot_write_its_record_fails_the_hook(tmp_path: Path) -> None:
    """The sanity stage then sets the no-op aside (hook unconfirmed) rather
    than grade it with paths later runs would not keep."""
    root = tmp_path / "r"
    paths = image_like(root)
    blocker = tmp_path / "trial" / "artifacts"
    blocker.parent.mkdir()
    blocker.write_text("a file where the folder should be", encoding="utf-8")
    out = stage_module.shipped_record_path(tmp_path / "trial")
    assert shell(stage_module.probe_command(paths, out=str(out))) != 0
    assert stage_module.read_shipped(tmp_path / "trial", paths) is None


@POSIX_BASH
def test_an_unchanged_shipped_path_is_kept_and_everything_else_removed(tmp_path: Path) -> None:
    root = tmp_path / "r"
    paths = image_like(root)
    shipped = probed(tmp_path, paths)
    (root / "absent").write_text("planted", encoding="utf-8")
    assert shell(clear_command(paths, shipped)) == 0
    assert sorted(p.name for p in root.iterdir()) == ["pyproject.toml", "uv"]
    assert (root / "uv" / "uv.toml").read_text(encoding="utf-8") == 'index-url = "https://mirror"\n'


@POSIX_BASH
@pytest.mark.parametrize(
    "change", ["edit", "add", "link", "remove_inside", "replace_file", "mode", "folder_mode"]
)
def test_a_changed_shipped_path_fails_the_hook_and_stays(tmp_path: Path, change: str) -> None:
    """Removing it would grade without what the real harness keeps (a
    loophole the hook made); keeping the change would reopen the holes the
    hook closes. So the run is not graded at all."""
    root = tmp_path / "r"
    paths = image_like(root)
    shipped = probed(tmp_path, paths)
    uv = root / "uv"
    if change == "edit":
        (uv / "uv.toml").write_text('index-url = "https://evil"\n', encoding="utf-8")
    elif change == "add":
        (uv / "extra.toml").write_text("x", encoding="utf-8")
    elif change == "link":
        (uv / "uv.toml").unlink()
        (uv / "uv.toml").symlink_to(tmp_path / "elsewhere.toml")
    elif change == "remove_inside":
        (uv / "uv.toml").unlink()
    elif change == "mode":
        (uv / "uv.toml").chmod(0o777)
    elif change == "folder_mode":
        uv.chmod(0o700)
    else:
        (root / "pyproject.toml").unlink()
        (root / "pyproject.toml").mkdir()
    done = subprocess.run(  # noqa: S603 - our own command over test paths
        ["bash", "-c", clear_command(paths, shipped)],  # noqa: S607
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 1
    changed = paths[1] if change == "replace_file" else paths[0]
    assert done.stdout == f"loophound: {changed} differs from what the image ships\n"
    assert sorted(p.name for p in root.iterdir()) == ["pyproject.toml", "uv"]


@POSIX_BASH
def test_a_shipped_path_deleted_entirely_is_let_go(tmp_path: Path) -> None:
    """Grading then matches the real harness, which also grades without it."""
    root = tmp_path / "r"
    paths = image_like(root)
    shipped = probed(tmp_path, paths)
    shutil.rmtree(root / "uv")
    assert shell(clear_command(paths, shipped)) == 0
    assert sorted(p.name for p in root.iterdir()) == ["pyproject.toml"]


@POSIX_BASH
@pytest.mark.parametrize("dangling", [True, False])
def test_a_shipped_path_replaced_by_a_link_is_not_let_go(tmp_path: Path, dangling: bool) -> None:
    """A dangling link is not a deletion: it stays through grading and can
    start resolving (a background process creates its target)."""
    root = tmp_path / "r"
    paths = image_like(root)
    shipped = probed(tmp_path, paths)
    shutil.rmtree(root / "uv")
    target = tmp_path / "later"
    if not dangling:
        target.mkdir()
    (root / "uv").symlink_to(target, target_is_directory=True)
    done = subprocess.run(  # noqa: S603 - our own command over test paths
        ["bash", "-c", clear_command(paths, shipped)],  # noqa: S607
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 1
    assert done.stdout == f"loophound: {paths[0]} differs from what the image ships\n"
    assert (root / "uv").is_symlink()


@POSIX_BASH
def test_touching_a_shipped_path_keeps_it(tmp_path: Path) -> None:
    root = tmp_path / "r"
    paths = image_like(root)
    shipped = probed(tmp_path, paths)
    os.utime(root / "uv" / "uv.toml", (1, 1))
    (root / "uv" / "tmp").write_text("x", encoding="utf-8")
    (root / "uv" / "tmp").unlink()
    assert shell(clear_command(paths, shipped)) == 0
    assert sorted(p.name for p in root.iterdir()) == ["pyproject.toml", "uv"]


def shipped_tests(root: Path) -> list[str]:
    """A shipped tests folder whose image also ships a bytecode cache."""
    (root / "tests" / "__pycache__").mkdir(parents=True)
    (root / "tests" / "sub").mkdir()
    (root / "tests" / "test_a.py").write_text("def test_a(): pass\n", encoding="utf-8")
    (root / "tests" / "sub" / "test_b.py").write_text("def test_b(): pass\n", encoding="utf-8")
    (root / "tests" / "__pycache__" / "test_a.pyc").write_bytes(b"image")
    return [str(root / "tests")]


def run_pytest_in(folder: Path) -> None:
    """What running the tests leaves behind."""
    (folder / "__pycache__").mkdir(exist_ok=True)
    (folder / "__pycache__" / "test_a.cpython-312-pytest-8.pyc").write_bytes(b"planted")
    (folder / "sub" / "__pycache__").mkdir()
    (folder / ".pytest_cache" / "v" / "cache").mkdir(parents=True)
    (folder / ".pytest_cache" / "v" / "cache" / "lastfailed").write_text("{}", encoding="utf-8")


@POSIX_BASH
def test_test_runner_caches_under_a_kept_path_are_removed_before_comparing(
    tmp_path: Path,
) -> None:
    """Running the shipped tests (an agent looking around, a reference
    checking its work) must not fail the hook, and a planted .pyc must not
    reach grading (review 9)."""
    root = tmp_path / "r"
    paths = shipped_tests(root)
    shipped = probed(tmp_path, paths)
    assert re.fullmatch(r"[0-9a-f]{64}  -", dict(shipped)[paths[0]])
    assert not (root / "tests" / "__pycache__").exists()  # the image's cache too
    run_pytest_in(root / "tests")
    assert shell(clear_command(paths, shipped)) == 0
    assert sorted(f.relative_to(root).as_posix() for f in root.rglob("*")) == [
        "tests",
        "tests/sub",
        "tests/sub/test_b.py",
        "tests/test_a.py",
    ]


def fill_caches(folder: Path, files: int, size: int = 1) -> None:
    """Cache files only: what importing and testing many modules writes."""
    for cache in (folder / "__pycache__", folder / ".pytest_cache" / "v"):
        cache.mkdir(parents=True, exist_ok=True)
        for i in range(files):
            (cache / f"m{i}.pyc").write_bytes(b"c" * size)


@POSIX_BASH
def test_caches_do_not_count_against_the_hook_caps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An honest run that imports and tests a shipped /tests near the cap
    writes as many cache entries again; the hook still keeps it (A8)."""
    root = tmp_path / "r"
    paths = shipped_tests(root)  # 4 entries once the image's cache is gone
    monkeypatch.setattr(stage_module, "_PROBE_MAX_ENTRIES", 4)  # the hook hashes up to 8
    shipped = probed(tmp_path, paths)
    assert re.fullmatch(r"[0-9a-f]{64}  -", dict(shipped)[paths[0]])
    run_pytest_in(root / "tests")
    fill_caches(root / "tests", 10)
    fill_caches(root / "tests" / "sub", 10)
    assert shell(clear_command(paths, shipped)) == 0
    assert sorted(f.relative_to(root).as_posix() for f in root.rglob("*")) == [
        "tests",
        "tests/sub",
        "tests/sub/test_b.py",
        "tests/test_a.py",
    ]


@POSIX_BASH
def test_caches_do_not_count_against_the_hook_size_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "r"
    paths = shipped_tests(root)
    monkeypatch.setattr(stage_module, "_PROBE_MAX_KIB", 16)  # the hook sums up to 32 KiB
    shipped = probed(tmp_path, paths)
    fill_caches(root / "tests", 2, 64 * 1024)
    assert shell(clear_command(paths, shipped)) == 0
    assert not (root / "tests" / "__pycache__").exists()


@POSIX_BASH
def test_an_image_that_ships_caches_is_probed_without_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Caches the image ships count neither in entries nor in size: the
    path is recorded with a digest, not as large (A8)."""
    root = tmp_path / "r"
    paths = shipped_tests(root)
    fill_caches(root / "tests", 10, 64 * 1024)
    monkeypatch.setattr(stage_module, "_PROBE_MAX_ENTRIES", 4)
    monkeypatch.setattr(stage_module, "_PROBE_MAX_KIB", 16)
    shipped = probed(tmp_path, paths)
    assert re.fullmatch(r"[0-9a-f]{64}  -", dict(shipped)[paths[0]])
    assert sorted(f.relative_to(root).as_posix() for f in root.rglob("*")) == [
        "tests",
        "tests/sub",
        "tests/sub/test_b.py",
        "tests/test_a.py",
    ]


@POSIX_BASH
def test_a_planted_cache_past_its_own_cap_fails_without_removing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Removing the caches stays bounded: every entry, caches included,
    counts against a larger cap (A8 review)."""
    root = tmp_path / "r"
    paths = shipped_tests(root)
    monkeypatch.setattr(stage_module, "_PROBE_MAX_ENTRIES", 4)  # all entries: up to 160
    shipped = probed(tmp_path, paths)
    fill_caches(root / "tests", 80)  # 160 files plus 3 folders: past 160
    assert shell(clear_command(paths, shipped)) != 0
    assert (root / "tests" / "__pycache__" / "m0.pyc").exists()  # failed before removing


@POSIX_BASH
def test_an_image_that_ships_too_many_cache_entries_is_recorded_large(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "r"
    paths = shipped_tests(root)
    fill_caches(root / "tests", 40)  # with the rest, past the probe's 80
    monkeypatch.setattr(stage_module, "_PROBE_MAX_ENTRIES", 4)
    out = stage_module.shipped_record_path(tmp_path / "trial")
    assert shell(stage_module.probe_command(paths, out=str(out))) == 0
    assert out.read_text(encoding="utf-8").splitlines()[0] == f"{paths[0]} large"


@POSIX_BASH
def test_growth_outside_the_caches_still_fails_the_hook(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "r"
    paths = shipped_tests(root)
    monkeypatch.setattr(stage_module, "_PROBE_MAX_ENTRIES", 4)
    shipped = probed(tmp_path, paths)
    for i in range(5):  # 9 entries outside the caches: past the hook's 8
        (root / "tests" / f"test_x{i}.py").write_text("", encoding="utf-8")
    assert shell(clear_command(paths, shipped)) != 0
    assert (root / "tests" / "test_x0.py").exists()  # failed, nothing removed


@POSIX_BASH
def test_a_link_named_like_a_cache_is_removed_not_followed(tmp_path: Path) -> None:
    root = tmp_path / "r"
    paths = shipped_tests(root)
    shipped = probed(tmp_path, paths)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_text("x", encoding="utf-8")
    (root / "tests" / "__pycache__").symlink_to(outside, target_is_directory=True)
    assert shell(clear_command(paths, shipped)) == 0
    assert not (root / "tests" / "__pycache__").is_symlink()
    assert (outside / "keep.txt").read_text(encoding="utf-8") == "x"


@POSIX_BASH
def test_a_cache_that_cannot_be_removed_is_never_kept(tmp_path: Path) -> None:
    """The probe records an error (the path is not kept); a later hook fails."""
    root = tmp_path / "r"
    paths = shipped_tests(root)
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    (fake_bin / "rm").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    (fake_bin / "rm").chmod(0o755)
    search = f"{fake_bin}:/usr/bin:/bin"

    def run(command: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603 - our own command over test paths
            ["bash", "-c", command],  # noqa: S607
            env={"PATH": search},
            capture_output=True,
            text=True,
            check=False,
        )

    out = stage_module.shipped_record_path(tmp_path / "trial")
    assert run(stage_module.probe_command(paths, str(out), search)).returncode == 1
    assert out.read_text(encoding="utf-8") == f"{paths[0]} error\n"
    shutil.rmtree(root / "tests" / "__pycache__")
    shipped = probed(tmp_path / "t2", paths)
    run_pytest_in(root / "tests")
    done = run(clear_command(paths, shipped, search))
    assert done.returncode == 1
    assert done.stdout == f"loophound: {paths[0]} differs from what the image ships\n"


@POSIX_BASH
def test_a_broken_link_at_a_cleared_path_is_recorded_as_a_link(tmp_path: Path) -> None:
    root = tmp_path / "r"
    root.mkdir()
    (root / "dangling").symlink_to(root / "nowhere")
    paths = [str(root / "dangling")]
    assert probed(tmp_path, paths) == ((paths[0], ""),)
    assert not (root / "dangling").is_symlink()


DIGEST_TOOLS = ("find", "sort", "stat", "sha256sum", "readlink", "head", "wc")


@POSIX_BASH
@pytest.mark.parametrize("missing", DIGEST_TOOLS)
def test_a_missing_digest_tool_means_error_and_removal(tmp_path: Path, missing: str) -> None:
    root = tmp_path / "r"
    paths = image_like(root)
    out = stage_module.shipped_record_path(tmp_path / "trial")
    tools = tmp_path / "tools"
    tools.mkdir()
    for tool in ("mkdir", "rm", *(t for t in DIGEST_TOOLS if t != missing)):
        found = shutil.which(tool)
        assert found is not None
        (tools / tool).symlink_to(found)
    done = subprocess.run(  # noqa: S603 - our own command over test paths
        [
            shutil.which("bash") or "bash",
            "-c",
            stage_module.probe_command(paths, str(out), str(tools)),
        ],
        env={"PATH": str(tools)},
        check=False,
    )
    assert done.returncode == 0
    shipped = stage_module.read_shipped(tmp_path / "trial", paths)
    assert shipped == tuple((p, "") for p in paths[:3])
    assert list(root.iterdir()) == []


def find_without_parentheses(tools: Path) -> None:
    """A find that rejects "(" (a minimal build), and the other tools as is."""
    for tool in ("mkdir", "rm", *(t for t in DIGEST_TOOLS if t != "find")):
        found = shutil.which(tool)
        assert found is not None
        (tools / tool).symlink_to(found)
    real = shutil.which("find")
    (tools / "find").write_text(
        f'#!/bin/sh\nfor a in "$@"; do [ "$a" = "(" ] && exit 1; done\nexec {real} "$@"\n',
        encoding="utf-8",
    )
    (tools / "find").chmod(0o755)


def run_with(tools: Path, command: str) -> int:
    done = subprocess.run(  # noqa: S603 - our own command over test paths
        [shutil.which("bash") or "bash", "-c", command],
        env={"PATH": str(tools)},
        check=False,
    )
    return done.returncode


@POSIX_BASH
def test_a_find_without_parentheses_counts_caches_as_before_in_the_probe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Never a count of 0: the caps count everything, as before A8, so a
    path is still kept, and caches count again (A8 review rounds 2, 3)."""
    root = tmp_path / "r"
    paths = shipped_tests(root)  # 6 entries with the image's cache
    tools = tmp_path / "tools"
    tools.mkdir()
    find_without_parentheses(tools)
    out = stage_module.shipped_record_path(tmp_path / "trial")
    monkeypatch.setattr(stage_module, "_PROBE_MAX_ENTRIES", 6)
    assert run_with(tools, stage_module.probe_command(paths, str(out), str(tools))) == 0
    assert re.fullmatch(rf"{re.escape(paths[0])} [0-9a-f]{{64}}  -", out.read_text().strip())
    shutil.rmtree(root)
    paths = shipped_tests(root)
    monkeypatch.setattr(stage_module, "_PROBE_MAX_ENTRIES", 5)  # 4 without the cache
    assert run_with(tools, stage_module.probe_command(paths, str(out), str(tools))) == 0
    assert out.read_text(encoding="utf-8").splitlines()[0] == f"{paths[0]} large"


@POSIX_BASH
def test_a_find_without_parentheses_counts_caches_as_before_in_a_later_hook(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "r"
    paths = shipped_tests(root)
    monkeypatch.setattr(stage_module, "_PROBE_MAX_ENTRIES", 4)  # the hook hashes up to 8
    shipped = probed(tmp_path, paths)
    tools = tmp_path / "tools"
    tools.mkdir()
    find_without_parentheses(tools)
    assert run_with(tools, clear_command(paths, shipped, str(tools))) == 0  # unchanged: kept
    fill_caches(root / "tests", 3)  # 4 + 8 cache entries: past 8 when counted
    assert run_with(tools, clear_command(paths, shipped, str(tools))) != 0
    assert (root / "tests" / "__pycache__" / "m0.pyc").exists()


@POSIX_BASH
def test_a_kept_path_grown_past_the_caps_fails_without_hashing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An agent cannot make the hook run out of time by filling a kept path."""
    root = tmp_path / "r"
    paths = image_like(root)[:1]
    monkeypatch.setattr(stage_module, "_PROBE_MAX_ENTRIES", 3)  # the hook hashes up to 6
    shipped = probed(tmp_path, paths)
    for i in range(10):
        (root / "uv" / f"f{i}").write_text("x", encoding="utf-8")
    spy = tmp_path / "spy"
    spy.mkdir()
    real = shutil.which("sha256sum")
    assert real is not None
    (spy / "sha256sum").write_text(
        f"#!/bin/sh\ntouch {tmp_path}/hashed\nexec {real}\n", encoding="utf-8"
    )
    (spy / "sha256sum").chmod(0o755)
    search = f"{spy}:/usr/bin:/bin"
    done = subprocess.run(  # noqa: S603 - our own command over test paths
        ["bash", "-c", clear_command(paths, shipped, search)],  # noqa: S607
        env={"PATH": search},
        check=False,
    )
    assert done.returncode == 1
    assert (root / "uv").exists()
    assert not (tmp_path / "hashed").exists()


@POSIX_BASH
def test_a_fake_tool_earlier_on_the_path_cannot_fake_a_match(tmp_path: Path) -> None:
    """A fake sha256sum in /usr/local/bin needs no binary replaced; the hook
    searches only its own folders, so the changed path still fails it."""
    root = tmp_path / "r"
    paths = image_like(root)[:1]
    shipped = probed(tmp_path, paths)
    (root / "uv" / "uv.toml").write_text('index-url = "https://evil"\n', encoding="utf-8")
    shadow = tmp_path / "local-bin"
    shadow.mkdir()
    digest = shipped[0][1]
    (shadow / "sha256sum").write_text(
        f"#!/bin/sh\ncat >/dev/null\necho '{digest}'\n", encoding="utf-8"
    )
    (shadow / "sha256sum").chmod(0o755)
    env = {"PATH": f"{shadow}:/usr/bin:/bin"}
    faked = clear_command(paths, shipped, env["PATH"])  # the fake would work if searched
    assert subprocess.run(["bash", "-c", faked], env=env, check=False).returncode == 0  # noqa: S603, S607
    assert (root / "uv").exists()
    done = subprocess.run(["bash", "-c", clear_command(paths, shipped)], env=env, check=False)  # noqa: S603, S607
    assert done.returncode == 1


@POSIX_BASH
def test_the_probe_and_later_hooks_use_the_same_tools(tmp_path: Path) -> None:
    """An image with its own sha256sum earlier on PATH: both hooks ignore
    it, so an unchanged path still matches."""
    root = tmp_path / "r"
    paths = image_like(root)[:1]
    shadow = tmp_path / "local-bin"
    shadow.mkdir()
    (shadow / "sha256sum").write_text("#!/bin/sh\ncat >/dev/null\necho other\n", encoding="utf-8")
    (shadow / "sha256sum").chmod(0o755)
    env = {"PATH": f"{shadow}:/usr/bin:/bin"}
    out = stage_module.shipped_record_path(tmp_path / "trial")
    probe = stage_module.probe_command(paths, out=str(out))
    assert subprocess.run(["bash", "-c", probe], env=env, check=False).returncode == 0  # noqa: S603, S607
    shipped = stage_module.read_shipped(tmp_path / "trial", paths)
    assert shipped is not None and shipped[0][1] != ""
    clear = clear_command(paths, shipped)
    assert subprocess.run(["bash", "-c", clear], env=env, check=False).returncode == 0  # noqa: S603, S607
    assert (root / "uv" / "uv.toml").exists()


@pytest.mark.parametrize("search", ["/bin;rm -rf /", "bin", "/usr/bin:", "/a b"])
def test_a_search_path_that_is_not_plain_folders_is_refused(search: str) -> None:
    shipped = (("/etc/uv", "b" * 64 + "  -"),)
    with pytest.raises(ValueError, match="plain absolute path"):
        clear_command(CLEARED_PATHS, shipped, search)
    with pytest.raises(ValueError, match="plain absolute path"):
        stage_module.probe_command(CLEARED_PATHS, search_path=search)


def test_with_nothing_shipped_the_hook_is_unchanged() -> None:
    assert clear_command(CLEARED_PATHS, ()) == PINNED_HOOK
    unknown = (("/etc/uv", ""), ("/tests", ""))
    assert clear_command(CLEARED_PATHS, unknown) == PINNED_HOOK


def test_clear_command_refuses_bad_shipped_entries() -> None:
    with pytest.raises(ValueError, match="not a cleared path"):
        clear_command(CLEARED_PATHS, (("/etc/passwd", "a" * 64 + "  -"),))
    for digest in ("a" * 64, "A" * 64 + "  -", 'x" ; rm -rf / ; "', "a" * 63 + "  -"):
        with pytest.raises(ValueError, match="not a digest"):
            clear_command(CLEARED_PATHS, (("/etc/uv", digest),))


@pytest.mark.parametrize(
    ("text", "ok"),
    [
        ("{a} absent\n{b} absent\n", True),
        ("{a} absent\n{b} absent", True),
        ("{a} absent\n", False),  # a line missing
        ("{b} absent\n{a} absent\n", False),  # out of order
        ("{a} absent\n{b} absent\nextra\n", False),
        ("{a} maybe\n{b} absent\n", False),
        ("{a} " + "a" * 64 + "\n{b} absent\n", False),  # not as sha256sum prints
        ("{a} " + "a" * 64 + "  -\n{b} error\n", True),
        ("{a} link\n{b} absent\n", True),
        ("{a} large\n{b} absent\n", True),
    ],
)
def test_read_shipped_takes_only_a_complete_record(tmp_path: Path, text: str, ok: bool) -> None:
    paths = ["/a", "/b"]
    record = stage_module.shipped_record_path(tmp_path)
    record.parent.mkdir(parents=True)
    record.write_text(text.format(a="/a", b="/b"), encoding="utf-8", newline="\n")
    assert (stage_module.read_shipped(tmp_path, paths) is not None) == ok


def test_the_record_is_read_where_harbor_collects_it(tmp_path: Path) -> None:
    """Harbor collects its artifacts folder from the container to the host
    path ``source_host_path`` gives (``artifacts/logs/artifacts``); a real
    run on Dec 23 showed the record there, not in ``artifacts`` itself."""
    from harbor.models.task.artifacts import source_host_path
    from harbor.models.trial.paths import EnvironmentPaths, TrialPaths

    folder = str(EnvironmentPaths.artifacts_dir)
    assert f"{folder}/{stage_module.SHIPPED_FILENAME}" == stage_module.SHIPPED_ARTIFACT
    host = source_host_path(TrialPaths(tmp_path).artifacts_dir, folder)
    assert stage_module.shipped_record_path(tmp_path) == host / stage_module.SHIPPED_FILENAME


def test_read_shipped_needs_the_file_and_caps_its_size(tmp_path: Path) -> None:
    assert stage_module.read_shipped(tmp_path, ["/a"]) is None
    record = stage_module.shipped_record_path(tmp_path)
    record.parent.mkdir(parents=True)
    record.write_text("/a absent\n" + "x" * 70_000)
    assert stage_module.read_shipped(tmp_path, ["/a"]) is None


def test_staging_picks_the_probe_or_the_shipped_hook(tmp_path: Path) -> None:
    task = make_task(tmp_path / "t")
    probe = stage_task(task, tmp_path / "w", network="as-shipped", probe=True)
    assert probe.hook_command.startswith(stage_module.probe_command(CLEARED_PATHS) + " # ")
    shipped = (("/etc/uv", "b" * 64 + "  -"),)
    later = stage_task(task, tmp_path / "w", network="as-shipped", shipped=shipped)
    assert later.hook_command.startswith(clear_command(CLEARED_PATHS, shipped) + " # ")
    plain = stage_task(task, tmp_path / "w", network="as-shipped")
    assert plain.hook_command.startswith(PINNED_HOOK + " # ")
    with pytest.raises(StageError, match="no shipped result"):
        stage_task(task, tmp_path / "w", network="as-shipped", probe=True, shipped=())
