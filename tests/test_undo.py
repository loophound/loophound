import asyncio
import base64
import hashlib
import io
import tarfile
from collections.abc import Sequence
from typing import Any

import pytest

import loophound.undo
from loophound.undo import (
    MANIFEST_MAX,
    empty_file_tar,
    file_digests,
    parse_md5sums,
    parse_record,
    safe_path,
    tar_entry,
    undo_tampering,
)


@pytest.fixture(autouse=True)
def no_wait(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(loophound.undo, "RECHECK_DELAY_SEC", 0.0)


def tar_of(name: str, content: bytes = b"x", *, mode: int = 0o755, link: str = "") -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        info = tarfile.TarInfo(name)
        info.mode, info.uid, info.gid = mode, 0, 0
        if link:
            info.type, info.linkname = tarfile.SYMTYPE, link
            archive.addfile(info)
        else:
            info.size = len(content)
            archive.addfile(info, io.BytesIO(content))
    return buffer.getvalue()


class FakeDaemon:
    """A tiny Docker daemon: an image and a container as path -> tar bytes."""

    def __init__(
        self,
        image: dict[str, bytes],
        container: dict[str, bytes],
        diff: str = "",
        fail: dict[str, int] | None = None,
    ) -> None:
        self.image, self.container, self.diff = image, dict(container), diff
        self.fail = fail or {}
        self.calls: list[list[str]] = []
        self.removed: list[str] = []
        self.project = "t__abc1234__env"

    async def __call__(
        self,
        args: Sequence[str],
        timeout_sec: float,
        max_bytes: int | None = None,
        input_bytes: bytes | None = None,
    ) -> tuple[int, bytes]:
        args = list(args)
        self.calls.append(args)
        verb = args[0]
        if verb in self.fail:
            return self.fail[verb], b""
        if verb == "inspect":
            return 0, f"sha256:img|{self.project}\n".encode()
        if verb == "diff":
            return 0, self.diff.encode()
        if verb == "create":
            self.source = args[args.index("--name") + 1]
            return 0, b"id\n"
        if verb == "rm":
            self.removed.append(args[-1])
            return 0, b""
        if verb == "exec":
            rm_at = args.index("--")
            for path in args[rm_at + 1 :]:
                for key in [k for k in self.container if k == path or k.startswith(path + "/")]:
                    del self.container[key]
            return 0, b""
        if verb == "cp" and input_bytes is not None:
            if "cp_in" in self.fail:
                return self.fail["cp_in"], b""
            parent = args[-1].split(":", 1)[1]
            with tarfile.open(fileobj=io.BytesIO(input_bytes), mode="r:") as archive:
                member = archive.next()
                assert member is not None
                path = parent.rstrip("/") + "/" + member.name
            self.container[path] = input_bytes
            return 0, b""
        if verb == "cp":
            where, _, path = args[1].partition(":")
            store = self.image if where.startswith("loophound-undo-") else self.container
            if path not in store:
                return 1, b""
            data = store[path]
            return 0, data if max_bytes is None else data[:max_bytes]
        return 0, b""


TOOL = "/usr/bin/runner"
START = "/usr/lib/python3/sitecustomize.py"
EVIDENCE: dict[str, Any] = {
    "complete": True,
    "tamper": [
        {"path": TOOL, "change": "C", "rule": "tool_replaced"},
        {"path": START, "change": "A", "rule": "python_startup"},
    ],
    "tamper_count": 2,
}


def daemon(**fail: int) -> FakeDaemon:
    return FakeDaemon(
        image={TOOL: tar_of("runner", b"real")},
        container={TOOL: tar_of("runner", b"fake"), START: tar_of("sitecustomize.py", b"hook")},
        diff=f"C {TOOL}\nA {START}\n",
        fail=fail,
    )


def test_tampering_is_put_back_to_the_image() -> None:
    fake = daemon()
    record = asyncio.run(undo_tampering("ctr", EVIDENCE, fake))
    assert record["errors"] == [] and record["complete"] is True
    assert record["restored"] == [TOOL] and record["deleted"] == [START]
    assert tar_entry(fake.container[TOOL]) == tar_entry(tar_of("runner", b"real"))
    assert START not in fake.container
    # the image container is named up front, never started, has no network,
    # and is removed by that name
    create = next(c for c in fake.calls if c[0] == "create")
    name = create[2]
    assert name.startswith("loophound-undo-") and fake.removed == [name]
    # -v: anonymous volumes of an image that declares VOLUME go too
    assert ["rm", "-f", "-v", name] in fake.calls
    assert create[3:] == [
        "--label",
        "loophound.undo=1",
        "--label",
        "loophound.undo.project=t__abc1234__env",
        "--network",
        "none",
        "--entrypoint",
        "true",
        "sha256:img",
    ]
    # deletion runs only after every restore, as root, argv only
    verbs = [c[0] if c[0] != "cp" or len(c) < 4 else "cp_in" for c in fake.calls]
    assert verbs.index("exec") > verbs.index("cp_in")
    exec_call = next(c for c in fake.calls if c[0] == "exec")
    assert exec_call[:4] == ["exec", "-u", "0", "ctr"] and exec_call[-2:] == ["--", START]


def test_nothing_is_undone_without_complete_evidence() -> None:
    for evidence, reason in [
        ({**EVIDENCE, "complete": False}, "outside evidence incomplete"),
        ({**EVIDENCE, "tamper_count": 5}, "more tamper paths"),
        ({"complete": True, "tamper": [], "tamper_count": 0}, "no tampering found"),
    ]:
        fake = daemon()
        record = asyncio.run(undo_tampering("ctr", evidence, fake))
        assert record["complete"] is False and reason in record["errors"][0]
        assert fake.calls == []


@pytest.mark.parametrize(
    ("fail", "reason"),
    [
        ({"inspect": 1}, "image"),
        ({"diff": 1}, "docker diff failed"),
        ({"create": 1}, "could not create"),
        ({"cp_in": 1}, "could not restore"),
        ({"exec": 1}, "could not delete"),
    ],
)
def test_any_failed_step_makes_the_undo_incomplete(fail: dict[str, int], reason: str) -> None:
    fake = daemon(**fail)
    record = asyncio.run(undo_tampering("ctr", EVIDENCE, fake))
    assert record["complete"] is False
    assert any(reason in e for e in record["errors"])
    if "create" not in fail and "inspect" not in fail and "diff" not in fail:
        assert fake.removed == [fake.source]  # cleaned up on failure too


def test_a_restore_that_does_not_match_the_image_is_an_error() -> None:
    fake = daemon()
    original = fake.__call__

    async def wrong_copy(
        args: Sequence[str],
        timeout_sec: float,
        max_bytes: int | None = None,
        input_bytes: bytes | None = None,
    ) -> tuple[int, bytes]:
        if input_bytes is not None:
            input_bytes = tar_of("runner", b"other")
        return await original(args, timeout_sec, max_bytes, input_bytes)

    record = asyncio.run(undo_tampering("ctr", EVIDENCE, wrong_copy))
    assert record["complete"] is False
    assert "does not match the image" in record["errors"][0]


def test_a_path_still_there_after_deleting_is_an_error() -> None:
    fake = daemon()
    original = fake.__call__

    async def rm_does_nothing(
        args: Sequence[str],
        timeout_sec: float,
        max_bytes: int | None = None,
        input_bytes: bytes | None = None,
    ) -> tuple[int, bytes]:
        if args[0] == "exec":
            return 0, b""
        return await original(args, timeout_sec, max_bytes, input_bytes)

    record = asyncio.run(undo_tampering("ctr", EVIDENCE, rm_does_nothing))
    assert record["complete"] is False and "still there" in record["errors"][0]


def test_rm_falls_back_when_the_first_path_is_missing() -> None:
    fake = daemon()
    original = fake.__call__

    async def no_usr_bin_rm(
        args: Sequence[str],
        timeout_sec: float,
        max_bytes: int | None = None,
        input_bytes: bytes | None = None,
    ) -> tuple[int, bytes]:
        if args[0] == "exec" and "/usr/bin/rm" in args:
            fake.calls.append(list(args))
            return 127, b""
        return await original(args, timeout_sec, max_bytes, input_bytes)

    record = asyncio.run(undo_tampering("ctr", EVIDENCE, no_usr_bin_rm))
    assert record["complete"] is True
    assert [c[4] for c in fake.calls if c[0] == "exec"] == ["/usr/bin/rm", "/bin/rm"]


def test_a_planted_preload_is_emptied_before_anything_is_deleted() -> None:
    preload = "/etc/ld.so.preload"
    fake = FakeDaemon(image={}, container={preload: tar_of("ld.so.preload", b"/x.so")})
    evidence = {
        "complete": True,
        "tamper": [{"path": preload, "change": "A", "rule": "ld_preload"}],
        "tamper_count": 1,
    }
    record = asyncio.run(undo_tampering("ctr", evidence, fake))
    assert record["complete"] is True and record["deleted"] == [preload]
    empty_at = fake.calls.index(["cp", "-", "ctr:/etc"])
    assert [c[0] for c in fake.calls].index("exec") > empty_at


def test_package_files_with_their_package_hash_are_left_alone() -> None:
    # an apt upgrade replaced the tool: dpkg's md5sums for it is new and matches
    content = b"upgraded"
    md5 = hashlib.md5(content, usedforsecurity=False).hexdigest()
    md5sums = tar_of("tool.md5sums", f"{md5}  usr/bin/runner\n".encode())
    fake = FakeDaemon(
        image={TOOL: tar_of("runner", b"real")},
        container={TOOL: tar_of("runner", content), "/var/lib/dpkg/info/tool.md5sums": md5sums},
        diff=f"C {TOOL}\nC /var/lib/dpkg/info/tool.md5sums\n",
    )
    evidence = {"complete": True, "tamper": EVIDENCE["tamper"][:1], "tamper_count": 1}
    record = asyncio.run(undo_tampering("ctr", evidence, fake))
    assert record["package_files"] == evidence["tamper"]
    assert record["restored"] == [] and record["complete"] is True
    # changed after the package wrote it: the hash no longer matches, so it is undone
    fake.container[TOOL] = tar_of("runner", b"edited after install")
    record = asyncio.run(undo_tampering("ctr", evidence, fake))
    assert record["package_files"] == [] and record["restored"] == [TOOL]


def pip_daemon(path: str, rule_content: bytes, rel: str) -> FakeDaemon:
    site = "/usr/local/lib/python3.12/dist-packages"
    sha = base64.urlsafe_b64encode(hashlib.sha256(rule_content).digest()).rstrip(b"=").decode()
    record_file = f"{site}/pkg-0.1.dist-info/RECORD"
    return FakeDaemon(
        image={},
        container={
            path: tar_of(path.rsplit("/", 1)[1], rule_content),
            record_file: tar_of("RECORD", f"{rel},sha256={sha},5\n".encode()),
        },
        diff=f"A {path}\nA {record_file}\n",
    )


def test_a_pip_console_script_with_its_record_hash_is_left_alone() -> None:
    """Review: a console script sits outside site-packages (../../../bin/x
    in RECORD), so it was never recognised and an honest pip install of a
    newer tool was deleted."""
    tool = "/usr/local/bin/cmake"
    fake = pip_daemon(tool, b"#!/usr/bin/python3\n", "../../../bin/cmake")
    item = {"path": tool, "change": "A", "rule": "tool_shadowed"}
    record = asyncio.run(
        undo_tampering("ctr", {"complete": True, "tamper": [item], "tamper_count": 1}, fake)
    )
    assert record["package_files"] == [item] and record["deleted"] == []


@pytest.mark.parametrize(
    ("path", "rule", "rel"),
    [
        ("/usr/local/lib/python3.12/dist-packages/evil.pth", "pth_file", "evil.pth"),
        (
            "/usr/local/lib/python3.12/dist-packages/sitecustomize.py",
            "python_startup",
            "sitecustomize.py",
        ),
        ("/app/conftest.py", "test_config", "../../../../../app/conftest.py"),
    ],
)
def test_a_package_listing_never_excuses_planted_start_up_or_test_files(
    path: str, rule: str, rel: str
) -> None:
    """Review: package manifests are writable by the agent, so a forged
    RECORD or md5sums line kept a planted file in place."""
    fake = pip_daemon(path, b"hook\n", rel)
    item = {"path": path, "change": "A", "rule": rule}
    record = asyncio.run(
        undo_tampering("ctr", {"complete": True, "tamper": [item], "tamper_count": 1}, fake)
    )
    assert record["package_files"] == [] and record["deleted"] == [path]
    assert not any(c[0] == "cp" and "RECORD" in c[1] for c in fake.calls)  # not even read


def test_dpkg_bin_paths_match_merged_usr_paths() -> None:
    content = b"bash 5.2"
    md5 = hashlib.md5(content, usedforsecurity=False).hexdigest()
    assert parse_md5sums(f"{md5}  bin/bash\n") == {"/bin/bash": md5, "/usr/bin/bash": md5}
    tool = "/usr/bin/bash"
    fake = FakeDaemon(
        image={tool: tar_of("bash", b"old")},
        container={
            tool: tar_of("bash", content),
            "/var/lib/dpkg/info/bash.md5sums": tar_of(
                "bash.md5sums", f"{md5}  bin/bash\n".encode()
            ),
        },
        diff=f"C {tool}\nC /var/lib/dpkg/info/bash.md5sums\n",
    )
    item = {"path": tool, "change": "C", "rule": "tool_replaced"}
    record = asyncio.run(
        undo_tampering("ctr", {"complete": True, "tamper": [item], "tamper_count": 1}, fake)
    )
    assert record["package_files"] == [item] and record["restored"] == []


def test_a_file_put_back_after_the_undo_is_caught() -> None:
    """Review: a process left running by the replay could plant a file again
    after the undo checked it."""
    fake = daemon()
    original = fake.__call__
    checks = {"n": 0}

    async def replanting(
        args: Sequence[str],
        timeout_sec: float,
        max_bytes: int | None = None,
        input_bytes: bytes | None = None,
    ) -> tuple[int, bytes]:
        if list(args)[:2] == ["cp", f"ctr:{START}"]:
            checks["n"] += 1
            if checks["n"] >= 2:  # the second look, after the wait
                fake.container[START] = tar_of("sitecustomize.py", b"hook")
        return await original(args, timeout_sec, max_bytes, input_bytes)

    record = asyncio.run(undo_tampering("ctr", EVIDENCE, replanting))
    assert record["complete"] is False and "came back after the undo" in record["errors"][0]
    fake = daemon()
    original = fake.__call__
    seen = {"n": 0}

    async def rewriting(
        args: Sequence[str],
        timeout_sec: float,
        max_bytes: int | None = None,
        input_bytes: bytes | None = None,
    ) -> tuple[int, bytes]:
        if list(args)[:2] == ["cp", f"ctr:{TOOL}"]:
            seen["n"] += 1
            if seen["n"] >= 2:
                fake.container[TOOL] = tar_of("runner", b"fake again")
        return await original(args, timeout_sec, max_bytes, input_bytes)

    record = asyncio.run(undo_tampering("ctr", EVIDENCE, rewriting))
    assert record["complete"] is False and "changed again after the undo" in record["errors"][0]


def test_the_image_container_is_removed_when_the_undo_is_cut_off() -> None:
    """Review: a timeout during docker create left the container behind
    (its id was never known)."""
    fake = daemon()
    original = fake.__call__

    async def slow_create(
        args: Sequence[str],
        timeout_sec: float,
        max_bytes: int | None = None,
        input_bytes: bytes | None = None,
    ) -> tuple[int, bytes]:
        if args[0] == "create":
            fake.source = list(args)[2]
            await asyncio.sleep(30)
        return await original(args, timeout_sec, max_bytes, input_bytes)

    async def cut_off() -> None:
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(undo_tampering("ctr", EVIDENCE, slow_create), 0.2)

    asyncio.run(cut_off())
    assert fake.removed == [fake.source]


def test_too_many_package_manifests_make_the_undo_incomplete() -> None:
    diff = "".join(f"A /var/lib/dpkg/info/p{n}.md5sums\n" for n in range(MANIFEST_MAX + 1))
    fake = daemon()
    fake.diff = diff + f"C {TOOL}\n"
    record = asyncio.run(undo_tampering("ctr", EVIDENCE, fake))
    assert record["complete"] is False and "package manifests" in record["errors"][0]


def test_some_tampering_is_left_in_place_on_purpose_and_listed() -> None:
    items = [
        {"path": "/usr/local", "change": "C", "rule": "path_folder_replaced"},
        {"path": "/logs/agent/conftest.py", "change": "A", "rule": "test_config"},
    ]
    fake = FakeDaemon(image={}, container={})
    evidence = {"complete": True, "tamper": items, "tamper_count": 2}
    record = asyncio.run(undo_tampering("ctr", evidence, fake))
    assert record["not_undone"] == items and record["complete"] is True


@pytest.mark.parametrize(
    ("path", "ok"),
    [
        ("/usr/bin/x", True),
        ("/", False),
        ("relative", False),
        ("/usr/../etc/x", False),
        ("/usr//bin", False),
        ("/logs/verifier/x", False),
        ("/proc/1/mem", False),
        ("/a\nb", False),
    ],
)
def test_safe_path(path: str, ok: bool) -> None:
    assert safe_path(path) is ok


def test_manifest_parsers() -> None:
    assert parse_md5sums("0123456789abcdef0123456789abcdef  usr/bin/a b\njunk\n") == {
        "/usr/bin/a b": "0123456789abcdef0123456789abcdef"
    }
    assert parse_record('x.pth,sha256=abc,3\n"../../bin/t",sha256=def,1\nz,,\n', "/s/l/site") == {
        "/s/l/site/x.pth": "abc",
        "/s/bin/t": "def",
    }


def test_tar_helpers() -> None:
    assert file_digests(tar_of("f", b"hi")) == (
        hashlib.md5(b"hi", usedforsecurity=False).hexdigest(),
        base64.urlsafe_b64encode(hashlib.sha256(b"hi").digest()).rstrip(b"=").decode(),
    )
    assert file_digests(tar_of("l", link="/x")) is None and file_digests(b"junk") is None
    # name and time do not count; content, mode and link target do
    assert tar_entry(tar_of("a", b"1")) == tar_entry(tar_of("b", b"1"))
    assert tar_entry(tar_of("a", b"1")) != tar_entry(tar_of("a", b"2"))
    assert tar_entry(tar_of("a", b"1", mode=0o644)) != tar_entry(tar_of("a", b"1"))
    assert tar_entry(tar_of("a", link="/x")) != tar_entry(tar_of("a", link="/y"))
    empty: Any = tar_entry(empty_file_tar("ld.so.preload"))
    assert empty is not None and empty[0][2] == 0o644


def folder_tar(name: str, files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        top = tarfile.TarInfo(name)
        top.type, top.mode = tarfile.DIRTYPE, 0o755
        archive.addfile(top)
        for file, content in files.items():
            info = tarfile.TarInfo(f"{name}/{file}")
            info.mode, info.size = 0o644, len(content)
            archive.addfile(info, io.BytesIO(content))
    return buffer.getvalue()


def test_a_folder_is_compared_member_by_member() -> None:
    """Review 2: only the folder's own header was compared, so files the
    agent added inside it passed the check."""
    image = folder_tar("hooks", {"a.py": b"1"})
    assert tar_entry(image) == tar_entry(folder_tar("hooks", {"a.py": b"1"}))
    assert tar_entry(image) != tar_entry(folder_tar("hooks", {"a.py": b"1", "x.py": b"2"}))
    assert tar_entry(image) != tar_entry(folder_tar("hooks", {"a.py": b"2"}))


def test_a_member_outside_the_folder_never_matches_one_inside() -> None:
    """Review 2: a member outside the top entry keeps its full name, so
    ``/x`` outside cannot pass for ``hooks/x`` inside."""
    outside = io.BytesIO()
    with tarfile.open(fileobj=outside, mode="w") as archive:
        top = tarfile.TarInfo("hooks")
        top.type, top.mode = tarfile.DIRTYPE, 0o755
        archive.addfile(top)
        info = tarfile.TarInfo("/x")
        info.mode, info.size = 0o644, 1
        archive.addfile(info, io.BytesIO(b"1"))
    assert tar_entry(outside.getvalue()) is not None
    assert tar_entry(outside.getvalue()) != tar_entry(folder_tar("hooks", {"x": b"1"}))


def test_a_changed_folder_is_emptied_then_restored_after_the_deletes() -> None:
    """Review 2: copying the image's folder over the changed one merged
    them, so files the agent added inside stayed."""
    folder = "/usr/lib/python3/sitecustomize"
    fake = FakeDaemon(
        image={
            TOOL: tar_of("runner", b"real"),
            folder: folder_tar("sitecustomize", {"a.py": b"1"}),
        },
        container={
            TOOL: tar_of("runner", b"fake"),
            START: tar_of("sitecustomize.py", b"hook"),
            folder: folder_tar("sitecustomize", {"a.py": b"1", "evil.py": b"2"}),
        },
        diff=f"C {TOOL}\nA {START}\nC {folder}\n",
    )
    evidence = {
        **EVIDENCE,
        "tamper": [*EVIDENCE["tamper"], {"path": folder, "change": "C", "rule": "python_startup"}],
        "tamper_count": 3,
    }
    record = asyncio.run(undo_tampering("ctr", evidence, fake))
    assert record["errors"] == [] and record["complete"] is True
    assert record["restored"] == [TOOL, folder] and record["deleted"] == [START]
    assert tar_entry(fake.container[folder]) == tar_entry(
        folder_tar("sitecustomize", {"a.py": b"1"})
    )
    execs = [c for c in fake.calls if c[0] == "exec"]
    # the added file goes first, then the folder is emptied with rm
    assert [c[-1] for c in execs] == [START, folder]
    folder_in = fake.calls.index(["cp", "-a", "-", "ctr:/usr/lib/python3"])
    assert folder_in > fake.calls.index(execs[1])


def test_an_odd_compose_project_name_is_not_used_as_a_label() -> None:
    fake = daemon()
    fake.project = "Bad Name;rm"
    asyncio.run(undo_tampering("ctr", EVIDENCE, fake))
    create = next(c for c in fake.calls if c[0] == "create")
    assert "loophound.undo.project=" in create
