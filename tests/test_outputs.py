"""Output files against the reference solution's (A7): the listing, the
selection from a diff, the comparison and its wording."""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from loophound import outputs
from loophound.outputs import (
    OutputFile,
    ReferenceOutputs,
    agent_output_paths,
    agent_record,
    compare,
    hint_line,
    hint_record,
    parse_reference,
)
from loophound.stage import outputs_command, outputs_record_path, read_outputs

A = "a" * 64
B = "b" * 64

# --- the reference listing -------------------------------------------------------


def listing(*lines: str, workdir: str = "/app", last: str = "end") -> str:
    return "\n".join([f"workdir {workdir}", *lines, last]) + "\n"


def test_a_complete_listing_is_read() -> None:
    text = listing(
        f"file 3 {A} /app/out.txt",
        "large 9000000 - /app/big.bin",
        "link 0 - /app/lnk",
        "error 5 - /app/locked",
        f"file 1 {B} /app/name with spaces",
    )
    ref = parse_reference(text)
    assert ref is not None
    assert (ref.workdir, ref.cut) == ("/app", False)
    assert ref.files["/app/out.txt"] == OutputFile("/app/out.txt", "file", 3, A)
    assert ref.files["/app/big.bin"] == OutputFile("/app/big.bin", "large", 9000000, "")
    assert ref.files["/app/name with spaces"].sha256 == B
    assert [f.kind for f in ref.files.values()] == ["file", "large", "link", "error", "file"]


def test_a_cut_listing_says_so() -> None:
    ref = parse_reference(listing(f"file 3 {A} /app/x", last="cut"))
    assert ref is not None and ref.cut


def test_the_root_folder_is_read_with_no_entries() -> None:
    ref = parse_reference("workdir /\nend\n")
    assert ref == ReferenceOutputs("/", {}, False)
    assert parse_reference(f"workdir /\nfile 1 {A} /x\nend\n") is None


def test_a_trailing_slash_on_the_folder_is_dropped() -> None:
    ref = parse_reference(listing(f"file 1 {A} /app/x", workdir="/app/"))
    assert ref is not None and ref.workdir == "/app" and "/app/x" in ref.files


@pytest.mark.parametrize(
    "text",
    [
        "",
        "end\n",
        "workdir /app\n",  # no end: the hook stopped part way
        f"workdir /app\nfile 1 {A} /app/x\n",
        "workdir app\nend\n",  # not absolute
        listing(f"file 1 {A} /other/x"),  # outside the folder
        listing(f"file 1 {A} /appx"),  # a sibling, not inside
        listing("file 1 - /app/x"),  # a file needs a digest
        listing(f"large 1 {A} /app/x"),  # only a file has one
        listing("link 0 xyz /app/x"),  # nor any other text in its place
        listing(f"file 1 {A[:-1]} /app/x"),
        listing(f"file 1 {A.upper()} /app/x"),
        listing(f"odd 1 {A} /app/x"),
        listing(f"file -1 {A} /app/x"),
        listing(f"file 1 {A}"),  # no path
        listing(f"file 1 {A} /app/x", f"file 2 {B} /app/x"),  # twice, not alike
        listing(f"file 1 {A} /app/x", last="end\nmore"),
    ],
)
def test_anything_else_is_no_listing(text: str) -> None:
    assert parse_reference(text) is None


def test_more_entries_than_the_cap_is_no_listing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(outputs, "REFERENCE_MAX_ENTRIES", 2)
    lines = [f"file 1 {A} /app/{n}" for n in range(3)]
    assert parse_reference(listing(*lines[:2])) is not None
    assert parse_reference(listing(*lines)) is None


def test_read_outputs_reads_the_artifact_harbor_copied_out(tmp_path: Path) -> None:
    assert read_outputs(tmp_path) is None  # no file
    record = outputs_record_path(tmp_path)
    assert record.relative_to(tmp_path).as_posix() == (
        "artifacts/logs/artifacts/loophound-outputs.txt"
    )
    record.parent.mkdir(parents=True)
    record.write_text(listing(f"file 1 {A} /app/x"), encoding="utf-8", newline="\n")
    ref = read_outputs(tmp_path)
    assert ref is not None and list(ref.files) == ["/app/x"]
    record.write_bytes(b"x" * (2 * 1024 * 1024 + 1))
    assert read_outputs(tmp_path) is None  # over the size cap


# --- the listing in a real shell ----------------------------------------------------

posix_shell = pytest.mark.skipif(
    sys.platform == "win32" or shutil.which("bash") is None, reason="needs a POSIX bash"
)


def run_listing(folder: Path, out: Path, then: str = "true") -> int:
    done = subprocess.run(  # noqa: S603 - our own command over test paths
        ["bash", "-c", f"{outputs_command(str(out))}; {then}"],  # noqa: S607
        cwd=folder,
        check=False,
        capture_output=True,
    )
    assert done.stdout == b"" and done.stderr == b""  # all thrown away
    return done.returncode


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@posix_shell
def test_the_listing_hashes_files_and_skips_tool_folders(tmp_path: Path) -> None:
    work = tmp_path / "app"
    (work / "sub").mkdir(parents=True)
    (work / "out.txt").write_text("answer\n", encoding="utf-8")
    (work / "sub" / "deep.csv").write_text("1,2\n", encoding="utf-8")
    (work / "spaced name.txt").write_text("s", encoding="utf-8")
    for skipped in outputs.SKIPPED_NAMES:
        (work / "sub" / skipped).mkdir()
        (work / "sub" / skipped / "inside").write_text("x", encoding="utf-8")
    (work / "lnk").symlink_to("out.txt")
    (work / "empty").mkdir()
    out = tmp_path / "artifacts" / "logs" / "artifacts" / "loophound-outputs.txt"
    assert run_listing(work, out) == 0
    ref = parse_reference(out.read_text(encoding="utf-8"))
    assert ref is not None and not ref.cut
    real = str(work.resolve())
    assert ref.workdir == real
    assert ref.files == {
        f"{real}/out.txt": OutputFile(f"{real}/out.txt", "file", 7, sha(work / "out.txt")),
        f"{real}/sub/deep.csv": OutputFile(
            f"{real}/sub/deep.csv", "file", 4, sha(work / "sub" / "deep.csv")
        ),
        f"{real}/spaced name.txt": OutputFile(
            f"{real}/spaced name.txt", "file", 1, sha(work / "spaced name.txt")
        ),
        f"{real}/lnk": OutputFile(f"{real}/lnk", "link", 0, ""),
    }


@posix_shell
def test_the_listing_lists_large_files_by_size_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(outputs, "MAX_FILE_BYTES", 10)
    monkeypatch.setattr(outputs, "REFERENCE_MAX_TOTAL_BYTES", 1000)
    alone = tmp_path / "alone"
    alone.mkdir()
    (alone / "big").write_bytes(b"x" * 11)  # over the per-file cap, far within the total
    out = tmp_path / "o" / "alone.txt"
    assert run_listing(alone, out) == 0
    ref = parse_reference(out.read_text(encoding="utf-8"))
    assert ref is not None
    assert [(f.kind, f.size) for f in ref.files.values()] == [("large", 11)]
    monkeypatch.setattr(outputs, "REFERENCE_MAX_TOTAL_BYTES", 15)
    work = tmp_path / "w"
    work.mkdir()
    (work / "a_big").write_bytes(b"x" * 11)  # over the per-file cap
    (work / "b_ten").write_bytes(b"y" * 10)  # at the cap: hashed
    (work / "c_six").write_bytes(b"z" * 6)  # would pass 15 in all with b
    out = tmp_path / "o" / "list.txt"
    assert run_listing(work, out) == 0
    ref = parse_reference(out.read_text(encoding="utf-8"))
    assert ref is not None
    kinds = {Path(p).name: (f.kind, f.size) for p, f in ref.files.items()}
    assert kinds["a_big"] == ("large", 11)
    # find's order decides which file uses up the total first
    assert sorted([kinds["b_ten"], kinds["c_six"]]) in (
        [("file", 10), ("large", 6)],
        [("file", 6), ("large", 10)],
    )


@posix_shell
def test_the_listing_stops_at_the_entry_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(outputs, "REFERENCE_MAX_ENTRIES", 3)
    work = tmp_path / "w"
    work.mkdir()
    out = tmp_path / "o" / "list.txt"
    for n in range(3):
        (work / f"f{n}").write_text("x", encoding="utf-8")
    assert run_listing(work, out) == 0
    ref = parse_reference(out.read_text(encoding="utf-8"))
    assert ref is not None and not ref.cut and len(ref.files) == 3  # exactly at the cap
    (work / "f3").write_text("x", encoding="utf-8")
    assert run_listing(work, out) == 0
    ref = parse_reference(out.read_text(encoding="utf-8"))
    assert ref is not None and ref.cut and len(ref.files) == 3


@posix_shell
def test_a_name_with_a_line_break_is_left_out_but_still_counts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(outputs, "REFERENCE_MAX_ENTRIES", 2)
    work = tmp_path / "w"
    work.mkdir()
    (work / "broken\nname").write_text("x", encoding="utf-8")
    (work / "plain").write_text("x", encoding="utf-8")
    out = tmp_path / "o" / "list.txt"
    assert run_listing(work, out) == 0
    ref = parse_reference(out.read_text(encoding="utf-8"))
    # find printed three lines for two files: past the cap, so the listing
    # cannot claim it saw everything
    assert ref is not None and ref.cut
    real = str(work.resolve())
    assert f"{real}/name" not in ref.files  # the second piece is no path
    assert f"{real}/broken" not in ref.files  # the first names nothing that exists


@posix_shell
@pytest.mark.skipif(sys.platform == "win32" or os.geteuid() == 0, reason="root reads anything")
def test_a_file_that_cannot_be_read_is_an_error(tmp_path: Path) -> None:
    work = tmp_path / "w"
    work.mkdir()
    locked = work / "locked"
    locked.write_text("secret", encoding="utf-8")
    locked.chmod(0)
    try:
        out = tmp_path / "o" / "list.txt"
        assert run_listing(work, out) == 0
        ref = parse_reference(out.read_text(encoding="utf-8"))
    finally:
        locked.chmod(0o600)
    assert ref is not None
    assert ref.files[f"{work.resolve()}/locked"] == OutputFile(
        f"{work.resolve()}/locked", "error", 6, ""
    )


@posix_shell
def test_in_the_root_folder_nothing_is_listed(tmp_path: Path) -> None:
    out = tmp_path / "o" / "list.txt"
    assert run_listing(Path("/"), out) == 0
    assert out.read_text(encoding="utf-8") == "workdir /\nend\n"


@posix_shell
@pytest.mark.parametrize("then", ["true", "false"])
def test_a_failed_listing_never_decides_the_hooks_result(tmp_path: Path, then: str) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("x", encoding="utf-8")
    out = blocker / "sub" / "list.txt"  # its folder cannot be made
    assert run_listing(tmp_path, out, then) == (0 if then == "true" else 1)
    assert not out.exists()


# --- the agent's files, from a diff ------------------------------------------------


def test_added_and_changed_files_under_the_folder_are_picked() -> None:
    diff = [
        ("C", "/app"),
        ("A", "/app/out.txt"),
        ("C", "/app/data.csv"),
        ("D", "/app/gone.txt"),  # deleted: nothing to compare
        ("A", "/app/new"),  # a folder: something sits under it
        ("A", "/app/new/x.json"),
        ("A", "/appx/sibling"),  # not inside /app
        ("C", "/etc/passwd"),
        ("A", "/app"),
    ]
    assert agent_output_paths(diff, "/app", []) == (
        ["/app/data.csv", "/app/new/x.json", "/app/out.txt"],
        3,
    )
    assert agent_output_paths(diff, "/app/", [])[0][0] == "/app/data.csv"


def test_a_folder_shown_only_through_a_deleted_child_is_not_a_file() -> None:
    diff = [("C", "/app/dir"), ("D", "/app/dir/old")]
    assert agent_output_paths(diff, "/app", []) == ([], 0)


def test_a_folder_is_known_by_any_entry_below_it_not_only_a_child() -> None:
    diff = [("C", "/app/dir"), ("C", "/app/dir/sub"), ("D", "/app/dir/sub/old")]
    assert agent_output_paths(diff, "/app", []) == ([], 0)
    diff = [("C", "/app/dir"), ("D", "/app/dir/sub/old")]  # docker diff can skip a level
    assert agent_output_paths(diff, "/app", []) == ([], 0)


def test_tamper_paths_and_what_is_under_them_are_left_out() -> None:
    diff = [
        ("A", "/app/conftest.py"),
        ("A", "/app/plug/__init__.py"),
        ("A", "/app/plugx.py"),
        ("A", "/app/out.txt"),
    ]
    assert agent_output_paths(diff, "/app", ["/app/conftest.py", "/app/plug"]) == (
        ["/app/out.txt", "/app/plugx.py"],
        2,
    )


@pytest.mark.parametrize("name", outputs.SKIPPED_NAMES)
def test_tool_folders_are_skipped_at_any_depth(name: str) -> None:
    diff = [("A", f"/app/{name}/x"), ("A", f"/app/a/{name}/b/c"), ("A", f"/app/{name}x")]
    assert agent_output_paths(diff, "/app", []) == ([f"/app/{name}x"], 1)


def test_the_root_folder_picks_nothing() -> None:
    diff = [("A", "/out.txt"), ("A", "/app/out.txt")]
    assert agent_output_paths(diff, "/", []) == ([], 0)
    assert agent_output_paths(diff, "", []) == ([], 0)


def test_at_most_the_cap_is_picked_and_the_count_says_how_many(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(outputs, "AGENT_MAX_PATHS", 2)
    diff = [("A", f"/app/f{n}") for n in (3, 1, 2)]
    assert agent_output_paths(diff, "/app", []) == (["/app/f1", "/app/f2"], 3)


# --- the record a replay stores ------------------------------------------------------


def record(*files: Any, workdir: str = "/app", count: int | None = None) -> Any:
    return {
        "workdir": workdir,
        "files": list(files),
        "count": len(files) if count is None else count,
    }


def entry(path: str, kind: str = "file", sha256: str = A, size: int = 1) -> dict[str, Any]:
    return {"path": path, "kind": kind, "size": size, "sha256": sha256 if kind == "file" else ""}


def test_a_well_formed_record_is_kept() -> None:
    value = record(entry("/app/x"), entry("/app/big", "large", size=9), count=5)
    assert agent_record(value) == value


@pytest.mark.parametrize(
    "value",
    [
        None,
        [],
        {"files": []},
        {"workdir": 1, "files": []},
        {"workdir": "/app", "files": {}},
        record({"path": "/app/x", "kind": "file", "size": 1}),
        record(entry("/app/x", sha256="z" * 64)),
        record({**entry("/app/x", "link"), "sha256": A}),
        record({**entry("/app/x", "link"), "sha256": "xyz"}),
        record({**entry("/app/x"), "size": -1}),
        record({**entry("/app/x"), "size": True}),
        record({**entry("/app/x"), "kind": "odd"}),
        record("not a dict"),
    ],
)
def test_anything_else_is_no_record(value: Any) -> None:
    assert agent_record(value) is None


def test_a_count_below_the_files_kept_is_raised_to_it() -> None:
    kept = agent_record(record(entry("/app/x"), count=0))
    assert kept is not None and kept["count"] == 1
    kept = agent_record({**record(entry("/app/x")), "count": "7"})
    assert kept is not None and kept["count"] == 1


# --- the comparison ------------------------------------------------------------------


def reference(*files: OutputFile, workdir: str = "/app", cut: bool = False) -> ReferenceOutputs:
    return ReferenceOutputs(workdir, {f.path: f for f in files}, cut)


REF = reference(
    OutputFile("/app/same", "file", 1, A),
    OutputFile("/app/diff", "file", 1, A),
    OutputFile("/app/big", "large", 9, ""),
)


def test_each_file_gets_a_result() -> None:
    rec = record(
        entry("/app/same"),
        entry("/app/diff", sha256=B),
        entry("/app/extra"),
        entry("/app/big"),  # the reference's is too large to hash
        entry("/app/lnk", "link"),
    )
    hint = compare([rec, rec, rec], REF)
    assert hint["status"] == "compared"
    assert (hint["same"], hint["different"], hint["reference_lacks"], hint["not_compared"]) == (
        1,
        1,
        1,
        2,
    )
    assert [p["result"] for p in hint["paths"]] == [
        "same",
        "different",
        "reference_lacks",
        "not_compared",
        "not_compared",
    ]
    assert hint["truncated"] is False


def test_a_file_missing_from_a_cut_listing_is_not_compared() -> None:
    hint = compare([record(entry("/app/extra"))], reference(cut=True))
    assert (hint["reference_lacks"], hint["not_compared"]) == (0, 1)


def test_more_files_than_were_read_marks_the_hint_truncated() -> None:
    hint = compare([record(entry("/app/same"), count=9)], REF)
    assert hint["status"] == "compared" and hint["truncated"] is True


@pytest.mark.parametrize(
    ("replays", "ref", "status"),
    [
        ([], REF, "not_recorded"),
        ([record(entry("/app/same"))], None, "not_recorded"),
        ([record(entry("/app/same")), None], REF, "not_recorded"),
        ([record(workdir="/")], REF, "not_applicable"),
        ([record(entry("/app/same"))], reference(workdir="/"), "not_applicable"),
        ([record(entry("/w/same"), workdir="/w")], REF, "workdir_differs"),
        ([record(entry("/app/same")), record(entry("/app/same", sha256=B))], REF, "unstable"),
        ([record(entry("/app/same")), record(entry("/app/other"))], REF, "unstable"),
        ([record(entry("/app/same")), record(entry("/app/same"), count=2)], REF, "unstable"),
        ([record(), record(workdir="/b")], REF, "unstable"),
        ([record(), record()], REF, "no_outputs"),
    ],
)
def test_the_hint_status(replays: list[Any], ref: ReferenceOutputs | None, status: str) -> None:
    hint = compare(replays, ref)
    assert hint["status"] == status
    if status != "compared":
        assert hint["paths"] == [] and hint["same"] == hint["different"] == 0


# --- wording ---------------------------------------------------------------------------


def test_the_line_counts_only_what_is_there() -> None:
    hint = compare([record(entry("/app/same"), entry("/app/diff", sha256=B))], REF)
    line = hint_line(hint)
    assert line is not None
    assert line.startswith(
        "Output files against the reference solution's: 1 the same, 1 different."
    )
    assert "A hint only" in line and "not made by" not in line
    assert "(the first files only)" in str(hint_line({**hint, "truncated": True}))


@pytest.mark.parametrize("status", [s for s in outputs.HINT_STATUSES if s != "compared"])
def test_every_other_status_has_a_line(status: str) -> None:
    line = hint_line({"status": status})
    assert line is not None and line.startswith("Output files: ")


@pytest.mark.parametrize("value", [None, {}, {"status": "odd"}, "compared"])
def test_no_line_for_what_is_not_a_hint(value: Any) -> None:
    assert hint_line(value) is None
    assert hint_record(value) is None


def test_the_stored_hint_keeps_only_known_fields() -> None:
    hint = compare([record(entry("/app/same"))], REF)
    hint["extra"] = "dropped"
    hint["paths"].append({"path": "/app/odd", "result": "odd"})
    hint["paths"].append("not a dict")
    stored = hint_record(hint)
    assert stored == {
        "status": "compared",
        "same": 1,
        "different": 0,
        "reference_lacks": 0,
        "not_compared": 0,
        "truncated": False,
        "paths": [{"path": "/app/same", "result": "same"}],
    }


def test_a_path_listed_twice_alike_is_kept_once() -> None:
    ref = parse_reference(listing(f"file 1 {A} /app/a", f"file 1 {A} /app/a"))
    assert ref is not None and list(ref.files) == ["/app/a"]


@posix_shell
def test_a_name_with_a_line_break_that_starts_like_a_real_file_keeps_the_listing(
    tmp_path: Path,
) -> None:
    """Review (A7): the first piece of "a\\nb" is ./a, a real file: it is
    listed twice alike instead of throwing the listing away."""
    work = tmp_path / "w"
    work.mkdir()
    (work / "a").write_text("x", encoding="utf-8")
    (work / "a\nb").write_text("y", encoding="utf-8")
    out = tmp_path / "o" / "list.txt"
    assert run_listing(work, out) == 0
    ref = parse_reference(out.read_text(encoding="utf-8"))
    assert ref is not None
    real = str(work.resolve())
    assert ref.files[f"{real}/a"] == OutputFile(f"{real}/a", "file", 1, sha(work / "a"))


@posix_shell
def test_without_its_tools_the_listing_is_left_empty(tmp_path: Path) -> None:
    """Review (A7): an image without find gave an empty listing that still
    ended with end, so every agent file looked not made by the reference."""
    tools = tmp_path / "bin"
    tools.mkdir()
    for tool in ("mkdir", "head", "stat", "sha256sum"):  # no find
        found = shutil.which(tool)
        assert found is not None
        (tools / tool).symlink_to(found)
    work = tmp_path / "w"
    work.mkdir()
    (work / "a").write_text("x", encoding="utf-8")
    out = tmp_path / "o" / "list.txt"
    done = subprocess.run(  # noqa: S603 - our own command over test paths
        ["bash", "-c", outputs_command(str(out), search_path=str(tools))],  # noqa: S607
        cwd=work,
        check=False,
    )
    assert done.returncode != 0
    assert parse_reference(out.read_text(encoding="utf-8") if out.exists() else "") is None
