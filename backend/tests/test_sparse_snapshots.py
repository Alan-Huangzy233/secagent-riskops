"""Space-saving snapshots: the same bytes as a normal copy, holes instead of zeros, and nothing left behind by a failure."""
from __future__ import annotations

from collections import namedtuple
from contextlib import closing
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import sys

import pytest

SCRIPTS = Path(__file__).parents[2] / "scripts"
pytestmark = pytest.mark.skipif(
    sys.platform != "linux" or not os.access("/usr/bin/fallocate", os.X_OK) or shutil.which("zstd") is None
    or shutil.disk_usage("/").free < 4 << 30, reason="needs Linux, fallocate, zstd and 4 GiB of free space")


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


snapshot, backup, recovery = _load("sqlite_snapshot"), _load("backup_telemetry"), _load("recovery_package")


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture
def source(tmp_path: Path):
    """A database in WAL mode, about half of it freed pages that hold only zeros."""
    folder = tmp_path / "primary"
    folder.mkdir()
    with closing(sqlite3.connect(folder / "live.sqlite")) as database:
        database.execute("PRAGMA journal_mode=WAL")
        database.execute("PRAGMA secure_delete=ON")
        database.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, body BLOB)")
        database.executemany("INSERT INTO t (body) VALUES (?)", [(os.urandom(100_000),) for _ in range(60)])
        database.commit()
        database.execute("DELETE FROM t WHERE id BETWEEN 10 AND 45")
        database.commit()
        yield database


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    path = tmp_path / "copies"
    path.mkdir(mode=0o700)
    return path


def test_a_sparse_copy_has_the_same_bytes_and_takes_less_room(source, folder, monkeypatch):
    monkeypatch.setattr(snapshot, "STEP", 1 << 20)
    with closing(sqlite3.connect(folder / "plain.sqlite")) as plain:
        source.backup(plain)
    result = snapshot.new_sparse_backup(source, folder / "sparse.sqlite")
    state = (folder / "sparse.sqlite").stat()
    assert digest(folder / "sparse.sqlite") == digest(folder / "plain.sqlite")
    assert result == {"bytes": state.st_size, "allocated": state.st_blocks * 512, "segments": result["segments"]}
    assert result["segments"] >= 5 and result["allocated"] < 0.6 * result["bytes"] and stat.S_IMODE(state.st_mode) == 0o600
    assert sorted(path.name for path in folder.iterdir()) == ["plain.sqlite", "sparse.sqlite"] and not source.in_transaction


def test_the_copy_shows_one_moment_and_leaves_the_transaction_of_the_caller_open(source, folder):
    path = source.execute("PRAGMA database_list").fetchone()[2]
    source.execute("BEGIN")
    before = source.execute("SELECT count(*) FROM t").fetchone()
    with closing(sqlite3.connect(path)) as other:
        other.execute("INSERT INTO t (body) VALUES ('later')")
        other.commit()
    snapshot.new_sparse_backup(source, folder / "copy.sqlite")
    assert source.in_transaction
    with closing(sqlite3.connect(folder / "copy.sqlite")) as copy:
        assert copy.execute("SELECT count(*) FROM t").fetchone() == before
        assert copy.execute("PRAGMA integrity_check").fetchone() == ("ok",)


@pytest.mark.parametrize("there", ["", "-wal", "-shm", "-journal"])
def test_nothing_that_exists_is_touched(source, folder, there):
    path = folder / f"copy.sqlite{there}"
    path.write_bytes(b"somebody else's")
    with pytest.raises(snapshot.SnapshotError, match="snapshot_already_exists"):
        snapshot.new_sparse_backup(source, folder / "copy.sqlite")
    assert [item.name for item in folder.iterdir()] == [path.name] and path.read_bytes() == b"somebody else's"


def test_the_folder_must_be_private_and_named_directly(source, folder, tmp_path):
    (tmp_path / "link").symlink_to(folder)
    for target in (Path("copy.sqlite"), tmp_path / "link" / "copy.sqlite"):
        with pytest.raises(snapshot.SnapshotError, match="snapshot_directory"):
            snapshot.new_sparse_backup(source, target)
    folder.chmod(0o777)
    with pytest.raises(snapshot.SnapshotError, match="snapshot_permissions"):
        snapshot.new_sparse_backup(source, folder / "copy.sqlite")
    assert list(folder.iterdir()) == []


def tool(folder: Path, body: str) -> str:
    path = folder.parent / "tool"
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(0o755)
    return str(path)


@pytest.mark.parametrize("body, code", [
    ("exit 1", "sparse_tool"), ("printf x | dd of=\"$6\" bs=1 seek=5000 conv=notrunc 2>/dev/null", "snapshot_content_changed"),
    ("truncate -s 4096 \"$6\"", "snapshot_content_changed"), (None, "sparse_tool")])
def test_a_tool_that_fails_or_changes_the_copy_leaves_nothing(source, folder, monkeypatch, body, code):
    monkeypatch.setattr(snapshot, "TOOL", tool(folder, body) if body else "/nonexistent/fallocate")
    with pytest.raises(snapshot.SnapshotError, match=code):
        snapshot.new_sparse_backup(source, folder / "copy.sqlite")
    assert list(folder.iterdir()) == [] and not source.in_transaction


def test_too_little_room_and_an_interruption_leave_nothing(source, folder, monkeypatch):
    monkeypatch.setattr(snapshot, "STEP", 1 << 20)
    with monkeypatch.context() as patch:
        patch.setattr(snapshot, "RESERVE", 1 << 60)
        with pytest.raises(snapshot.SnapshotError, match="snapshot_free_space"):
            snapshot.new_sparse_backup(source, folder / "copy.sqlite")
    real, calls = snapshot._space, []

    def space(fd, next_writes):
        calls.append(next_writes)
        if len(calls) == 4:
            raise KeyboardInterrupt
        real(fd, next_writes)

    monkeypatch.setattr(snapshot, "_space", space)
    with pytest.raises(KeyboardInterrupt):
        snapshot.new_sparse_backup(source, folder / "copy.sqlite")
    assert len(calls) == 4 and list(folder.iterdir()) == [] and not source.in_transaction


def test_room_for_the_next_night_counts_used_pages_the_wal_and_a_larger_archive(source, monkeypatch):
    path = Path(source.execute("PRAGMA database_list").fetchone()[2])
    size, pages, free = (source.execute(f"PRAGMA {name}").fetchone()[0] for name in ("page_size", "page_count", "freelist_count"))
    wal = path.with_name("live.sqlite-wal").stat().st_size
    assert free > pages / 3 and wal > 0
    monkeypatch.setattr(snapshot, "STEP", 4096)
    used = (pages - free) * size + wal
    assert snapshot.sparse_daily_requirement(path, 0) == used + snapshot.RESERVE
    assert snapshot.sparse_daily_requirement(path, 4 << 30) == used + (6 << 30)
    for wrong in (Path("live.sqlite"), path.with_name("missing.sqlite")):
        with pytest.raises(snapshot.SnapshotError, match="invalid_source"):
            snapshot.sparse_daily_requirement(wrong, 0)
    with pytest.raises(snapshot.SnapshotError, match="invalid_archive_size"):
        snapshot.sparse_daily_requirement(path, -1)


def test_a_stream_is_only_published_when_all_of_it_is_right(source, folder, monkeypatch):
    monkeypatch.setattr(snapshot, "STEP", 1 << 20)
    snapshot.new_sparse_backup(source, folder / "copy.sqlite")
    data = (folder / "copy.sqlite").read_bytes()
    right = {"length": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    target = folder / "restored.sqlite"

    def pieces(content):
        return lambda write: [write(content[at:at + 700_001]) for at in range(0, len(content), 700_001)]

    noise = os.urandom(len(data))
    for code, decode, values in [
            ("stream_truncated", pieces(data[:-1]), right), ("stream_overflow", pieces(data + b"x"), right),
            ("stream_digest", pieces(bytes([data[0] ^ 1]) + data[1:]), right), ("invalid_snapshot_size", pieces(data), {**right, "length": 0}),
            ("invalid_snapshot_digest", pieces(data), {**right, "sha256": "0" * 63})]:
        with pytest.raises(snapshot.SnapshotError, match=code):
            snapshot.restore_verified_stream(target, decode=decode, **values)
    with pytest.raises(sqlite3.DatabaseError):
        snapshot.restore_verified_stream(target, decode=pieces(noise), length=len(noise), sha256=hashlib.sha256(noise).hexdigest())
    assert [path.name for path in folder.iterdir()] == ["copy.sqlite"]
    result = snapshot.restore_verified_stream(target, decode=pieces(data), **right)
    assert target.read_bytes() == data and result["bytes"] == len(data) and result["allocated"] < 0.6 * len(data)
    with pytest.raises(snapshot.SnapshotError, match="snapshot_already_exists"):
        snapshot.restore_verified_stream(target, decode=pieces(data), **right)


# --- The two programs that use it -------------------------------------------------------------------------------------

def daily_copy(source, folder: Path, monkeypatch) -> None:
    monkeypatch.setattr(sys, "argv", ["backup", "--database", source.execute("PRAGMA database_list").fetchone()[2], "--directory", str(folder)])
    backup.main()


def test_the_plain_backup_is_the_same_in_both_ways(source, folder, monkeypatch):
    monkeypatch.delenv("RISKOPS_SPARSE_SNAPSHOT", raising=False)
    daily_copy(source, folder, monkeypatch)
    monkeypatch.setenv("RISKOPS_SPARSE_SNAPSHOT", "1")
    daily_copy(source, folder, monkeypatch)
    plain, sparse = sorted(folder.iterdir())
    assert digest(plain) == digest(sparse) and sparse.stat().st_blocks < 0.6 * plain.stat().st_blocks


@pytest.mark.parametrize("sparse", ["0", "1"])
def test_a_backup_never_replaces_another_one(source, folder, monkeypatch, sparse):
    monkeypatch.setenv("RISKOPS_SPARSE_SNAPSHOT", sparse)

    class Clock:
        @staticmethod
        def now(zone):
            return backup_time

    backup_time = datetime(2026, 1, 2, 3, 4, 5, 6, timezone.utc)
    monkeypatch.setattr(backup, "datetime", Clock)
    there = folder / "live-20260102T030405000006.sqlite"
    there.write_bytes(b"an earlier one")
    with pytest.raises(FileExistsError):
        daily_copy(source, folder, monkeypatch)
    assert [path.name for path in folder.iterdir()] == [there.name] and there.read_bytes() == b"an earlier one"


def test_a_copy_with_pages_beside_it_is_not_published(source, folder, monkeypatch):
    real = sqlite3.connect

    class Leaves(sqlite3.Connection):
        def close(self):
            path = self.execute("PRAGMA database_list").fetchone()[2]
            super().close()
            if path.endswith(".tmp"):
                Path(path + "-wal").write_bytes(b"pages")

    monkeypatch.setattr(backup.sqlite3, "connect", lambda *arguments, **options: real(*arguments, factory=Leaves, **options))
    with pytest.raises(RuntimeError, match="pending sidecars"):
        daily_copy(source, folder, monkeypatch)
    assert list(folder.iterdir()) == []


@pytest.fixture
def package(source, tmp_path, monkeypatch) -> dict:
    """A package that was built with sparse snapshots, and what is needed to build another one."""
    state = tmp_path / "collector"
    state.mkdir()
    (state / "a.state.json").write_text('{"cursor": "c1"}')
    config = tmp_path / "package.json"
    config.write_text(json.dumps({"host_id": "test-host", "components": [
        {"name": "collector", "kind": "state_dir", "path": str(state), "patterns": ["*.state.json"]},
        {"name": "telemetry", "kind": "sqlite", "path": source.execute("PRAGMA database_list").fetchone()[2]}]}))
    monkeypatch.setenv("RISKOPS_SPARSE_SNAPSHOT", "1")
    arguments = ["build", "--config", str(config), "--output-dir", str(tmp_path / "store"), "--allow-unencrypted"]
    assert recovery.main(arguments) == 0
    folder = next((tmp_path / "store").iterdir())
    manifest = json.loads((folder / "manifest.json").read_text())
    return {"folder": folder, "manifest": manifest, "archive": folder / manifest["stored_object"], "arguments": arguments}


def test_a_package_with_sparse_snapshots_can_be_verified_and_restored(source, package, tmp_path):
    assert recovery.main(["verify", str(package["folder"]), "--deep"]) == 0
    restored = tmp_path / "restored"
    assert recovery.main(["verify", str(package["folder"]), "--deep", "--into", str(restored)]) == 0
    copy, = restored.rglob("telemetry.sqlite")
    with closing(sqlite3.connect(copy)) as database:
        assert database.execute("SELECT * FROM t").fetchall() == source.execute("SELECT * FROM t").fetchall()


def test_the_new_archive_is_compared_with_the_snapshots_before_they_go(package, tmp_path):
    archive, manifest = package["archive"], package["manifest"]
    recovery.verify_staged_stream(archive, manifest, "zstd")
    database = next(part for part in manifest["components"] if part["kind"] == "sqlite")
    state = next(part for part in manifest["components"] if part["kind"] == "state_dir")

    def refused(words, change=None, path=archive, decoder="zstd"):
        copy = json.loads(json.dumps(manifest))
        if change:
            change(copy, {part["name"]: part for part in copy["components"]})
        with pytest.raises(recovery.PackageError, match=words):
            recovery.verify_staged_stream(path, copy, decoder)

    refused("digest mismatch", lambda copy, parts: parts[database["name"]].update(sha256="0" * 64))
    refused("digest mismatch", lambda copy, parts: copy.update(inner_manifest_sha256="0" * 64))
    refused("digest mismatch", lambda copy, parts: parts[state["name"]]["files"][0].update(sha256="0" * 64))
    refused("length mismatch", lambda copy, parts: parts[database["name"]].update(bytes=1))
    refused("unexpected member", lambda copy, parts: parts[database["name"]].update(kind="reference"))
    refused("directory mismatch", lambda copy, parts: parts[state["name"]].update(kind="reference"))
    refused("incomplete", lambda copy, parts: copy["components"].append({**database, "stored_as": "another.sqlite"}))
    refused("decoder unavailable", decoder="/nonexistent/zstd")
    data, damaged = archive.read_bytes(), tmp_path / "damaged"
    for content in (data[:-20], data[:len(data) // 2], b"", data[:len(data) // 2] + bytes(64) + data[len(data) // 2 + 64:]):
        damaged.write_bytes(content)
        refused("unreadable|incomplete|mismatch", path=damaged)


@pytest.mark.parametrize("trouble", ["wrong archive", "full disk", "no room for the copy"])
def test_a_package_that_goes_wrong_leaves_nothing(package, monkeypatch, capsys, trouble):
    if trouble == "wrong archive":
        def refuse(*_):
            raise recovery.PackageError("staged archive digest mismatch")
        monkeypatch.setattr(recovery, "verify_staged_stream", refuse)
    elif trouble == "no room for the copy":
        def refuse(*_):
            raise snapshot.SnapshotError("snapshot_free_space")
        monkeypatch.setattr(recovery.runpy, "run_path", lambda path: {"new_sparse_backup": refuse, "SnapshotError": snapshot.SnapshotError})
    else:
        monkeypatch.setattr(recovery.shutil, "disk_usage", lambda path: namedtuple("usage", "free")(1152 * recovery.READ_CHUNK - 1))
    capsys.readouterr()
    assert recovery.main(package["arguments"]) != 0
    words = {"wrong archive": "digest mismatch", "full disk": "archive_free_space", "no room for the copy": "telemetry: snapshot_free_space"}
    assert words[trouble] in "".join(capsys.readouterr())
    assert [path.name for path in package["folder"].parent.iterdir()] == [package["folder"].name]


def test_room_is_looked_at_again_while_the_archive_grows(tmp_path, monkeypatch):
    free = [1152 * recovery.READ_CHUNK] * 3 + [0]
    monkeypatch.setattr(recovery.shutil, "disk_usage", lambda path: namedtuple("usage", "free")(free.pop(0)))
    written = []
    writer = recovery._SpaceCheckedWriter(namedtuple("Pipe", "write")(lambda data: written.append(len(data))), tmp_path)
    with pytest.raises(recovery.PackageError, match="archive_free_space"):
        for _ in range(100):
            writer.write(bytes(recovery.READ_CHUNK))
    assert len(written) == 3 * 8 and free == []


@pytest.mark.parametrize("sparse", ["0", "1"])
def test_a_damaged_database_gives_no_backup(source, folder, monkeypatch, sparse):
    path, size, root = (source.execute(sql).fetchone()[index] for sql, index in (
        ("PRAGMA database_list", 2), ("PRAGMA page_size", 0), ("SELECT rootpage FROM sqlite_master WHERE name='t'", 0)))
    source.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    with open(path, "r+b") as file:
        file.seek((root - 1) * size + 8)
        file.write(b"\xff" * 40)
    monkeypatch.setenv("RISKOPS_SPARSE_SNAPSHOT", sparse)
    with pytest.raises(RuntimeError, match="integrity check failed"):
        daily_copy(source, folder, monkeypatch)
    assert list(folder.iterdir()) == []
