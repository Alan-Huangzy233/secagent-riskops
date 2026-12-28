"""The compressed daily backup: the plain copy goes only when the archive is proven, and old archives only when the new one is."""
from __future__ import annotations

import contextlib
from contextlib import closing
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import runpy
import shutil
import signal
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace

import pytest

SCRIPT = Path(__file__).parents[2] / "scripts" / "verified_daily.py"
pytestmark = pytest.mark.skipif(
    sys.platform != "linux" or not all(os.access(tool, os.X_OK) for tool in ("/usr/bin/fallocate", "/usr/bin/zstd", "/usr/bin/flock"))
    or shutil.disk_usage("/").free < 4 << 30, reason="needs Linux, fallocate, zstd, flock and 4 GiB of free space")

_SPEC = importlib.util.spec_from_file_location("verified_daily", SCRIPT)
daily = importlib.util.module_from_spec(_SPEC)
assert _SPEC.loader is not None
_SPEC.loader.exec_module(daily)


def name(day: int) -> str:
    return f"live-202601{day:02}T031500000000.sqlite"


@pytest.fixture
def primary(tmp_path: Path) -> Path:
    folder = tmp_path / "primary"
    folder.mkdir()
    path = folder / "live.sqlite"
    with closing(sqlite3.connect(path)) as database:
        database.execute("PRAGMA journal_mode=WAL")
        database.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, body BLOB)")
        database.executemany("INSERT INTO t (body) VALUES (?)", [(os.urandom(50_000),) for _ in range(20)])
        database.commit()
    return path


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    path = tmp_path / "backups"
    path.mkdir(mode=0o700)
    return path


def plain(folder: Path, day: int) -> Path:
    """A finished plain snapshot of an earlier day, each with other contents."""
    path = folder / name(day)
    with closing(sqlite3.connect(path)) as database:
        database.execute("CREATE TABLE t (day INTEGER)")
        database.execute("INSERT INTO t VALUES (?)", (day,))
        database.commit()
    path.chmod(0o600)
    os.utime(path, ns=(1_760_000_000_123_456_789, 1_760_000_000_987_654_321))
    return path


def names(folder: Path) -> list[str]:
    return sorted(path.name for path in folder.iterdir())


def archived(*days: int) -> list[str]:
    return sorted(name(day) + end for day in days for end in (".zst", ".zst.manifest.json"))


def tonight(folder: Path, primary: Path, monkeypatch) -> dict:
    monkeypatch.setenv("RISKOPS_SPARSE_SNAPSHOT", "1")
    return daily.daily(folder, primary, SCRIPT.with_name("backup_telemetry.py"))


# --- Nights -----------------------------------------------------------------------------------------------------------

def test_nights_as_the_service_runs_them(primary, folder, tmp_path):
    """flock, the program, three archives, a copy brought back; and what it refuses."""
    lock = tmp_path / "maintenance.lock"
    lock.touch(mode=0o600)
    flock = ["/usr/bin/flock", "--exclusive", "--no-fork", str(lock)]
    (tmp_path / "current").symlink_to(SCRIPT.parent.parent)  # As in the example of the service.
    script = tmp_path / "current" / "scripts" / SCRIPT.name
    base = [sys.executable, "-B", str(script)]
    common = ["--database", str(primary), "--directory", str(folder), "--lock-file", str(lock)]
    night = [*base, "daily", *common, "--backup-script", str(script.with_name("backup_telemetry.py"))]
    environment = {**os.environ, "RISKOPS_SPARSE_SNAPSHOT": "1"}

    def run(command, env=environment):
        done = subprocess.run(command, capture_output=True, text=True, timeout=120, env=env, cwd="/")
        assert done.stderr == ""
        return done.returncode, json.loads(done.stdout)

    for number in range(4):
        with closing(sqlite3.connect(primary)) as database:
            database.execute("INSERT INTO t (body) VALUES (?)", (bytes([number]),))
            database.commit()
        assert run([*flock, *night]) == (0, {"ok": True, "created": 1, "retained": min(3, number + 1), "rotated": int(number == 3),
                                             "unfinished_removed": 0})
    archives = sorted(folder.glob("live-*.sqlite.zst"))
    assert names(folder) == sorted([path.name for path in archives] + [path.name + ".manifest.json" for path in archives]) and len(archives) == 3
    target = tmp_path / "back.sqlite"
    code, answer = run([*flock, *base, "restore", *common, "--archive", str(archives[-1]), "--target", str(target)])
    assert code == 0 and answer["sha256"] == hashlib.sha256(target.read_bytes()).hexdigest()
    with closing(sqlite3.connect(primary)) as database, closing(sqlite3.connect(target)) as copy:
        assert copy.execute("SELECT * FROM t").fetchall() == database.execute("SELECT * FROM t").fetchall()
    before = names(folder)
    without = {key: value for key, value in os.environ.items() if key != "RISKOPS_SPARSE_SNAPSHOT"}
    other = tmp_path / "backup_telemetry.py"
    shutil.copy(SCRIPT.with_name(other.name), other)
    (tmp_path / "other.lock").touch()
    for command, env, reason in ((night, environment, "exclusive_maintenance_lock_not_owned"), ([*flock, *night], without, "missing_companion"),
                                 (["/usr/bin/flock", "--shared", *flock[2:], *night], environment, "exclusive_maintenance_lock_not_owned"),
                                 ([*flock[:-1], str(tmp_path / "other.lock"), *night], environment, "exclusive_maintenance_lock_not_owned"),
                                 ([*flock, *night[:-1], str(other)], environment, "unexpected_companion")):
        assert run(command, env) == (1, {"ok": False, "action": "inspect_private_backup_record", "error": "BackupError", "code": reason, "errno": None})
    assert names(folder) == before


def test_the_plain_copy_of_a_failed_night_stays_plain_and_counts_as_a_day(primary, folder, monkeypatch):
    for day in (1, 2, 3):
        daily.archive_snapshot(plain(folder, day), primary)
    failed = plain(folder, 4)  # Last night the archive could not be made; the copy itself is complete.
    assert tonight(folder, primary, monkeypatch) == {"created": 1, "retained": 3, "rotated": 2, "unfinished_removed": 0}
    newest = max(path.name for path in folder.glob("live-*.zst"))
    assert names(folder) == sorted([*archived(3), failed.name, newest, newest + ".manifest.json"])


def test_plain_copies_become_archives_and_none_is_deleted(primary, folder):
    contents = {day: plain(folder, day).read_bytes() for day in (1, 2, 3, 4, 5)}
    daily.archive_snapshot(folder / name(2), primary)
    assert daily.migrate(folder, primary) == {"converted": 4, "retained": 5, "retention_deleted": 0}
    assert names(folder) == archived(1, 2, 3, 4, 5)
    for day, content in contents.items():
        target = folder.parent / f"back-{day}"
        daily.restore(folder / (name(day) + ".zst"), target, primary)
        state = target.stat()
        assert target.read_bytes() == content and stat.S_IMODE(state.st_mode) == 0o600
        assert (state.st_atime_ns, state.st_mtime_ns)[1] == 1_760_000_000_987_654_321
    with pytest.raises(daily.BackupError, match="restore_target_collision"):
        daily.restore(folder / (name(1) + ".zst"), folder.parent / "back-1", primary)
    shutil.rmtree(folder)
    folder.mkdir(mode=0o700)
    with pytest.raises(daily.BackupError, match="no_complete_snapshots"):
        daily.migrate(folder, primary)


def test_what_killed_runs_have_left_behind_goes_after_some_hours(primary, folder, monkeypatch):
    def left(name, hours, inside=None):
        path = folder / name
        path.mkdir() if inside else path.write_bytes(b"x")
        for part in ([path / inside] if inside else []) + [path]:
            if part != path:
                part.write_bytes(b"x")
            os.utime(part, (time.time() - hours * 3600,) * 2)
        return path

    copy = "live-20260104T031500000000.sqlite.tmp"
    old = [left(".incoming-abcd_012", 7, copy), left(".compress-abcd_012.tmp", 7), left(".manifest-abcd_012.tmp", 7)]
    kept = [left(".incoming-abcd_013", 5, copy), left(".compress-abcd_013.tmp", 5), left(".incoming-mine", 99, "notes"), left(".compress-abcd_012.txt", 99)]
    still = left(".incoming-abcd_014", 99, copy)  # Its folder is old, but the copy in it is still growing.
    os.utime(still / copy)
    elsewhere = folder.parent / "elsewhere"
    elsewhere.mkdir()
    (folder / ".incoming-abcd_015").symlink_to(elsewhere)
    os.utime(elsewhere, (1, 1))
    os.utime(folder / ".incoming-abcd_015", (1, 1), follow_symlinks=False)
    assert tonight(folder, primary, monkeypatch)["unfinished_removed"] == 3
    assert not any(path.exists() for path in old) and all(path.exists() for path in (*kept, still, primary))
    assert (folder / ".incoming-abcd_015").is_symlink() and elsewhere.is_dir()


# --- Trouble ----------------------------------------------------------------------------------------------------------

def flip(path: Path, at: int) -> None:
    content = bytearray(path.read_bytes())
    content[at] ^= 1
    path.write_bytes(content)


@pytest.mark.parametrize("trouble, code", [
    ("archive", "archive_hash_mismatch"), ("manifest", "manifest_"), ("manifest of another copy", "decoded_identity_mismatch"), ("no manifest", "No such file"), ("orphan manifest", "orphan_manifest"),
    ("sidecar", "snapshot_sidecar_exists"), ("both forms", "duplicate_logical_snapshot"), ("strange name", "does not match|unconverted|time data")])
def test_trouble_with_an_older_backup_stops_the_night_before_anything_changes(primary, folder, monkeypatch, trouble, code):
    for day in (1, 2, 3):
        daily.archive_snapshot(plain(folder, day), primary)
    oldest = folder / (name(1) + ".zst")
    if trouble == "archive":
        flip(oldest, 40)
    elif trouble == "manifest":
        value = json.loads(daily.manifest_path(oldest).read_text())
        daily.manifest_path(oldest).write_text(json.dumps({**value, "size": -1}))
    elif trouble == "manifest of another copy":
        value = json.loads(daily.manifest_path(oldest).read_text())
        daily.manifest_path(oldest).write_text(json.dumps({**value, "sha256": "0" * 64}))
    elif trouble == "no manifest":
        daily.manifest_path(oldest).unlink()
    elif trouble == "orphan manifest":
        oldest.unlink()
    elif trouble == "sidecar":
        (folder / (name(3) + "-shm")).write_bytes(b"")
    elif trouble == "both forms":
        plain(folder, 2)
    else:
        (folder / "live-20261399T031500000000.sqlite").write_bytes(b"x")
    before = {path.name: path.read_bytes() for path in folder.iterdir()}
    with pytest.raises((daily.BackupError, FileNotFoundError, ValueError), match=code):
        tonight(folder, primary, monkeypatch)
    assert {path.name: path.read_bytes() for path in folder.iterdir()} == before


@pytest.mark.parametrize("step", ["compress", "room", "decode", "manifest", "publish", "last look", "writer"])
def test_a_failure_at_any_step_keeps_the_plain_copy_and_every_archive(primary, folder, monkeypatch, step):
    for day in (1, 2):
        daily.archive_snapshot(plain(folder, day), primary)
    copy, options = plain(folder, 3), {}
    content, calls = copy.read_bytes(), []

    def fail_at(owner, attribute, number):
        real = getattr(owner, attribute)

        def replaced(*arguments, **more):
            calls.append(attribute)
            if len(calls) == number:
                raise OSError(5, "Input/output error")
            return real(*arguments, **more)
        monkeypatch.setattr(owner, attribute, replaced)

    if step == "compress":
        monkeypatch.setattr(daily, "ZSTD", "/usr/bin/false")
    elif step == "room":
        options["reserve"] = 1 << 60
    elif step == "decode":
        fail_at(daily, "verify_stream", 1)
    elif step == "manifest":
        fail_at(daily.json, "dump", 1)
    elif step == "publish":
        fail_at(daily, "publish", 2)  # The archive is there already, its manifest is not.
    elif step == "last look":
        fail_at(daily, "verify_archive", 1)
    else:
        fail_at(daily, "no_writers", 2)
    with pytest.raises((daily.BackupError, OSError)):
        daily.archive_snapshot(copy, primary, **options)
    assert names(folder) == sorted([*archived(1, 2), copy.name]) and copy.read_bytes() == content


def test_a_night_without_enough_room_does_not_begin(primary, folder, monkeypatch):
    daily.archive_snapshot(plain(folder, 1), primary)
    monkeypatch.setattr(daily.os, "statvfs", lambda path: SimpleNamespace(f_frsize=4096, f_bavail=(2 << 30) // 4096))
    with pytest.raises(daily.BackupError, match="snapshot_free_space_reserve"):
        tonight(folder, primary, monkeypatch)
    assert names(folder) == archived(1)


def test_a_wrong_archive_never_gets_its_name(primary, folder, tmp_path, monkeypatch):
    copy, codec = plain(folder, 1), tmp_path / "zstd"
    codec.write_text('#!/bin/sh\nfor word; do [ "$word" = -3 ] && { echo other | /usr/bin/zstd -q -3 --stdout; exit; }; done\nexec /usr/bin/zstd "$@"\n')
    codec.chmod(0o755)
    monkeypatch.setattr(daily, "ZSTD", str(codec))
    monkeypatch.setattr(daily, "publish", lambda *_: pytest.fail("published"))
    with pytest.raises(daily.BackupError, match="decoded_identity_mismatch"):
        daily.archive_snapshot(copy, primary)
    assert names(folder) == [copy.name]


def test_the_plain_copy_goes_last(primary, folder, monkeypatch):
    copy, events = plain(folder, 1), []
    for owner, attribute in ((daily, "publish"), (daily, "fsync_dir"), (daily, "verify_archive")):
        real = getattr(owner, attribute)
        monkeypatch.setattr(owner, attribute, lambda *arguments, real=real, attribute=attribute:
                            (events.append((attribute, copy.exists())), real(*arguments))[1])
    daily.archive_snapshot(copy, primary)
    assert events == [("publish", True), ("publish", True), ("fsync_dir", True), ("verify_archive", True), ("fsync_dir", False)]


def test_old_archives_go_only_when_all_that_stay_are_right(primary, folder):
    for day in (1, 2, 3, 4, 5):
        daily.archive_snapshot(plain(folder, day), primary)
    with pytest.raises(daily.BackupError, match="minimum_three_snapshots"):
        daily.rotate(folder, primary, newest=name(5), keep=2)
    with pytest.raises(daily.BackupError, match="newest_verified_archive_required"):
        daily.rotate(folder, primary, newest=name(4))
    flip(folder / (name(4) + ".zst"), 40)
    with pytest.raises(daily.BackupError, match="archive_hash_mismatch"):
        daily.rotate(folder, primary, newest=name(5))
    assert names(folder) == archived(1, 2, 3, 4, 5)
    flip(folder / (name(4) + ".zst"), 40)
    assert daily.rotate(folder, primary, newest=name(5)) == [name(2), name(1)]
    assert names(folder) == archived(3, 4, 5)


def test_the_live_database_is_never_taken_for_a_snapshot(primary, folder):
    os.link(primary, folder / name(1))
    with pytest.raises(daily.BackupError, match="unsafe_file"):
        daily.archive_snapshot(folder / name(1), primary)
    for directory in (primary.parent, Path("backups"), folder.parent / "missing"):
        with pytest.raises(daily.BackupError, match="primary_directory_forbidden|absolute_paths_required|unsafe_directory"):
            daily.validate_directory(directory, primary)
    assert primary.read_bytes()[:15] == b"SQLite format 3"


def test_a_stopped_or_failed_run_says_which_kind_of_error_and_no_path(primary, folder, tmp_path):
    lock = tmp_path / "lock"
    lock.touch(mode=0o600)
    slow = tmp_path / "scripts"
    shutil.copytree(SCRIPT.parent, slow, ignore=shutil.ignore_patterns("__pycache__"))
    helper = slow / "backup_telemetry.py"
    helper.write_text("import time\ntime.sleep(60)\n")
    command = ["/usr/bin/flock", "--exclusive", "--no-fork", str(lock), sys.executable, "-B", str(slow / "verified_daily.py"), "daily", "--database",
               str(primary), "--directory", str(folder), "--lock-file", str(lock), "--backup-script", str(helper)]
    environment = {**os.environ, "RISKOPS_SPARSE_SNAPSHOT": "1"}
    process = subprocess.Popen(command, stdout=subprocess.PIPE, text=True, env=environment, start_new_session=True)
    try:
        children = Path(f"/proc/{process.pid}/task/{process.pid}/children")
        for _ in range(400):
            if children.read_text().strip():
                break
            time.sleep(0.05)
        process.send_signal(signal.SIGTERM)
        out, _ = process.communicate(timeout=20)
    finally:
        with contextlib.suppress(ProcessLookupError):  # The program has ended its helper, too.
            os.killpg(process.pid, signal.SIGKILL)
    assert process.returncode == 1
    assert json.loads(out) == {"ok": False, "action": "inspect_private_backup_record", "error": "InterruptedError", "code": None, "errno": None}
    helper.write_text("raise SystemExit(3)\n")
    done = subprocess.run(command, capture_output=True, text=True, env=environment, timeout=60)
    assert json.loads(done.stdout)["error"] == "CalledProcessError" and str(tmp_path) not in done.stdout + done.stderr


# --- Who has the snapshot open? ---------------------------------------------------------------------------------------

@pytest.mark.parametrize("mode, code", [("rb", None), ("r+b", "open_writer")])
def test_a_program_that_could_still_write_stops_the_archive(primary, folder, mode, code):
    copy = plain(folder, 1)
    holder = subprocess.Popen([sys.executable, "-c", f"import sys\nfile = open({str(copy)!r}, {mode!r})\nprint(flush=True)\nsys.stdin.read()"],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        holder.stdout.readline()
        if code:
            with pytest.raises(daily.BackupError, match=code):
                daily.archive_snapshot(copy, primary)
            assert names(folder) == [copy.name]
        else:
            daily.archive_snapshot(copy, primary)
            assert names(folder) == archived(1)
    finally:
        holder.communicate()


def stat_line(state: str, threads: int, command: str = "x) Z (y") -> bytes:
    return f"4242 ({command}) {state} 1 1 1 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 {threads} 0 1 0 0\n".encode()


@pytest.mark.parametrize("line, denied, code, pauses", [
    (stat_line("Z", 1), 99, None, 0),  # It has ended and holds nothing any more.
    (None, 99, None, 0),  # Gone.
    (stat_line("Z", 2), 99, "writer_check_unavailable", 50),  # Its other threads may still write.
    (stat_line("S", 1), 99, "writer_check_unavailable", 50),
    (stat_line("S", 1), 2, None, 2),  # It was only starting.
    (b"4242 (x) Z\n", 99, "writer_check_unavailable", 50), (b"", 99, "writer_check_unavailable", 50)])
def test_a_process_that_does_not_let_itself_be_looked_at_counts_as_a_writer(folder, tmp_path, monkeypatch, line, denied, code, pauses):
    copy, process, seen, waited = plain(folder, 1), tmp_path / "proc" / "4242", [], []
    process.mkdir(parents=True)
    (process.parent / "self").mkdir()
    if line is not None:
        (process / "stat").write_bytes(line)

    def scan(path, expected):
        seen.append(path)
        if len(seen) <= denied:
            raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(daily, "Path", lambda path: process.parent if path == "/proc" else Path(path))
    monkeypatch.setattr(daily, "scan_process", scan)
    monkeypatch.setattr(daily.time, "sleep", waited.append)
    if code:
        with pytest.raises(daily.BackupError, match=code):
            daily.no_writers(copy, daily.identity(copy))
    else:
        daily.no_writers(copy, daily.identity(copy))
    assert set(seen) == {process} and waited == [daily.PROC_RETRY_DELAY] * pauses and daily.PROC_RETRIES * daily.PROC_RETRY_DELAY == 5


@pytest.mark.parametrize("error", [PermissionError(13, "Permission denied"), FileNotFoundError(2, "No such file or directory")])
def test_a_leftover_that_cannot_be_removed_does_not_cost_the_night(primary, folder, monkeypatch, error):
    """The remains of a run as root, or a copy that somebody is finishing just now. A stop signal still ends the night."""
    others, real = folder / ".incoming-abcd_012", Path.iterdir
    others.mkdir()

    def iterdir(path):
        if path == others:
            raise error
        return real(path)

    def left():
        (folder / ".incoming-abcd_013").mkdir()
        os.utime(folder / ".incoming-abcd_013", (1, 1))

    monkeypatch.setattr(Path, "iterdir", iterdir)
    left()
    assert tonight(folder, primary, monkeypatch) == {"created": 1, "retained": 1, "rotated": 0, "unfinished_removed": 1}
    assert others.is_dir()
    left()

    def rmtree(path):
        raise InterruptedError("backup_interrupted")

    monkeypatch.setattr(daily.shutil, "rmtree", rmtree)
    with pytest.raises(InterruptedError):
        tonight(folder, primary, monkeypatch)


@pytest.mark.parametrize("action", ["daily", "migrate"])
def test_another_account_makes_no_files_that_would_stop_the_service(primary, folder, monkeypatch, action):
    copy = plain(folder, 1)
    monkeypatch.setattr(daily, "assert_lock_owned", lambda path: None)
    monkeypatch.setattr(daily.signal, "signal", lambda *_: None)
    monkeypatch.setattr(daily.os, "umask", lambda _: None)
    monkeypatch.setattr(daily.os, "geteuid", lambda: folder.stat().st_uid + 1)
    monkeypatch.setattr(sys, "argv", ["verified_daily.py", action, "--database", str(primary), "--directory", str(folder), "--lock-file", "/lock",
                                      "--backup-script", str(SCRIPT.with_name("backup_telemetry.py"))])
    with pytest.raises(daily.BackupError, match="directory_ownership_required"):
        daily.main()
    assert names(folder) == [copy.name]


def test_a_look_at_a_plain_copy_stops_the_nights_for_some_hours_only(primary, folder, monkeypatch):
    copy = plain(folder, 1)  # From a night that failed. SQLite has left these files when somebody read it.
    shm, wal = (copy.with_name(copy.name + end) for end in ("-shm", "-wal"))

    def look(pages, hours):
        shm.write_bytes(bytes(32768))
        wal.write_bytes(pages)
        for path in (shm, wal):
            os.utime(path, (time.time() - hours * 3600,) * 2)

    for pages, hours in ((b"", 5), (b"pages", 99)):  # Somebody may still be reading; or there is something in it.
        look(pages, hours)
        with pytest.raises(daily.BackupError, match="snapshot_sidecar_exists"):
            tonight(folder, primary, monkeypatch)
        assert shm.exists() and wal.read_bytes() == pages
    look(b"", 7)
    assert tonight(folder, primary, monkeypatch)["retained"] == 2 and copy.exists() and not shm.exists() and not wal.exists()


def test_the_last_copies_of_a_database_that_was_emptied_stay(primary, folder):
    for day in (1, 2, 3, 4, 5, 6):
        copy = plain(folder, day)
        if day in (1, 3):
            with closing(sqlite3.connect(copy)) as database:
                database.execute("INSERT INTO t VALUES (?)", (os.urandom((20, 0, 5)[day - 1] * copy.stat().st_size),))
                database.commit()
        if day != 3:
            daily.archive_snapshot(copy, primary)
    assert daily.rotate(folder, primary, newest=name(6)) == [name(3), name(2)]  # The first is more than ten times as large as the newest.
    assert names(folder) == archived(1, 4, 5, 6)


def test_a_switch_of_the_link_during_the_checks_does_not_mix_two_releases(primary, folder, tmp_path, monkeypatch):
    link, other, real = tmp_path / "current", tmp_path / "other", daily.verified_inventory
    link.symlink_to(SCRIPT.parent.parent)
    other.mkdir()

    def checks(*arguments):
        link.unlink()
        link.symlink_to(other)
        monkeypatch.setattr(daily, "verified_inventory", real)
        return real(*arguments)

    monkeypatch.setattr(daily, "verified_inventory", checks)
    monkeypatch.setenv("RISKOPS_SPARSE_SNAPSHOT", "1")
    assert daily.daily(folder, primary, link / "scripts" / "backup_telemetry.py")["created"] == 1 and link.resolve() == other


def test_a_copy_is_brought_back_only_where_there_is_room_for_all_of_it(primary, folder, tmp_path, monkeypatch):
    size, archive, target = plain(folder, 1).stat().st_size, folder / (name(1) + ".zst"), tmp_path / "there" / "back.sqlite"
    target.parent.mkdir()
    daily.archive_snapshot(folder / name(1), primary)
    monkeypatch.setattr(daily.os, "statvfs", lambda path: SimpleNamespace(f_frsize=1, f_bavail=free if path == target.parent else 0))
    free = size + daily.RESERVE - 1
    with pytest.raises(daily.BackupError, match="free_space_reserve"):
        daily.restore(archive, target, primary)
    assert names(target.parent) == []
    free += 1
    daily.restore(archive, target, primary)
    assert target.stat().st_size == size


def test_a_night_whose_copy_fails_says_why(primary, folder, monkeypatch):
    with closing(sqlite3.connect(primary)) as database:
        size, root = (database.execute(sql).fetchone()[0] for sql in ("PRAGMA page_size", "SELECT rootpage FROM sqlite_master WHERE name='t'"))
    with open(primary, "r+b") as file:
        file.seek((root - 1) * size + 8)
        file.write(b"\xff" * 40)
    with pytest.raises(daily.BackupError, match="^copy_failed: backup integrity check failed$"):
        tonight(folder, primary, monkeypatch)
    assert names(folder) == []


def test_an_error_after_the_plain_copy_is_gone_keeps_the_archive(primary, folder, monkeypatch):
    copy, real = plain(folder, 1), daily.fsync_dir

    def fsync_dir(directory):
        if not copy.exists():
            raise OSError(5, "Input/output error")
        real(directory)

    monkeypatch.setattr(daily, "fsync_dir", fsync_dir)
    with pytest.raises(OSError):
        daily.archive_snapshot(copy, primary)
    assert names(folder) == archived(1)


def test_archive_and_manifest_are_on_the_disk_before_they_get_their_names(primary, folder, monkeypatch):
    events, sync, publish = [], os.fsync, daily.publish

    def fsync(fd):
        events.append(Path(os.readlink(f"/proc/self/fd/{fd}")).name[:10])
        sync(fd)

    def named(temporary, destination):
        events.append(destination.name[len(copy.name):])
        publish(temporary, destination)

    copy = plain(folder, 1)
    monkeypatch.setattr(daily.os, "fsync", fsync)
    monkeypatch.setattr(daily, "publish", named)
    daily.archive_snapshot(copy, primary)
    assert events == [".compress-", ".manifest-", ".zst", ".zst.manifest.json", folder.name, folder.name]


def test_what_is_unfinished_has_a_name_that_a_later_night_looks_for(primary, folder, monkeypatch):
    """The folder of backup_telemetry.py and the two temporary files of archive_snapshot(), with the names that they really get."""
    seen = []
    for maker, name_of in (("mkdtemp", lambda made: made), ("mkstemp", lambda made: made[1])):
        real = getattr(tempfile, maker)
        monkeypatch.setattr(tempfile, maker, lambda *arguments, real=real, name_of=name_of, **options:
                            (made := real(*arguments, **options), seen.append(Path(name_of(made))))[0])
    monkeypatch.setattr(sys, "argv", ["backup", "--database", str(primary), "--directory", str(folder)])
    runpy.run_path(str(SCRIPT.with_name("backup_telemetry.py")), run_name="__main__")
    copy, = folder.iterdir()
    daily.archive_snapshot(copy, primary)
    assert len(seen) == 3 and {path.parent for path in seen} == {folder} and all(daily.UNFINISHED.fullmatch(path.name) for path in seen)
