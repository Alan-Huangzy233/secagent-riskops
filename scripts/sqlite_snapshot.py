"""Linux sparse SQLite snapshots for private backup directories.

No change to the source file, the copied bytes, or SQLite's backup protocol.
The destination is created once here. Only completed ranges on the private
destination are offered to util-linux, with before/after digest comparison.
"""

from __future__ import annotations

from contextlib import closing
import hashlib
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import time

MIB = 1024 * 1024
RESERVE = 2048 * MIB
STEP = 64 * MIB
BLOCK = 1024 * 1024
TOOL = "/usr/bin/fallocate"


class SnapshotError(RuntimeError):
    """Controlled failure with no database content in the exception."""


def _require(value: bool, reason: str) -> None:
    if not value:
        raise SnapshotError(reason)


def _identity(p: Path, fd: int) -> os.stat_result:
    state = os.fstat(fd)
    _require(
        stat.S_ISREG(state.st_mode)
        and state.st_nlink == 1
        and state.st_uid == os.geteuid()
        and stat.S_IMODE(state.st_mode) == 0o600
        and os.path.samestat(state, p.lstat()),
        "snapshot_identity",
    )
    return state


def _digest(fd: int, first: int, end: int) -> bytes:
    result = hashlib.sha256()
    while first < end:
        data = os.pread(fd, min(BLOCK, end - first), first)
        _require(bool(data), "short_snapshot")
        first += len(data)
        result.update(data)
    return result.digest()


def _compact(p: Path, fd: int, first: int, end: int) -> None:
    """The SQLite backup is paused for this entire call. SQLite holds its own handle."""
    before = _identity(p, fd)
    _require(0 <= first < end <= before.st_size, "snapshot_extent")
    original = _digest(fd, first, end)
    # Never hand a pathname or database-supplied offset to a shell. Dig only
    # zero ranges in the already opened, newly created file. Keep its length.
    proc = subprocess.run(
        [
            TOOL,
            "--dig-holes",
            "--offset",
            str(first),
            "--length",
            str(end - first),
            f"/proc/self/fd/{fd}",
        ],
        pass_fds=(fd,),
        check=False,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=120,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
    )
    _require(proc.returncode == 0, "sparse_tool")
    after = _identity(p, fd)
    _require(
        after.st_size == before.st_size and _digest(fd, first, end) == original,
        "snapshot_content_changed",
    )


def _space(fd: int, next_writes: int) -> None:
    usage = os.fstatvfs(fd)
    _require(
        usage.f_frsize * usage.f_bavail >= RESERVE + next_writes, "snapshot_free_space"
    )


def new_sparse_backup(source: sqlite3.Connection, target: Path) -> dict[str, int]:
    """Copy from an existing read snapshot or pin one for this call.

    A pre-existing transaction, including a paired recovery cohort, remains
    open and under the caller's control. A failure does not publish anything.
    The caller runs its normal integrity and cohort checks before publication.
    """
    target = Path(target)
    _require(
        target.is_absolute() and target.parent.resolve(strict=True) == target.parent,
        "snapshot_directory",
    )
    parent = target.parent.stat()
    _require(
        parent.st_uid == os.geteuid() and not parent.st_mode & 0o022,
        "snapshot_permissions",
    )
    for suffix in ("", "-shm", "-wal", "-journal"):
        _require(not os.path.lexists(str(target) + suffix), "snapshot_already_exists")
    _require(os.path.isfile(TOOL) and os.access(TOOL, os.X_OK), "sparse_tool")
    fd = os.open(
        target, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600
    )
    pinned_here = False
    try:
        _identity(target, fd)
        _space(fd, STEP)
        if not source.in_transaction:
            source.execute("BEGIN")
            pinned_here = True
        source.execute("SELECT 1 FROM main.sqlite_master LIMIT 1").fetchone()
        size = source.execute("PRAGMA main.page_size").fetchone()[0]
        pages = source.execute("PRAGMA main.page_count").fetchone()[0]
        free = source.execute("PRAGMA main.freelist_count").fetchone()[0]
        _require(512 <= size <= 65536 and 0 <= free <= pages, "snapshot_page_counts")
        # Free pages are *only* an estimate. A page with stale nonzero
        # content will be copied verbatim. The free-space guard runs again
        # between steps irrespective of the estimate.
        _space(fd, max(STEP, (pages - free) * size))
        consumed = extent = chunks = 0
        last_activity = time.monotonic()

        def step(status: int, remaining: int, total: int) -> None:
            nonlocal consumed, extent, chunks, last_activity
            if status not in (sqlite3.SQLITE_OK, sqlite3.SQLITE_DONE):
                _require(
                    status in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED)
                    and time.monotonic() - last_activity < 30,
                    "snapshot_unavailable",
                )
                return
            _require(
                total == pages
                and 0 <= remaining <= pages
                and total - remaining >= consumed,
                "snapshot_restarted",
            )
            consumed = total - remaining
            new_end = _identity(target, fd).st_size
            _require(extent <= new_end <= max(size, size * pages), "snapshot_bounds")
            # The SQLite file may be slightly behind the copied page count.
            # A later step can still flush its page cache. Check bytes only
            # for the range that has actually materialized.
            if new_end > extent:
                _compact(target, fd, extent, new_end)
                extent = new_end
                chunks += 1
            _space(fd, min(STEP, remaining * size))
            last_activity = time.monotonic()

        with closing(
            sqlite3.connect(target.as_uri() + "?mode=rw", uri=True, timeout=2)
        ) as out:
            _identity(target, fd)
            source.backup(out, pages=max(1, STEP // size), progress=step, sleep=0.05)
        _require(consumed == pages, "incomplete_snapshot")
        if pinned_here:
            source.rollback()
            pinned_here = False
        state = _identity(target, fd)
        _require(state.st_size == max(pages, 1) * size, "snapshot_length")
        if state.st_size > extent:
            _compact(target, fd, extent, state.st_size)
            chunks += 1
        _space(fd, 0)
        os.fsync(fd)
        state = _identity(target, fd)
        return {
            "bytes": state.st_size,
            "allocated": state.st_blocks * 512,
            "segments": chunks,
        }
    except BaseException:
        try:
            if os.path.samestat(os.fstat(fd), target.lstat()):
                target.unlink()
        except FileNotFoundError:
            pass
        raise
    finally:
        os.close(fd)
        if pinned_here:
            source.rollback()


def sparse_daily_requirement(database: Path, largest_archive: int) -> int:
    """Estimate peak bytes for one local snapshot, then its compressed stream.

    This preflight is an input to a wrapper that still checks every written
    chunk for free space during compression. Never rely on the freelist alone.
    """
    path = Path(database)
    _require(
        path.is_absolute() and not path.is_symlink() and path.is_file(),
        "invalid_source",
    )
    _require(
        type(largest_archive) is int and largest_archive >= 0, "invalid_archive_size"
    )
    with closing(
        sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=2)
    ) as db:
        db.execute("BEGIN")
        size = db.execute("PRAGMA page_size").fetchone()[0]
        pages = db.execute("PRAGMA page_count").fetchone()[0]
        free = db.execute("PRAGMA freelist_count").fetchone()[0]
        _require(512 <= size <= 65536 and pages >= free >= 0, "snapshot_page_counts")
    wal = path.with_name(path.name + "-wal")
    headroom = max(RESERVE, 1024 * MIB + (5 * largest_archive + 3) // 4)
    return (
        max(STEP, (pages - free) * size)
        + (wal.stat().st_size if wal.exists() else 0)
        + headroom
    )


def restore_verified_stream(
    target: Path, *, length: int, sha256: str, decode
) -> dict[str, int]:
    """Materialize one verified byte stream for a local restore rehearsal.

    The caller authenticates its archive and supplies a bounded decoder that
    calls write(bytes) and raises on any codec error. Re-hash the actual file.
    A target is created inside a fresh private subdirectory and linked only
    after all file-level and SQLite checks, never over any existing object.
    """
    import tempfile

    _require(type(length) is int and length > 0, "invalid_snapshot_size")
    _require(
        type(sha256) is str
        and len(sha256) == 64
        and all(c in "0123456789abcdef" for c in sha256),
        "invalid_snapshot_digest",
    )
    target = Path(target)
    _require(
        target.is_absolute() and target.parent.resolve(strict=True) == target.parent,
        "snapshot_directory",
    )
    parent = target.parent.stat()
    _require(
        parent.st_uid == os.geteuid() and not parent.st_mode & 0o077,
        "snapshot_permissions",
    )

    def vacant() -> None:
        for suffix in ("", "-shm", "-wal", "-journal"):
            _require(
                not os.path.lexists(str(target) + suffix), "snapshot_already_exists"
            )

    vacant()
    with tempfile.TemporaryDirectory(dir=target.parent, prefix=".drill-") as directory:
        partial = Path(directory) / "copy.sqlite"
        first = offset = chunks = 0
        fd = os.open(
            partial,
            os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
            0o600,
        )
        try:
            _space(fd, min(STEP, length))

            def write(data: bytes) -> None:
                nonlocal offset, first, chunks
                _require(
                    type(data) is bytes and offset + len(data) <= length,
                    "stream_overflow",
                )
                view = memoryview(data)
                while view:
                    take = min(STEP - (offset - first), len(view))
                    written = os.write(fd, view[:take])
                    _require(written > 0, "short_snapshot")
                    view = view[written:]
                    offset += written
                    if offset == length or offset - first >= STEP:
                        _compact(partial, fd, first, offset)
                        chunks += 1
                        first = offset
                        _space(fd, min(STEP, length - offset))

            decode(write)
            _require(offset == length, "stream_truncated")
            os.fsync(fd)
            _require(_digest(fd, 0, length).hex() == sha256, "stream_digest")
            with closing(
                sqlite3.connect(partial.as_uri() + "?mode=ro&immutable=1", uri=True)
            ) as db:
                _require(
                    db.execute("PRAGMA quick_check").fetchall() == [("ok",)],
                    "snapshot_check",
                )
                pages = db.execute("PRAGMA page_count").fetchone()[0]
                size = db.execute("PRAGMA page_size").fetchone()[0]
                _require(pages * size == length, "snapshot_length")
            state = _identity(partial, fd)
            _require(state.st_size == length, "snapshot_length")
            vacant()
            os.link(partial, target, follow_symlinks=False)
            partial.unlink()
            return {
                "bytes": length,
                "allocated": state.st_blocks * 512,
                "segments": chunks,
            }
        finally:
            os.close(fd)
