"""Lifetime of the optional collector's idle WAL connection.

Each operation still gets a fresh private SQLite connection and transaction.
Keeping the WAL open avoids the last-connection checkpoint on every small
commit. There is no worker, application queue, shared cursor or read snapshot.
"""

from __future__ import annotations

from contextlib import contextmanager
import os
from pathlib import Path
import sqlite3
import stat
import threading
import weakref


def _identity(path: str, *, creating=False) -> tuple[int, int] | None:
    try:
        entry = os.stat(path, follow_symlinks=False)
    except OSError as exc:
        if creating and isinstance(exc, FileNotFoundError):
            return None
        raise sqlite3.OperationalError("batch database unavailable") from exc
    if not stat.S_ISREG(entry.st_mode) or entry.st_nlink != 1:
        raise sqlite3.OperationalError("expected a single batch database file")
    return entry.st_dev, entry.st_ino


def _release(owner, connection):
    # Explicit close (or finalization in the owning process) is the only
    # operation on this connection once it has been initialized.
    if os.getpid() == owner:
        connection.close()


class WriteWindow:
    """One process, one fixed file. Stop callers before closing or forking."""

    @staticmethod
    def preflight(path: str) -> None:
        # Avoid running migrations through a hard link. SQLite's WAL and SHM
        # are named after the file, so two names can refer to different logs.
        initial = _identity(path, creating=True)
        for suffix in ("-wal", "-shm"):
            side = _identity(path + suffix, creating=True)
            if (
                initial is None
                and side is not None
                and _identity(path, creating=True) is None
            ):
                raise sqlite3.OperationalError("orphaned batch database companion")

    def __init__(self, path: str):
        self._owner = os.getpid()
        self._lock = threading.Lock()
        self._users = 0
        self._path = path
        self._file = _identity(path)
        db = sqlite3.connect(
            Path(path).as_uri() + "?mode=rw",
            uri=True,
            timeout=30,
            isolation_level=None,
            check_same_thread=False,
            cached_statements=0,
        )
        try:
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("PRAGMA query_only=ON")
            if db.execute("PRAGMA journal_mode").fetchall() != [("wal",)]:
                raise sqlite3.OperationalError("batch database requires WAL")
            # Exhaust even a one-row query. An outstanding read would pin a
            # snapshot and prevent recycling the WAL during continuous writes.
            db.execute("SELECT 1 FROM sources LIMIT 1").fetchall()
            # The idle handle keeps both native WAL companions open. A
            # checkpoint may truncate them, but replacing or moving one is
            # unsafe even when the main file still has its original identity.
            self._companions = tuple(
                (path + suffix, _identity(path + suffix)) for suffix in ("-wal", "-shm")
            )
            self.check_file(path)
            self._finish = weakref.finalize(self, _release, self._owner, db)
        except BaseException:
            db.close()
            raise

    def check_file(self, path: str) -> None:
        if path != self._path or _identity(path) != self._file:
            raise sqlite3.OperationalError("batch database file changed")
        for name, identity in self._companions:
            if _identity(name) != identity:
                raise sqlite3.OperationalError("batch database companion changed")

    def _check_process(self):
        # Do not acquire an inherited lock. A child must open its own store.
        if os.getpid() != self._owner:
            raise sqlite3.ProgrammingError("batch writer belongs to another process")

    @contextmanager
    def use(self, path, operation):
        self._check_process()
        with self._lock:
            if not self._finish.alive:
                raise sqlite3.ProgrammingError("batch writer closed")
            self._users += 1
        try:
            self.check_file(path)
            with operation as db:
                yield db
                # A second name added during the transaction can split the
                # WAL. Raising inside the operation rolls back before commit.
                self.check_file(path)
            # A completed commit cannot be undone. Suppress the reply if the
            # file changed on the way out. Replay the original request only
            # once the operator has reconciled the authoritative database.
            self.check_file(path)
        finally:
            with self._lock:
                self._users -= 1

    def close(self) -> None:
        self._check_process()
        with self._lock:
            if self._users:
                raise sqlite3.ProgrammingError("batch writer in use")
            self._finish()
