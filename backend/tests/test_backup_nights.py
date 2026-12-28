"""Whole nights of backups, recovery packages and off-site copies, one job after the other.

All sizes (in GiB) and times are made up. Free space follows from the files that exist, so a copy
that is left behind keeps its space.
"""
from datetime import datetime, timedelta, timezone
import os
from types import SimpleNamespace

from app.telemetry import notifications
from app.telemetry.store import TelemetryStore
from test_console_notifications import DAY, GIB, HOUR, compressed, inbox, manifest_of, plain
from test_offsite_status import SEALED, confirm, offsite_status, package, recovery, stored

COPY, ARCHIVE, PACKAGE = 5, 1, 1


class Host:
    def __init__(self, root, monkeypatch):
        self.backups, self.packages, self.staging = (root / name for name in ("backups", "packages", "staging"))
        for directory in (self.backups, self.packages, self.staging):
            directory.mkdir()
        self.console, self.record = TelemetryStore(root / "console.sqlite"), root / "recovery.json"
        self.now, self.unfinished = datetime(2026, 12, 1, tzinfo=timezone.utc).timestamp(), 0
        self.lowest = self.free()
        monkeypatch.setattr(offsite_status, "time", SimpleNamespace(time=lambda: self.now))
        # What rotation left of the nights before: three archives and two packages.
        for days in (3, 2, 1):
            compressed(self.backups, self.time() - timedelta(days=days, hours=-1))
        for days in (2, 1):
            self.publish(self.time() - timedelta(days=days, hours=-2, minutes=-30))
        self.pull()

    def time(self):
        return datetime.fromtimestamp(self.now, timezone.utc)

    def free(self):
        """8 of 32 are free before and after the jobs."""
        copies, archives = (len(list(self.backups.glob(name))) for name in ("*.sqlite", "*.zst"))
        packages = len(list(self.packages.iterdir()))
        return 8 - self.unfinished - COPY * copies - ARCHIVE * (archives - 3) - PACKAGE * (packages - 2)

    def look(self):
        """One round of the notification worker."""
        self.lowest = min(self.lowest, self.free())
        usage = SimpleNamespace(total=32 * GIB, free=int(self.free() * GIB))
        checks = notifications.monitor_health(self.console.path, [self.backups], self.now,
                                              disk_usage=lambda _: usage, offsite_status=self.record)
        self.console.run_notifications([], now=self.now, health=checks)

    def change(self, unfinished=0):
        """Something changed, and unfinished files now take this much space."""
        self.unfinished = unfinished
        self.look()

    def until(self, clock):
        """Time passes. The status timer runs every hour; the console looks as often and at the end."""
        hour, minute = map(int, clock.split(":"))
        target = self.now - self.now % DAY + hour * HOUR + minute * 60
        target += DAY * (target < self.now)
        while self.now < target:
            self.now = min(target, self.now - self.now % HOUR + HOUR)
            if self.now % HOUR == 0:
                assert offsite_status.main(["--store", str(self.packages), "--output", str(self.record)]) == 0
            self.look()

    def publish(self, created):
        size = int(PACKAGE * GIB)
        directory, _ = package(self.packages, 0, now=created, captured=COPY * GIB, encryption={**SEALED, "bytes": size})
        os.truncate(stored(directory), size)

    def pull(self):
        """The backup node fetches and confirms every package."""
        for directory in self.packages.iterdir():
            confirm(directory)

    def backup(self, *, compression=True):
        self.until("01:00")
        stamp = self.time()
        self.change(COPY)
        self.until("01:20")
        copy = plain(self.backups, stamp)
        self.change(ARCHIVE)
        if not compression:
            self.until("02:00")
            self.change()
            return
        archive = compressed(self.staging, stamp)
        self.until("02:00")
        for path in (archive, manifest_of(archive)):
            path.rename(self.backups / path.name)
            self.change()
        copy.unlink()
        self.change()
        oldest = min(self.backups.glob("*.zst"))
        for path in (oldest, manifest_of(oldest)):
            path.unlink()
            self.change()

    def build(self):
        self.until("02:30")
        started = self.time()
        self.change(COPY)
        self.until("03:00")
        self.change(2 * PACKAGE)  # Encryption writes the archive a second time.
        self.until("03:10")
        self.publish(started)
        self.change()
        assert recovery.main(["prune", str(self.packages), "--keep", "2", "--require-confirmations", "1",
                              "--apply"]) == 0
        self.change()

    def notices(self):
        return [(datetime.fromtimestamp(item["delivered_at"], timezone.utc).strftime("%d %H:%M"), item["payload"]["title"])
                for item in reversed(inbox(self.console, "health"))]


def test_normal_nights_create_no_message(tmp_path, monkeypatch):
    host = Host(tmp_path, monkeypatch)
    for _ in range(2):
        host.backup()
        host.build()
        host.until("17:00")
        host.pull()
        host.change()
    assert host.notices() == []
    assert host.lowest < 3, "both jobs took nearly all of the free space"
    assert {check["key"]: check["status"] for check in host.console.list_notifications()["health"]} == dict.fromkeys(
        ("capacity", "backup-1", "recovery-package", "offsite", "package-room"), "ok")


def test_failed_compression_is_reported_36_hours_after_the_last_good_backup_and_then_daily(tmp_path, monkeypatch):
    host = Host(tmp_path, monkeypatch)
    host.backup()
    host.build()
    host.backup(compression=False)
    # The copy that is left behind takes the space of every later backup and package.
    for _ in range(3):
        host.until("13:00")  # 36 hours after the last good snapshot, and then a day after each notice
        host.now += 30
        host.look()
    missing = [when for when, title in host.notices() if title == "本机备份缺失或超过 36 小时"]
    assert missing == ["02 13:00", "03 13:00", "04 13:00"]
    space = [when for when, title in host.notices() if title == "磁盘可用空间不足"]
    assert space[0] < missing[0], "the copy itself is noticed earlier, by the space it takes"
