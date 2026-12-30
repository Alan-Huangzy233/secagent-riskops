"""Durable console delivery, recovery, authenticated reading and daily totals."""
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
import io
import json
import os
from pathlib import Path
import time
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from app.telemetry import joint_book, network_worker, notifications
from app.telemetry import store as module
from app.telemetry.notifications import NotificationWorker
from app.telemetry.store import TelemetryStore
from test_dashboard_control import run_dashboard
from test_joint_book import origin as origin, world as world
from test_live_api import PASSWORD, TOKEN_A, client as client, config as config, password_hash as password_hash
from test_live_scoring import NOW, activity, store as store


def inbox(store, kind="incident"):
    return store.list_notifications(kind=kind)["items"]


def tick(store, offset=0, **kwargs):
    return store.run_notifications(["source-a"], now=NOW.timestamp() + offset, **kwargs)


def test_delivery_survives_restart_replay_and_read_is_not_triage(store):
    rows, _ = activity(store)
    activity(store, offset=1000, peer="198.51.100.8", success=False, invalid=True)
    assert not inbox(store), "GET must not run the worker"
    tick(store)
    item, = inbox(store)
    assert item["payload"]["score"] == 62
    assert store.read_notifications([item["id"], item["id"]]) == {"changed": 1}
    store.ingest("source-a", "source-a", "batch-0", rows)
    store.ingest("source-a", "source-a", "replay", rows)
    reopened = TelemetryStore(store.path)
    tick(reopened, 1)
    same, = inbox(reopened)
    assert same["id"] == item["id"] and same["read_at"] is not None
    assert reopened.triage_counts()["pending"] == 2
    assert reopened.read_notifications([item["id"]]) == {"changed": 0}


def test_an_incident_that_goes_on_is_told_once_a_day_and_not_when_nothing_is_new(store):
    def latest(hour):       # The made-up lines have to lie close together to be one incident, so its end is written by hand.
        with store._connection(write=True) as db:
            db.execute("UPDATE incidents SET last_ts=?", (NOW.timestamp() + 3600 * hour,))
    activity(store)
    tick(store)
    for hour in range(1, 24):
        activity(store, offset=10 * hour)
        latest(hour)
        tick(store, 3600 * hour)
        assert len(inbox(store)) == 1
    tick(store, 86400)
    again, first = inbox(store)
    assert first["payload"]["title"] == "需要关注的 SSH 事件" and again["payload"]["title"] == "SSH 事件仍在继续"
    assert again["payload"]["evidence_count"] > first["payload"]["evidence_count"]
    latest(3 * 24)
    tick(store, 3 * 86400)
    assert len(inbox(store)) == 2       # Nothing new has come.


def test_an_attack_that_is_over_brings_no_reminder(store):
    activity(store)
    tick(store)
    activity(store, offset=300)         # It goes on for some minutes after the notice.
    for hour in range(1, 50):
        tick(store, 3600 * hour)
    assert len(inbox(store)) == 1


@pytest.mark.parametrize("by_hand", [False, True])
def test_a_handled_incident_that_comes_back_is_told_again(store, monkeypatch, by_hand):
    """Perhaps the block does not work. Who puts an incident back by hand knows about it."""
    def at(seconds):
        monkeypatch.setattr(module, "_now", lambda: NOW + timedelta(seconds=seconds))
    activity(store, offset=7200 - 60)
    tick(store)
    incident = store.list_incidents()[0]["incident_id"]
    at(60)
    store.set_triage([incident], "resolved", actor="operator")
    if by_hand:
        store.set_triage([incident], "pending", actor="operator")
    tick(store, 90)
    assert len(inbox(store)) == 1
    for hour in range(20):      # Lines from after the handling. The incident is told after the cooldown, and once.
        at(100 + 3600 * hour)
        activity(store, offset=7200 + 100 + hour)
        assert store.triage_counts()["pending"] == 1
        tick(store, 100 + 3600 * hour)
    assert [item["payload"]["title"] for item in inbox(store)] == ([] if by_hand else ["处理过的 SSH 事件又有新日志"]) + ["需要关注的 SSH 事件"]


def test_lines_from_before_a_block_do_not_say_that_it_does_not_work(store, monkeypatch):
    """They can arrive after it, make an incident of their own and be joined with the handled one, which then comes back."""
    activity(store, offset=7200 - 60)
    tick(store)
    incident = store.list_incidents()[0]["incident_id"]
    monkeypatch.setattr(module, "_now", lambda: NOW + timedelta(seconds=60))
    store.set_triage([incident], "resolved", actor="operator")
    with store._connection(write=True) as db:
        store._set_triage(db, incident, "pending", (NOW + timedelta(seconds=90)).isoformat(), actor="system", cause="merge")
    for hour in range(1, 5):
        tick(store, 3600 * hour)
    assert "处理过的 SSH 事件又有新日志" not in [item["payload"]["title"] for item in inbox(store)]


def test_an_incident_that_came_back_and_got_worse_still_says_so(store, monkeypatch):
    activity(store, user="root", offset=7200 - 60)
    tick(store)
    incident = store.list_incidents()[0]["incident_id"]
    for seconds in (60, 200):       # Handled twice before the notice could go out.
        monkeypatch.setattr(module, "_now", lambda seconds=seconds: NOW + timedelta(seconds=seconds))
        store.set_triage([incident], "resolved", actor="operator")
        monkeypatch.setattr(module, "_now", lambda seconds=seconds: NOW + timedelta(seconds=seconds + 60))
        activity(store, offset=7200 + seconds + 10, user="root" if seconds == 60 else "amara")
        assert store.triage_counts()["pending"] == 1
    tick(store, 4000)
    titles = [item["payload"]["title"] for item in inbox(store)]
    assert titles == ["处理过的 SSH 事件又有新日志", "需要关注的 SSH 事件"] and inbox(store)[0]["payload"]["back"] is True


def test_lines_that_wait_while_a_notice_goes_out_bring_no_second_one(store, monkeypatch):
    activity(store)
    tick(store)
    monkeypatch.setattr(module, "_now", lambda: NOW - timedelta(seconds=2))
    activity(store, offset=10)
    tick(store, 7200)
    assert len(inbox(store)) == 1


def test_a_further_server_is_told_once(store):
    activity(store)
    tick(store)
    activity(store, source="source-b", offset=5)
    # At once if the incidents of both servers go on under the name of the new one, else after the cooldown.
    for seconds in (30, 3600, 7200, 80_000):
        tick(store, seconds)
    assert [item["payload"]["source_ids"] for item in inbox(store)] == [["source-a", "source-b"], ["source-a"]]
    assert {(item["payload"]["priority"], item["payload"]["title"]) for item in inbox(store)} == {("P1", "需要关注的 SSH 事件")}


def test_a_successful_login_is_told_even_if_the_priority_stays(store):
    for number, user in enumerate(("amara", "bruno", "chidi", "amara")):     # so many that it is P1 already
        activity(store, user=user, success=False, offset=1900 * number - 900, count=170, source="source-b" if number == 1 else "source-a")
    tick(store)
    before, = inbox(store)
    activity(store, user="root", offset=6900)
    tick(store, 3600)
    after = inbox(store)[0]
    assert len(inbox(store)) == 2 and after["payload"]["title"] == before["payload"]["title"]
    assert before["payload"]["priority"] == after["payload"]["priority"]
    assert [any("login succeeded" in reason for reason in item["payload"]["reasons"]) for item in (before, after)] == [False, True]


def test_priority_escalation_bypasses_cooldown(store):
    activity(store, user="root")
    tick(store)
    assert inbox(store)[0]["payload"]["priority"] == "P2"
    activity(store, offset=10)
    tick(store, 1)
    assert [x["payload"]["priority"] for x in inbox(store)] == ["P1", "P2"]


@pytest.mark.parametrize("change", ["resolved", "acknowledged", "unscored", "merged"])
def test_revalidates_pending_notifications_before_delivery(store, change):
    activity(store)
    incident = store.list_incidents()[0]["incident_id"]
    if change in ("resolved", "acknowledged"):
        store.set_triage([incident], change, actor="operator")
    else:
        with store._connection(write=True) as db:
            if change == "merged":
                db.execute("UPDATE incidents SET status='merged' WHERE incident_id=?", (incident,))
            else:
                db.execute("DELETE FROM incident_scores")
    tick(store)
    assert not inbox(store)
    if change == "unscored":
        store.backfill_scores()
        tick(store, 1)
        assert len(inbox(store)) == 1


def test_partial_write_failure_rolls_back_and_retry_survives_restart(store):
    activity(store)

    def broken(db, row, now):
        notifications.deliver_console(db, row, now)
        raise RuntimeError("private details must not appear")

    result = tick(store, deliver=broken)
    assert result["failed"] >= 1
    snapshot = store.list_notifications()
    assert not snapshot["items"] and snapshot["retrying"] >= 1
    assert "private details" not in json.dumps(snapshot)
    with store._connection() as db:
        error = db.execute("SELECT last_error FROM notification_outbox LIMIT 1").fetchone()[0]
    assert "private details" not in error
    store = TelemetryStore(store.path)
    tick(store, 29)
    assert not inbox(store)
    tick(store, 30)
    assert len(inbox(store)) == 1
    tick(store, 31)
    assert len(inbox(store)) == 1 and store.list_notifications()["retrying"] == 0


def test_two_workers_cannot_deliver_twice(store):
    activity(store)
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(lambda _: tick(store), range(2)))
    assert len(inbox(store)) == 1
    assert len(inbox(store, "briefing")) == 1


def test_source_failure_recovery_and_historical_gaps_do_not_flood(store, monkeypatch):
    store.ingest("source-a", "source-a", "first", [], error="read failed", reports=[{"code": "read_failed"}])
    tick(store)
    message, = inbox(store, "collection")
    assert message["payload"]["active"] is True
    tick(store, 1)
    assert len(inbox(store, "collection")) == 1
    monkeypatch.setattr(module, "_now", lambda: NOW + timedelta(seconds=5))
    store.ingest("source-a", "source-a", "recovered", [])
    tick(store, 5)
    assert len(inbox(store, "collection")) == 2
    assert inbox(store, "collection")[0]["payload"]["active"] is False
    tick(store, 6)
    assert len(inbox(store, "collection")) == 2
    tick(store, 400)
    assert len(inbox(store, "collection")) == 3, "a fresh outage after recovery must be shown immediately"
    tick(store, 3606)
    assert "offline" in inbox(store, "collection")[0]["payload"]["conditions"]


def test_daily_briefing_is_utc_snapshot_and_counts_low_and_unknown(store, monkeypatch):
    yesterday = NOW - timedelta(days=1)
    monkeypatch.setattr(module, "_now", lambda: yesterday)
    # The event time is also yesterday; accepted_at and event time are distinct.
    for offset, peer, success in ((0, "198.51.100.7", True), (1000, "198.51.100.8", False)):
        rows = [{"event_id": f"{offset}-{i}", "timestamp": (yesterday + timedelta(seconds=i)).isoformat(),
                 "identifier": "sshd", "message": f"Failed password for invalid user training from {peer} port 42000 ssh2"}
                for i in range(4)]
        if success:
            rows.append({"event_id": "success", "timestamp": (yesterday + timedelta(seconds=5)).isoformat(),
                         "identifier": "sshd", "message": f"Accepted publickey for root from {peer} port 42000 ssh2"})
        store.ingest("source-a", "source-a", str(offset), rows)
    tick(store)
    brief, = inbox(store, "briefing")
    p = brief["payload"]
    assert p["date"] == yesterday.date().isoformat()
    assert p["log_count"] == 9 and p["new_incidents"] == 2
    assert p["attention"] == 1 and p["low"] == 1 and p["unscored"] == 0
    tick(store, 60)
    assert inbox(store, "briefing") == [brief]
    tick(store, 86400)
    assert len(inbox(store, "briefing")) == 2


def test_backlog_skips_days_outside_retention_explicitly(store):
    with store._connection(write=True) as db:
        notifications._set(db, "briefing_date", (NOW - timedelta(days=90)).date().isoformat())
    tick(store)
    assert inbox(store, "briefing")[0]["payload"]["skipped_days"] > 0


def test_health_monitor_uses_published_snapshots_and_flags_unknown(tmp_path):
    snapshots = tmp_path / "backups"
    snapshots.mkdir()
    good = snapshots / (NOW.strftime("live-%Y%m%dT%H%M%S%f") + ".sqlite")
    good.write_bytes(b"verified fixture")
    (snapshots / ".live-20990101T010101000000.sqlite.tmp").write_bytes(b"partial")
    def usage(_):
        return SimpleNamespace(total=100 * 1024**3, free=20 * 1024**3)
    absent = tmp_path / "absent.json"  # No record, whatever is installed where the tests run.
    checks = notifications.monitor_health(tmp_path / "database", [snapshots], NOW.timestamp(), disk_usage=usage,
                                         offsite_status=absent)
    assert [x["status"] for x in checks] == ["ok", "ok"]
    checks = notifications.monitor_health(tmp_path / "database", [snapshots], NOW.timestamp() + 37 * 3600,
                                         disk_usage=usage, offsite_status=absent)
    assert checks[1]["status"] == "stale"
    checks = notifications.monitor_health(tmp_path / "database", [tmp_path / "missing"], NOW.timestamp(),
                                         disk_usage=lambda _: SimpleNamespace(total=100 * 1024**3, free=100),
                                         offsite_status=absent)
    assert [x["status"] for x in checks] == ["low", "unknown"]


def plain(directory, when, content=b"synthetic snapshot"):
    path = directory / (when.strftime("live-%Y%m%dT%H%M%S%f") + ".sqlite")
    path.write_bytes(content)
    return path


def manifest_of(archive):
    return archive.with_name(archive.name + ".manifest.json")


def compressed(directory, when):
    """The pair of files the daily job publishes: the archive first, its manifest second."""
    archive = directory / (when.strftime("live-%Y%m%dT%H%M%S%f") + ".sqlite.zst")
    archive.write_bytes(b"synthetic archive")
    manifest_of(archive).write_text(json.dumps({
        "format": "riskops-local-sqlite-zstd-v1", "original_name": archive.name.removesuffix(".zst"),
        "size": 4096, "sha256": "0a" * 32, "archive_sha256": "1b" * 32,
        "metadata": {"uid": 1000, "gid": 1000, "mode": 384, "mtime_ns": 1, "atime_ns": 1}}) + "\n")
    return archive


def backup_check(directory, now=NOW):
    _, check = notifications.monitor_health(directory, [directory], now.timestamp(),
                                            offsite_status=directory / "absent.json")
    return check


def test_compressed_daily_backup_counts_and_the_plain_file_of_a_failed_run_does_not(tmp_path):
    good = tmp_path / "good"
    good.mkdir()
    for days in range(3):
        compressed(good, NOW - timedelta(days=days, hours=9))
    assert backup_check(good)["status"] == "ok"
    failed = tmp_path / "failed"
    failed.mkdir()
    for days in range(2, 5):
        compressed(failed, NOW - timedelta(days=days))
    plain(failed, NOW - timedelta(hours=9))
    assert backup_check(failed)["status"] == "stale"


def relink(path):
    path.symlink_to(path.rename(path.with_name("elsewhere")))


def rewrite(**changes):
    def write(archive):
        manifest = manifest_of(archive)
        manifest.write_text(json.dumps({**json.loads(manifest.read_text()), **changes}))
    return write


def become(kind):
    def replace(archive):
        manifest_of(archive).unlink()
        kind(manifest_of(archive))
    return replace


UNFINISHED = {
    "manifest missing": lambda archive: manifest_of(archive).unlink(),
    "archive missing": lambda archive: archive.unlink(),
    "archive empty": lambda archive: archive.write_bytes(b""),
    "archive is a link": relink,
    "manifest is a link": lambda archive: relink(manifest_of(archive)),
    "manifest is a directory": become(os.mkdir),
    "manifest is a pipe": become(os.mkfifo),
    "manifest cut short": lambda archive: manifest_of(archive).write_text('{"format":'),
    "manifest not text": lambda archive: manifest_of(archive).write_bytes(b"\xff\xfe\x00"),
    "manifest nested too deeply": lambda archive: manifest_of(archive).write_text("[" * 16000),
    "manifest not an object": lambda archive: manifest_of(archive).write_text("[]"),
    "manifest too large": lambda archive: manifest_of(archive).write_text(
        manifest_of(archive).read_text().ljust(16 * 1024 + 1)),
    "other format": rewrite(format="riskops-local-sqlite-zstd-v2"),
    "manifest of another archive": rewrite(original_name="live-20260101T000000000000.sqlite"),
    "size zero": rewrite(size=0),
    "size not a number": rewrite(size="4096"),
    "size true": rewrite(size=True),
    "digest missing": rewrite(sha256=None),
    "digest too short": rewrite(sha256="0a" * 31),
    "archive digest in capitals": rewrite(archive_sha256="1B" * 32),
}


@pytest.mark.parametrize("damage", UNFINISHED.values(), ids=UNFINISHED)
def test_compressed_snapshot_counts_only_with_its_own_valid_manifest(tmp_path, damage):
    damage(compressed(tmp_path, NOW - timedelta(hours=1)))
    check = backup_check(tmp_path)
    assert (check["status"], check["newest"]) == ("stale", None)
    # The run of the day before still counts while it is recent enough.
    before = NOW - timedelta(hours=25)
    compressed(tmp_path, before)
    check = backup_check(tmp_path)
    assert (check["status"], check["newest"]) == ("ok", before.timestamp())


def test_manifest_may_use_the_whole_size_limit(tmp_path):
    manifest = manifest_of(compressed(tmp_path, NOW))
    manifest.write_text(manifest.read_text().ljust(16 * 1024))
    assert backup_check(tmp_path)["status"] == "ok"


def test_plain_snapshots_count_only_in_a_directory_without_archives(tmp_path):
    recent = NOW - timedelta(hours=2)
    plain(tmp_path, recent)
    plain(tmp_path, NOW - timedelta(hours=1), b"")
    relink(plain(tmp_path, NOW))
    check = backup_check(tmp_path)
    assert (check["status"], check["newest"], check["directory"]) == ("ok", recent.timestamp(), str(tmp_path))
    archive = compressed(tmp_path, NOW - timedelta(days=3))
    check = backup_check(tmp_path)
    assert (check["status"], check["newest"]) == ("stale", (NOW - timedelta(days=3)).timestamp())
    # An unfinished archive also shows that this directory holds compressed backups.
    manifest_of(archive).unlink()
    assert backup_check(tmp_path)["newest"] is None


@pytest.mark.parametrize("write", [plain, compressed])
def test_backup_is_good_for_36_hours_and_never_from_the_future(tmp_path, write):
    write(tmp_path, NOW)
    assert backup_check(tmp_path, NOW + timedelta(hours=36))["status"] == "ok"
    assert backup_check(tmp_path, NOW + timedelta(hours=36, seconds=1))["status"] == "stale"
    assert backup_check(tmp_path, NOW - timedelta(seconds=300))["status"] == "ok"
    assert backup_check(tmp_path, NOW - timedelta(seconds=301))["newest"] is None


def test_backup_directory_or_manifest_that_cannot_be_read_is_unknown(tmp_path, monkeypatch):
    unknown = {"key": "backup-1", "status": "unknown", "title": "无法核实本机备份"}
    assert backup_check(tmp_path / "missing") == {**unknown, "directory": str(tmp_path / "missing")}
    compressed(tmp_path, NOW)
    real = os.open

    def denied(path, *args, **kwargs):
        if str(path).endswith(".manifest.json"):
            raise PermissionError(13, "synthetic")
        return real(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", denied)
    assert backup_check(tmp_path) == {**unknown, "directory": str(tmp_path)}


def test_backup_directory_scan_stays_bounded(tmp_path):
    compressed(tmp_path, NOW)
    for index in range(9998):
        (tmp_path / f"other-{index}").touch()
    assert backup_check(tmp_path)["status"] == "ok"
    (tmp_path / "one-too-many").touch()
    assert backup_check(tmp_path)["status"] == "unknown"


def test_monitor_opens_manifests_but_never_a_snapshot(tmp_path, monkeypatch):
    plain(tmp_path, NOW - timedelta(hours=1))
    archive = compressed(tmp_path, NOW)
    opened = []
    for owner in (os, io):
        monkeypatch.setattr(owner, "open", lambda path, *args, real=owner.open, **kwargs:
                            opened.append(str(path)) or real(path, *args, **kwargs))
    assert backup_check(tmp_path)["status"] == "ok"
    assert str(manifest_of(archive)) in opened
    assert not [path for path in opened if path.endswith((".sqlite", ".zst"))]


GIB = 1024 ** 3


def disk(free, total=100 * GIB):
    return lambda _: SimpleNamespace(total=total, free=free)


def offsite_record(**changes):
    now = int(NOW.timestamp())
    return json.dumps({"format": "riskops-offsite-status-v1", "checked_at": now, "newest_package_at": now - 3600,
                       "newest_captured_bytes": 20 * GIB, "newest_stored_bytes": 4 * GIB,
                       "newest_confirmed_at": now - 90000, "packages": 3, "unreadable": 0, **changes})


def offsite_checks(path, now=NOW, free=50 * GIB):
    _, *checks = notifications.monitor_health(path, [], now.timestamp(), disk_usage=disk(free), offsite_status=path)
    keys = [check["key"] for check in checks]
    assert keys in ([], ["recovery-package", "offsite"], ["recovery-package", "offsite", "package-room"])
    return checks


def test_offsite_status_is_optional_and_reports_both_copies(tmp_path):
    path = tmp_path / "recovery.json"
    assert offsite_checks(path) == [], "the units are not installed"
    path.write_text(offsite_record())
    package, copy, room = offsite_checks(path)
    assert (package["status"], package["newest"]) == ("ok", NOW.timestamp() - 3600)
    assert (copy["status"], copy["newest"]) == ("ok", NOW.timestamp() - 90000)
    assert room["status"] == "ok"


NO_PACKAGE = dict.fromkeys(("newest_package_at", "newest_captured_bytes", "newest_stored_bytes"))


def test_next_package_needs_room_for_the_captured_and_the_stored_bytes_of_the_newest(tmp_path):
    path = tmp_path / "recovery.json"
    path.write_text(offsite_record())
    needed = 24 * GIB + int(1.2 * GIB)
    assert offsite_checks(path, free=needed)[2]["status"] == "ok"
    assert offsite_checks(path, free=needed - 1)[2]["status"] == "low"
    path.write_text(offsite_record(**NO_PACKAGE))
    assert len(offsite_checks(path, free=0)) == 2, "without a package there is nothing to compare with"
    path.write_text(offsite_record(newest_captured_bytes=10 ** 400))
    assert offsite_checks(path)[2]["status"] == "low", "no size may stop the worker"

    def unreadable(_):
        raise OSError("synthetic")

    path.write_text(offsite_record())
    checks = notifications.monitor_health(path, [], NOW.timestamp(), disk_usage=unreadable, offsite_status=path)
    assert [check["status"] for check in checks] == ["unknown", "ok", "ok"], "the disk itself is reported"


FUTURE = int(NOW.timestamp()) + 301
UNTRUSTED = {
    "empty": "", "not JSON": "{", "not an object": "[1]", "nested too deeply": "[" * 16000,
    "too large": offsite_record().ljust(16 * 1024 + 1),
    "field missing": json.dumps({"format": "riskops-offsite-status-v1", "checked_at": int(NOW.timestamp())}),
    "field unknown": offsite_record(note="<b>"),
    "other format": offsite_record(format="riskops-offsite-status-v2"),
    "never checked": offsite_record(checked_at=None),
    "time as text": offsite_record(checked_at=str(int(NOW.timestamp()))),
    "time true": offsite_record(newest_package_at=True),
    "time with fraction": offsite_record(newest_confirmed_at=NOW.timestamp() - .5),
    "time not finite": offsite_record(newest_confirmed_at=float("inf")),
    "time negative": offsite_record(newest_package_at=-1),
    "time beyond any float": offsite_record(newest_package_at=10 ** 400),
    "size as text": offsite_record(newest_stored_bytes="2"),
    "size negative": offsite_record(newest_captured_bytes=-1),
    "size missing": offsite_record(newest_captured_bytes=None),
    "size without a package": offsite_record(newest_package_at=None),
    "count as text": offsite_record(packages="3"),
    "count negative": offsite_record(unreadable=-1),
    "checked in the future": offsite_record(checked_at=FUTURE),
    "package in the future": offsite_record(newest_package_at=FUTURE),
    "confirmation in the future": offsite_record(newest_confirmed_at=FUTURE),
}


@pytest.mark.parametrize("content", UNTRUSTED.values(), ids=UNTRUSTED)
def test_untrusted_offsite_status_is_unknown(tmp_path, content):
    path = tmp_path / "recovery.json"
    path.write_text(content)
    assert offsite_checks(path) == [
        {"key": "recovery-package", "status": "unknown", "title": "无法核实加密恢复包"},
        {"key": "offsite", "status": "unknown", "title": "无法核实异地副本"}]


@pytest.mark.parametrize("place", [os.mkdir, os.mkfifo, lambda path: path.symlink_to("record"),
                                   lambda path: path.symlink_to("nowhere")])
def test_offsite_status_must_be_a_regular_file(tmp_path, place):
    (tmp_path / "record").write_text(offsite_record())
    place(tmp_path / "recovery.json")
    assert [check["status"] for check in offsite_checks(tmp_path / "recovery.json")] == ["unknown", "unknown"]


def test_offsite_status_that_cannot_be_read_is_unknown(tmp_path):
    (tmp_path / "file").write_text("")
    assert [check["status"] for check in offsite_checks(tmp_path / "file" / "recovery.json")] == ["unknown", "unknown"]


@pytest.mark.parametrize("ages,expected", [
    ({"checked_at": 3 * 3600}, ["ok", "ok"]),
    ({"checked_at": 3 * 3600 + 1}, ["unknown", "unknown"]),
    ({"checked_at": -300}, ["ok", "ok"]),
    ({"newest_package_at": 36 * 3600}, ["ok", "ok"]),
    ({"newest_package_at": 36 * 3600 + 1}, ["stale", "ok"]),
    (NO_PACKAGE, ["stale", "ok"]),
    ({"newest_confirmed_at": 72 * 3600}, ["ok", "ok"]),
    ({"newest_confirmed_at": 72 * 3600 + 1}, ["ok", "stale"]),
    ({"newest_confirmed_at": None}, ["ok", "stale"]),
])
def test_offsite_limits(tmp_path, ages, expected):
    path = tmp_path / "recovery.json"
    path.write_text(offsite_record(**{name: None if age is None else int(NOW.timestamp()) - age
                                      for name, age in ages.items()}))
    checks = offsite_checks(path)[:2]
    assert [check["status"] for check in checks] == expected
    for check, title in zip(checks, ("加密恢复包缺失或超过 36 小时", "异地副本缺失或超过 72 小时")):
        assert (check["title"] == title) == (check["status"] == "stale")


def test_health_notifications_deduplicate_and_recovery_is_visible(store):
    bad = [{"key": "capacity", "status": "low", "title": "low"}]
    good = [{"key": "capacity", "status": "ok", "title": "recovered"}]
    tick(store, health=bad)
    tick(store, 1, health=bad)
    assert len(inbox(store, "health")) == 1
    tick(store, 2, health=good)
    assert len(inbox(store, "health")) == 2
    assert inbox(store, "health")[0]["payload"]["active"] is False


HOUR, DAY = 3600, 86400
STALE = {"key": "backup-1", "status": "stale", "title": "stale", "directory": "/backup", "newest": None}
GOOD = {"key": "backup-1", "status": "ok", "title": "good", "directory": "/backup", "newest": 1}
UNREADABLE = {"key": "backup-1", "status": "unknown", "title": "unknown", "directory": "/backup"}


def look(store, offset, free=50 * GIB, record="absent", total=100 * GIB):
    """One round of the worker. Returns every health notice so far with the beginning of its problem."""
    now = NOW.timestamp() + offset
    checks = notifications.monitor_health(store.path, [], now, disk_usage=disk(free, total),
                                          offsite_status=Path(store.path).with_name(record))
    store.run_notifications([], now=now, health=checks)
    return [(item["payload"]["title"], item["payload"]["since"] - NOW.timestamp())
            for item in reversed(inbox(store, "health"))]


def named(store):
    """What the console lists as a current problem."""
    return [check["key"] for check in store.list_notifications()["health"] if check["since"] is not None]


LOW, ENOUGH = "磁盘可用空间不足", "磁盘空间已恢复"


@pytest.mark.parametrize("free,total,at_once,later", [
    (10 * GIB, 100 * GIB, False, False), (10 * GIB - 1, 100 * GIB, False, True), (GIB, 100 * GIB, False, True),
    (GIB - 1, 100 * GIB, True, True), (GIB, 5 * GIB, False, False), (GIB - 1, 5 * GIB, True, True)])
def test_space_limits(store, free, total, at_once, later):
    for offset, expected in ((0, at_once), (6 * HOUR, later)):
        look(store, offset, free, total=total)
        assert named(store) == ["capacity"] * expected, offset


def test_less_than_ten_percent_free_is_reported_after_six_hours_without_a_break(store):
    # Every round opens the store again, as a restart does.
    for offset, free in ((0, 9), (6 * HOUR - 2, 4), (6 * HOUR - 1, 10), (7 * HOUR, 9), (13 * HOUR - 1, 4)):
        assert look(TelemetryStore(store.path), offset, free * GIB) == [] and named(store) == [], offset
    assert look(TelemetryStore(store.path), 13 * HOUR, 9 * GIB) == [(LOW, 7 * HOUR)]
    assert named(store) == ["capacity"]
    assert look(store, 37 * HOUR - 1, 4 * GIB) == [(LOW, 7 * HOUR)]
    assert look(store, 37 * HOUR, 9 * GIB) == [(LOW, 7 * HOUR)] * 2
    assert look(store, 37 * HOUR + 30, 10 * GIB) == [(LOW, 7 * HOUR)] * 2 + [(ENOUGH, 7 * HOUR)]
    assert named(store) == []


def test_less_than_one_gib_free_is_reported_at_once_and_lasts_until_ten_percent_are_free(store):
    assert look(store, 0, 9 * GIB) == []
    assert look(store, 600, GIB - 1) == [(LOW, 0)]
    for offset, free in ((1200, 9 * GIB), (6 * HOUR, 9 * GIB), (8 * HOUR, GIB - 1)):
        assert look(store, offset, free) == [(LOW, 0)] and named(store) == ["capacity"], "still the same problem"
    assert look(store, 9 * HOUR, 10 * GIB) == [(LOW, 0), (ENOUGH, 0)] and named(store) == []
    assert look(store, 10 * HOUR, GIB) == [(LOW, 0), (ENOUGH, 0)] and named(store) == [], "the wait begins again"


def test_wait_begins_again_when_the_clock_was_ahead(store):
    for offset in (6 * DAY, 0, 6 * HOUR - 1):
        assert look(store, offset, 9 * GIB) == [], offset
    assert look(store, 6 * HOUR, 9 * GIB) == [(LOW, 0)]


def test_too_little_room_for_the_next_package_is_reported_after_six_hours(store):
    def room(offset, free, **sizes):
        path = Path(store.path).with_name("recovery.json")
        path.write_text(offsite_record(checked_at=int(NOW.timestamp()) + offset, **sizes))
        return look(store, offset, free * GIB, path.name)

    problem = ("下一份加密恢复包可能因空间不足而失败", 0)
    assert room(0, 25) == [] and room(6 * HOUR - 1, 25) == [] and named(store) == []
    assert room(6 * HOUR, 25) == [problem] and named(store) == ["package-room"]
    assert room(8 * HOUR, 25, newest_captured_bytes=22 * GIB) == [problem], "a larger package is the same problem"
    assert room(8 * HOUR + 30, 25.2) == [problem, ("生成加密恢复包的空间已恢复", 0)]


@pytest.mark.parametrize("confirmed,pause,refreshed", [
    (int(NOW.timestamp()), 126 * 60, 120), (int(NOW.timestamp()), 26 * HOUR, 61 * 60), (None, 126 * 60, 120),
], ids=["outage", "return from an older release", "outage while the copy is missing"])
def test_old_record_changes_nothing_when_the_next_run_refreshes_it(store, confirmed, pause, refreshed):
    path = Path(store.path).with_name("recovery.json")

    def state(offset):
        return look(store, offset, record=path.name), named(store)

    path.write_text(offsite_record(newest_confirmed_at=confirmed))
    before = state(55 * 60)
    assert before == (([], []) if confirmed else ([("异地副本缺失或超过 72 小时", 55 * 60)], ["offsite"]))
    back = 55 * 60 + pause
    for offset in (30, 60, refreshed - 1):
        assert state(back + offset) == before, offset
    path.write_text(offsite_record(newest_confirmed_at=confirmed,
                                   checked_at=int(NOW.timestamp()) + back + refreshed))
    assert state(back + refreshed + 30) == before


def test_record_that_is_never_refreshed_is_reported_and_a_damaged_one_at_once(store):
    path = Path(store.path).with_name("recovery.json")
    path.write_text(offsite_record())
    old = 3 * HOUR + 1
    for offset in (3 * HOUR, old, old + 70 * 60 - 1):
        assert look(store, offset, record=path.name) == [] and named(store) == [], offset
    unknown = [("无法核实异地副本", old), ("无法核实加密恢复包", old)]
    assert look(store, old + 70 * 60, record=path.name) == unknown
    assert named(store) == ["recovery-package", "offsite"]
    path.write_text(offsite_record(checked_at=int(NOW.timestamp()) + 5 * HOUR))
    assert len(look(store, 5 * HOUR, record=path.name)) == 4 and named(store) == []
    path.write_text("{")
    assert look(store, 5 * HOUR + 30, record=path.name)[4:] == [
        ("无法核实异地副本", 5 * HOUR + 30), ("无法核实加密恢复包", 5 * HOUR + 30)]


def joint_notices(store, world, hours=0.0):
    """Let the time pass with a check every half an hour. Returns every notice so far."""
    until = world.now + hours * HOUR
    while True:
        store.run_notifications([], now=world.now, health=notifications._joint_checks(world.config, world.now))
        if world.now >= until:
            return [(item["payload"]["key"], item["payload"]["title"]) for item in reversed(inbox(store, "health"))]
        world.now = min(until, world.now + HOUR / 2)


def test_joint_cases_that_stand_still_are_reported_after_twelve_hours(store, world):
    world.settle()
    assert joint_notices(store, world, 3) == [], "a pause of some hours"
    world.settle()
    # The first check that finds them late comes after half an hour. The three hours before this round do not count.
    assert joint_notices(store, world, 12) == [] and named(store) == []
    late = ("joint-cases", "联合案件超过 12 小时没有完成核对，请告知维护人员")
    assert joint_notices(store, world, .5) == [late] == joint_notices(store, world, 3) and named(store) == ["joint-cases"]
    world.settle()
    ended = [late, ("joint-cases", "联合案件已恢复核对")]
    assert joint_notices(store, world) == ended == joint_notices(store, world, 3) and named(store) == []


def test_a_job_that_can_read_nothing_is_reported_although_it_always_runs(store, world, monkeypatch):
    def broken(*args, **options):
        raise ZeroDivisionError("synthetic")

    world.settle()
    notices = []
    with monkeypatch.context() as patch:
        patch.setattr(joint_book, "read_joint_evidence", broken)
        for number in (1, 2, 4):
            world.case(number, registration=int(number == 4), records=16)
        for half_hour in range(25):
            for _ in range(6):
                world.settle()
            notices.append(joint_notices(store, world))
    # The first check comes after half an hour. After twelve more hours the notice is there.
    assert notices == [[]] * 24 + [[("joint-cases", "联合案件超过 12 小时没有完成核对，请告知维护人员")]]


def test_book_with_little_room_is_reported_at_once_and_a_damaged_one_changes_nothing(store, world, monkeypatch):
    world.settle()
    size, limit = world.path.stat().st_size, joint_book.BOOK_BYTES
    monkeypatch.setattr(joint_book, "BOOK_BYTES", size * 1.26)
    assert joint_notices(store, world) == [] and named(store) == []
    monkeypatch.setattr(joint_book, "BOOK_BYTES", size * 1.25)
    low = ("joint-room", "联合案件簿已用八成空间，请告知维护人员")
    assert joint_notices(store, world) == [low] and named(store) == ["joint-room"]
    monkeypatch.setattr(joint_book, "BOOK_BYTES", limit)
    good = world.files(world.path.name)
    world.path.write_bytes(b"not a database" * 1000)
    assert joint_notices(store, world) == [low], "nobody knows the size now"
    world.put_back(good)
    assert joint_notices(store, world) == [low, ("joint-room", "联合案件簿空间已恢复")] and named(store) == []


def test_there_is_no_check_without_joint_cases_or_without_their_automatic_update(world):
    world.settle()
    checks = notifications._joint_checks(world.config, world.now)
    assert [(check["key"], check["status"]) for check in checks] == [("joint-cases", "ok"), ("joint-room", "ok")]
    world.path.unlink()
    check, = notifications._joint_checks(world.config, world.now)
    assert (check["key"], check["status"]) == ("joint-cases", "late")
    world.configure(lambda value: value["joint_cases"]["refresh"].update(enabled=False))
    assert notifications._joint_checks(world.config, world.now) == []
    world.configure(lambda value: value["joint_cases"].pop("refresh"))
    assert notifications._joint_checks(world.config, world.now) == []
    world.configure(lambda value: value.pop("joint_cases"))
    assert notifications._joint_checks(world.config, world.now) == []


@pytest.mark.parametrize("trouble", ["_numbers", "compile_joint_config"], ids=["the book", "the configuration"])
def test_a_mistake_in_the_joint_cases_leaves_the_other_notices_alone(store, world, monkeypatch, trouble):
    def broken(*args):
        raise RuntimeError("synthetic")

    world.settle()
    monkeypatch.setattr(joint_book, trouble, broken)
    monkeypatch.setattr(notifications, "monitor_health", lambda *args: [STALE])
    worker = NotificationWorker(store, world.config, interval=.02)
    worker.start()
    try:
        deadline = time.monotonic() + 5
        while not store.list_notifications()["last_run"] and time.monotonic() < deadline:
            time.sleep(.01)
    finally:
        worker.close()
    state = store.list_notifications(kind="health")
    assert [item["payload"]["key"] for item in state["items"]] == ["backup-1"] and state["last_error"] is None
    assert [(check["key"], check["status"]) for check in state["health"]] == [("backup-1", "stale"), ("joint-cases", "late")]


def report_health(store, monkeypatch, offset, problem):
    tick(store, offset, health=[STALE if problem else GOOD])


def report_collection(store, monkeypatch, offset, problem):
    if not problem:
        monkeypatch.setattr(module, "_now", lambda: NOW + timedelta(seconds=offset))
        line = {"event_id": f"line-{offset}", "timestamp": module._now().isoformat(), "identifier": "sshd",
                "message": "Server listening on 0.0.0.0 port 22."}
        store.ingest("source-a", "source-a", f"at-{offset}", [line])
    tick(store, offset)


def report_network_source(store, monkeypatch, offset, problem):
    at = int((NOW.timestamp() + offset) * 1_000_000)
    row = {"source_id": "net-a", "received_at_us": at, "first_received_at_us": at, "last_event_at_us": at,
           "last_report": {"collected_at_us": at, "caught_up": not problem, "reports": [], "results": []}}
    network_worker.source_health(SimpleNamespace(sources=lambda: [row]), store, [SimpleNamespace(id="net-a")],
                                 180, NOW.timestamp() + offset)
    tick(store, offset)


def report_network_capacity(store, monkeypatch, offset, problem):
    # Usage grows with every batch, so the figures differ on every call.
    limits = {"events": 10 ** 9, "receipts": 10 ** 9, "batches": 10 ** 9, "storage_bytes": 10 ** 9}
    counts = {"events": 1, "receipts": 8 * 10 ** 8 + offset if problem else 1, "batches": 1}
    status = {"counts": counts, "limits": limits, "storage_bytes": 1, "page_count": 1, "page_limit": 100,
              "exhausted": []}
    network_worker.capacity_health(SimpleNamespace(status=lambda: status), store, NOW.timestamp() + offset)
    tick(store, offset)


@pytest.mark.parametrize("kind,report", [
    ("health", report_health), ("collection", report_collection),
    ("network_collection", report_network_source), ("network_collection", report_network_capacity)])
def test_lasting_problem_is_repeated_daily_until_it_ends(store, monkeypatch, kind, report):
    start = NOW.timestamp()

    def notices(offset, problem):
        report(store, monkeypatch, offset, problem)
        return [item["payload"] for item in inbox(store, kind)]

    for offset, expected in ((0, 1), (30, 1), (3600, 1), (DAY - 1, 1), (DAY, 2), (DAY + 30, 2),
                             (2 * DAY - 1, 2), (2 * DAY, 3), (2 * DAY + 30, 3)):
        assert len(notices(offset, True)) == expected, offset
    assert all(payload["active"] and payload["since"] == start for payload in notices(2 * DAY + 60, True))
    recovery, *earlier = notices(2 * DAY + 90, False)
    assert len(earlier) == 3 and recovery["active"] is False and recovery["since"] == start
    assert len(notices(3 * DAY + 90, False)) == 4 and len(notices(5 * DAY, False)) == 4
    # The next problem is reported at once and has its own beginning.
    fresh, *earlier = notices(5 * DAY + 400, True)
    assert len(earlier) == 4 and fresh["active"] and fresh["since"] == start + 5 * DAY + 400


def test_change_during_a_problem_keeps_the_cooldown_and_the_beginning(store):
    tick(store, health=[STALE])
    for offset, expected in ((60, 1), (3599, 1), (3600, 2), (DAY, 2), (DAY + 3599, 2), (DAY + 3600, 3)):
        tick(store, offset, health=[UNREADABLE])
        assert len(inbox(store, "health")) == expected, offset
    assert {item["payload"]["since"] for item in inbox(store, "health")} == {NOW.timestamp()}
    check, = store.list_notifications()["health"]
    assert check == {**UNREADABLE, "since": NOW.timestamp(), "waiting_since": None}
    tick(store, DAY + 3601, health=[GOOD])
    check, = store.list_notifications()["health"]
    assert check == {**GOOD, "since": None, "waiting_since": None}


def test_reminder_is_not_duplicated_by_a_restart_or_a_second_worker(store):
    tick(store, health=[STALE])
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(lambda _: tick(TelemetryStore(store.path), DAY, health=[STALE]), range(2)))
    assert len(inbox(store, "health")) == 2
    tick(TelemetryStore(store.path), DAY + 1, health=[STALE])
    assert len(inbox(store, "health")) == 2


@pytest.mark.parametrize("later", [STALE, UNREADABLE], ids=["reminder", "change"])
def test_clock_that_was_days_ahead_once_does_not_silence_a_problem(store, later):
    for offset, check, expected in ((0, STALE, 1), (6 * DAY, STALE, 2), (DAY, later, 3), (DAY + 30, later, 3),
                                    (2 * DAY - 1, later, 3), (2 * DAY, later, 4)):
        tick(store, offset, health=[check])
        assert len(inbox(store, "health")) == expected, offset


def test_notice_queued_with_a_clock_days_ahead_is_not_held_back(store):
    # The network worker only queues. The clock may be right again before the next delivery.
    with store._connection(write=True) as db:
        notifications.enqueue(db, "network-incident:1", "network_incident", {"title": "queued"},
                              NOW.timestamp() + 6 * DAY)
    tick(store)
    assert len(inbox(store, "network_incident")) == 1


def test_time_slightly_before_the_last_notice_repeats_nothing(store):
    # The network worker may read the clock just before the other worker delivers.
    tick(store, 10, health=[STALE])
    for check in (STALE, UNREADABLE):
        tick(store, 5, health=[check])
        assert len(inbox(store, "health")) == 1
    tick(store, 10 + HOUR - 1, health=[UNREADABLE])
    assert len(inbox(store, "health")) == 1
    tick(store, 10 + HOUR, health=[UNREADABLE])
    assert len(inbox(store, "health")) == 2


def test_failed_reminder_is_retried_and_delivered_once(store):
    def broken(db, row, now):
        raise RuntimeError("synthetic")

    tick(store, health=[STALE])
    tick(store, DAY, health=[STALE], deliver=broken)
    tick(store, DAY + 29, health=[STALE])
    assert len(inbox(store, "health")) == 1
    tick(store, DAY + 30, health=[STALE])
    tick(store, DAY + 60, health=[STALE])
    assert len(inbox(store, "health")) == 2
    with store._connection() as db:
        revision, = db.execute("SELECT revision FROM notification_outbox WHERE topic='health:backup-1'").fetchone()
    assert revision == 2, "a reminder that waits for its retry is not queued again"


def previous_enqueue(db, topic, kind, payload, now, *, priority=0, object_id=None, cooldown=3600):
    """The release before the reminders, unchanged: it may have run before this one or run after a rollback."""
    encoded = notifications._json(payload)
    old = db.execute("SELECT * FROM notification_outbox WHERE topic=?", (topic,)).fetchone()
    if old and old["payload_json"] == encoded and old["state"] != "cancelled":
        return False
    due, attempts = now, 0
    if old:
        if old["state"] == "pending":
            due, attempts = old["due_at"], old["attempts"]
        elif old["last_delivered_at"] is not None:
            due = max(now, old["last_delivered_at"] + cooldown)
        if priority > old["priority"] or cooldown == 0:
            due = now
    db.execute("""INSERT INTO notification_outbox
        (topic,kind,object_id,priority,payload_json,revision,state,due_at,attempts,updated_at)
        VALUES(?,?,?,?,?,?,'pending',?,?,?) ON CONFLICT(topic) DO UPDATE SET
        priority=excluded.priority,payload_json=excluded.payload_json,revision=excluded.revision,
        state='pending',due_at=excluded.due_at,attempts=excluded.attempts,updated_at=excluded.updated_at""",
        (topic, kind, object_id, priority, encoded, old["revision"] + 1 if old else 1, due, attempts, now))
    return True


def previous_condition(db, topic, kind, problem, payload, now):
    previous = notifications._get(db, "condition:" + topic, False)
    if problem or previous:
        previous_enqueue(db, topic, kind, {**payload, "active": problem}, now,
                         priority=2 if problem else 0, cooldown=3600 if problem else 0)
    notifications._set(db, "condition:" + topic, problem)


@pytest.fixture
def previous_release(monkeypatch):
    def run(store, offset, status):
        health = [{"key": "backup-1", "status": status, "title": status}]
        with monkeypatch.context() as old:
            old.setattr(notifications, "enqueue", previous_enqueue)
            old.setattr(notifications, "_condition", lambda *args, **_added: previous_condition(*args))
            tick(store, offset, health=health)
        with store._connection(write=True) as db:
            notifications._set(db, "health", health)
    return run


def test_problem_stored_by_the_previous_release_is_continued(store, previous_release):
    for offset, status in ((0, "stale"), (100, "ok"), (200, "stale"), (4000, "unknown"), (3 * DAY, "unknown")):
        previous_release(store, offset, status)
    assert len(inbox(store, "health")) == 4, "the previous release repeats nothing"
    tick(store, 3 * DAY + 60, health=[STALE])
    tick(store, 3 * DAY + 90, health=[STALE])
    notices = inbox(store, "health")
    assert len(notices) == 5
    assert notices[0]["payload"]["since"] == NOW.timestamp() + 200, "since the last recovery, not since the upgrade"
    tick(store, 4 * DAY + 60, health=[STALE])
    tick(store, 4 * DAY + 90, health=[GOOD])
    notices = inbox(store, "health")
    assert len(notices) == 7
    assert [item["payload"]["since"] for item in notices[:2]] == [NOW.timestamp() + 200] * 2


def test_previous_release_can_use_a_database_written_by_this_one(store, previous_release):
    offsite = {"key": "offsite", "status": "stale", "title": "offsite", "newest": None}
    tick(store, health=[STALE, offsite])
    tick(store, 60, health=[STALE, {**offsite, "status": "unknown"}])
    assert store.list_notifications()["pending"] == 1
    # Rolled back: the pending notice still arrives, the known problem goes on and ends once.
    previous_release(store, 3600, "stale")
    previous_release(store, 3630, "stale")
    snapshot = store.list_notifications(kind="health")
    assert (snapshot["pending"], snapshot["total"]) == (0, 4)
    previous_release(store, 3660, "ok")
    previous_release(store, 3690, "ok")
    assert store.list_notifications(kind="health")["total"] == 5
    previous_release(store, 3720, "stale")
    # Upgraded again: both problems continue with their own beginnings.
    tick(store, 2 * DAY, health=[STALE, offsite])
    notices = {item["payload"]["key"]: item["payload"] for item in reversed(inbox(store, "health"))}
    assert notices["backup-1"]["since"] == NOW.timestamp() + 3720
    assert notices["offsite"]["since"] == NOW.timestamp()


def test_waiting_time_from_before_a_rollback_is_not_continued(store, previous_release):
    assert look(store, 0, 9 * GIB) == []
    previous_release(store, 60, "ok")
    assert look(store, DAY, 9 * GIB) == [], "only two dips, a day apart"
    assert look(store, DAY + 6 * HOUR, 9 * GIB) == [(LOW, DAY)]


def test_api_reads_require_operator_and_mark_read_requires_csrf(client):
    assert client.get("/api/notifications").status_code == 401
    assert client.get("/api/notifications", headers={"Authorization": "Bearer " + TOKEN_A}).status_code == 401
    auth = ("operator", PASSWORD)
    store = client.app.state.store
    store.run_notifications([], now=NOW.timestamp())
    item, = store.list_notifications()["items"]
    assert client.post("/api/notifications/read", auth=auth, json={"ids": [item["id"]]}).status_code == 403
    csrf = client.get("/api/controls", auth=auth).json()["csrf_token"]
    headers = {"X-RiskOps-CSRF": csrf}
    assert client.post("/api/notifications/read", auth=auth, headers=headers, json={"ids": [True]}).status_code == 422
    assert client.post("/api/notifications/read", auth=auth, headers={**headers, "Origin": "https://other.invalid"},
                       json={"ids": [item["id"]]}).status_code == 403
    response = client.post("/api/notifications/read", auth=auth, headers=headers, json={"ids": [item["id"]]})
    assert response.json() == {"changed": 1}
    snapshot = client.get("/api/notifications?unread=true", auth=auth).json()
    assert snapshot["items"] == [] and snapshot["backup_monitor_configured"] is False
    assert client.get("/api/notifications?kind=unknown", auth=auth).status_code == 422
    assert client.get("/api/notifications?page=0", auth=auth).status_code == 422


def arrive(store, *kinds):
    """Notices that stand in the inbox, one of each kind. Returns their numbers."""
    with store._connection(write=True) as db:
        return [db.execute("INSERT INTO notification_inbox(topic,revision,kind,payload_json,delivered_at) VALUES(?,1,?,?,?)",
                           (f"{kind}-{time.monotonic_ns()}", kind, '{"title":"made up"}', NOW.timestamp())).lastrowid for kind in kinds]


def test_unread_scans_are_counted_on_their_own(store):
    def unread():
        return {name: count for name, count in store.unread_notifications().items() if name != "late"}

    assert unread() == {"others": 0, "scans": 0}
    numbers = arrive(store, "network_scan", "access", "network_scan", "health", "network_scan")
    assert unread() == {"others": 2, "scans": 3}
    store.read_notifications([numbers[0], numbers[1]])
    assert unread() == {"others": 1, "scans": 2}
    found = {kind: store.list_notifications(kind=kind, limit=1) for kind in (None, "network_scan", "not_scans", "access")}
    assert {kind: page["unread_of_kind"] for kind, page in found.items()} == {None: 3, "network_scan": 2, "not_scans": 1, "access": 0}
    assert {(page["unread"], page["unread_scans"], page["newest"]) for page in found.values()} == {(3, 2, numbers[-1])}


@pytest.mark.parametrize("kind,left", [(None, []), ("network_scan", ["access", "health"]), ("not_scans", ["network_scan", "network_scan"]), ("access", ["network_scan", "network_scan", "health"])])
def test_all_of_a_kind_can_be_marked_as_read_but_nothing_that_came_later(store, kind, left):
    arrive(store, "network_scan", "access", "network_scan", "health")
    newest = store.list_notifications(kind=kind, page=1, limit=1)["newest"]
    later = arrive(store, "network_scan", "access")
    assert store.read_all_notifications(newest, kind) == {"changed": 4 - len(left)}
    unread = store.list_notifications(unread=True)["items"]
    assert [item["kind"] for item in reversed(unread)] == [*left, "network_scan", "access"] and [item["id"] for item in unread[:2]] == later[::-1]
    assert store.read_all_notifications(newest, kind) == {"changed": 0}


@pytest.mark.parametrize("arguments", [(0,), (True,), ("1",), (1.0,), (1, "unknown")])
def test_marking_all_as_read_wants_a_number_and_a_kind_that_exists(store, arguments):
    with pytest.raises(ValueError):
        store.read_all_notifications(*arguments)


def test_the_unread_number_and_marking_all_as_read_need_the_operator(client):
    auth, store = ("operator", PASSWORD), client.app.state.store
    arrive(store, "network_scan", "access")
    for headers in {}, {"Authorization": "Bearer " + TOKEN_A}:
        assert client.get("/api/notifications/unread", headers=headers).status_code == 401
        assert client.post("/api/notifications/read-all", headers=headers, json={"upto": 9}).status_code == 401
    before = client.get("/api/notifications/unread", auth=auth).json()
    assert before["scans"] == 1 and before["others"] >= 1 and set(before) == {"others", "scans", "late"}
    newest = client.get("/api/notifications", auth=auth).json()["newest"]
    assert client.post("/api/notifications/read-all", auth=auth, json={"upto": newest}).status_code == 403
    headers = {"X-RiskOps-CSRF": client.get("/api/controls", auth=auth).json()["csrf_token"]}
    for wrong in {}, {"upto": 0}, {"upto": True}, {"upto": 2**63}, {"upto": newest, "kind": "unknown"}, {"upto": newest, "ids": [1]}, []:
        assert client.post("/api/notifications/read-all", auth=auth, headers=headers, json=wrong).status_code == 422
    assert client.post("/api/notifications/read-all", auth=auth, headers=headers, json={"upto": newest, "kind": "network_scan"}).json() == {"changed": 1}
    assert client.get("/api/notifications/unread", auth=auth).json() == {**before, "scans": 0}
    assert client.post("/api/notifications/read-all", auth=auth, headers=headers, json={"upto": newest}).json()["changed"] == before["others"]


def test_the_unread_number_does_not_read_what_has_been_read(store):
    with store._connection() as db:
        plan = " ".join(row[3] for row in db.execute("EXPLAIN QUERY PLAN SELECT kind='network_scan',count(*) FROM notification_inbox WHERE read_at IS NULL GROUP BY 1"))
    assert "notification_unread" in plan


def test_worker_runs_without_browser_and_stops(store):
    config = SimpleNamespace(sources=[], notification_backup_directories=(), heartbeat_timeout_seconds=300)
    worker = NotificationWorker(store, config, interval=.02)
    worker.start()
    try:
        deadline = time.monotonic() + 5
        while not store.list_notifications()["last_run"] and time.monotonic() < deadline:
            time.sleep(.01)
        assert store.list_notifications()["last_run"]
    finally:
        worker.close()
    assert not worker.thread.is_alive()


def test_config_rejects_relative_backup_paths(config):
    with pytest.raises(ValidationError):
        type(config).model_validate({**config.model_dump(), "notification_backup_directories": ["relative"]})


def test_console_renders_untrusted_text_read_action_and_keeps_data_on_error():
    run_dashboard(r"""
const state={items:[{id:7,kind:'incident',read_at:null,delivered_at:100,payload:{title:'<img src=x onerror=attack()>',incident_id:'inc',priority:'P1',score:62,src_ip:'192.0.2.7',source_ids:['source-a'],evidence_count:5}}],page:1,total_pages:1,total:1,unread:1,pending:0,retrying:0,enabled:true,health:[],last_run:Date.now()/1000};
renderNotifications(state);
assert.equal($('notification-rows').children[0].children[2].children[0].tag,'strong');
assert.equal($('notification-rows').children[0].children[2].children[0].textContent,state.items[0].payload.title);
controlsData={csrf_token:'test-csrf'};
route=(path,options)=>{if(options.method==='POST'){assert.equal(path,'/api/notifications/read');assert.equal(options.headers['X-RiskOps-CSRF'],'test-csrf');assert.deepEqual(JSON.parse(options.body),{ids:[7]});return response({changed:1});}return response({...state,items:[{...state.items[0],read_at:200}],unread:0});};
await readNotifications([7],$('notification-read-page'));
assert.equal($('notification-rows').children[0].children[3].textContent,'已读');
assert.equal($('notification-read-page').disabled,true);
route=()=>{throw new Error('offline');};await loadNotifications();
assert.equal($('notification-rows').children.length,1);
assert.match($('notification-status').textContent,/已保留/);
assert(calls.every(x=>!x.path.includes('/api/incidents/triage')));
""")


NOTIFICATION_PAGE = r"""
const page={items:[],page:1,total_pages:1,total:0,unread:0,pending:0,retrying:0,enabled:true,health:[],last_run:Date.now()/1000};
const since=1789905600,newest=1789800000,at=seconds=>when(seconds*1000);
const describe=(kind,payload)=>{
 renderNotifications({...page,items:[{id:1,kind,read_at:null,delivered_at:since,payload}]});
 const [title,description]=$('notification-rows').children[0].children[2].children;
 assert.equal(title.textContent,payload.title);assert.equal(description.children.length,0);
 return description.textContent;
};
const problems=health=>{renderNotifications({...page,health});return $('notification-problems').children;};
"""


def test_console_explains_every_health_state():
    run_dashboard(NOTIFICATION_PAGE + r"""
const directory='/backup/main',task='请核对 secagent-riskops-offsite-status 定时任务';
const local='检查本机备份目录 /backup/main',packages='检查本机保存的加密恢复包',offsite='检查备份节点已确认取走的加密恢复包';
const disk='监测数据库所在磁盘；可用空间低于 1 GiB，或低于 10% 并持续 6 小时时提醒';
const room='检查磁盘能否容纳下一份加密恢复包（最近一份的原始数据与成品大小之和，另加 1.2 GiB）；不足并持续 6 小时时提醒';
const record='：检查记录无法读取、内容无效或超过 3 小时未更新，'+task;
const lasting=` · 持续自 ${at(since)}。`,ended=` · 异常始于 ${at(since)}。`;
for(const [payload,problem,recovered] of [
 [{key:'capacity',status:'low'},disk,disk],
 [{key:'capacity',status:'unknown'},disk,disk],
 [{key:'package-room',status:'low'},room,room],
 [{key:'backup-1',status:'stale',directory,newest},`${local}：最近一份完整备份生成于 ${at(newest)}`,`${local}：最近一份完整备份生成于 ${at(newest)}`],
 [{key:'backup-1',status:'stale',directory,newest:null},`${local}：没有找到完整备份`],
 [{key:'backup-1',status:'unknown',directory},`${local}：目录或备份清单无法读取`],
 [{key:'recovery-package',status:'stale',newest},`${packages}：最近一份完整的恢复包生成于 ${at(newest)}`,`${packages}：最近一份完整的恢复包生成于 ${at(newest)}`],
 [{key:'recovery-package',status:'stale',newest:null},`${packages}：没有找到完整的恢复包`],
 [{key:'recovery-package',status:'unknown'},packages+record],
 [{key:'offsite',status:'stale',newest},`${offsite}：最近一份已确认的恢复包生成于 ${at(newest)}`,`${offsite}：最近一份已确认的恢复包生成于 ${at(newest)}`],
 [{key:'offsite',status:'stale',newest:null},`${offsite}：没有找到已确认的恢复包`],
 [{key:'offsite',status:'unknown'},offsite+record],
 [{key:'joint-cases',status:'late'},'联合案件的后台核对；超过 12 小时没有完成一轮时提醒','联合案件的后台核对；超过 12 小时没有完成一轮时提醒'],
 [{key:'joint-room',status:'low'},'联合案件簿的文件大小；用到上限的 80% 时提醒','联合案件簿的文件大小；用到上限的 80% 时提醒'],
]){
 assert.equal(describe('health',{...payload,title:'标题',since,active:true}),problem+lasting);
 const [line]=problems([{...payload,title:'标题',since}]);assert.equal(line.textContent,'标题 · '+problem+lasting);
 if(recovered)assert.equal(describe('health',{...payload,status:'ok',title:'标题',since,active:false}),recovered+ended);
}
// Notices kept from earlier releases have neither a beginning nor the new details.
assert.equal(describe('health',{key:'backup-1',status:'stale',title:'旧通知',active:true}),'检查本机备份目录 backup-1。');
assert.equal(describe('health',{key:'capacity',status:'low',title:'旧通知',active:true}),disk+'。');
""")


def test_console_shows_since_when_a_collection_problem_lasts():
    run_dashboard(NOTIFICATION_PAGE + r"""
const lasting=` · 持续自 ${at(since)}`,ended=` · 异常始于 ${at(since)}`,rest='。采集问题不代表发现攻击。';
const show=(kind,payload)=>describe(kind,{title:'标题',source_id:'source-a',since,active:true,...payload});
assert.equal(show('collection',{conditions:['source_error','offline']}),'source-a · 来源读取失败、采集心跳超时'+lasting);
assert.equal(show('collection',{conditions:[],active:false}),'source-a · 采集正常'+ended);
assert.equal(show('collection',{conditions:['offline'],since:undefined}),'source-a · 采集心跳超时');
assert.equal(show('collection',{conditions:['no_recent_records']}),'source-a · 超过 6 小时没有新的登录日志（请核对服务器的日志服务和时钟）'+lasting);
assert.equal(show('network_collection',{conditions:['no_recent_records']}),'source-a · 超过 6 小时没有新的防火墙日志（请核对服务器的日志规则和日志服务）'+lasting+rest);
const quiet='超过 6 小时没有新的防火墙日志（请核对服务器的日志规则和日志服务）',lost='采集心跳过期，原因：连接不到服务器（ssh_unreachable）';
assert.equal(show('network_collection',{conditions:['no_recent_records','stale'],reason:'ssh_unreachable'}),`source-a · ${quiet}；${lost}`+lasting+rest,'the reason belongs to the lost connection');
assert.equal(show('network_collection',{conditions:['catching_up']}),'source-a · 尚有待采集日志'+lasting+rest);
assert.equal(show('network_collection',{conditions:[],active:false}),'source-a · 当前采集状态已恢复'+ended+rest);
const full={conditions:['capacity_events'],source_id:undefined};
assert.equal(show('network_collection',{...full,step:80}),'覆盖限制：capacity_events，曾达 80%'+lasting+rest);
assert.equal(show('network_collection',{...full,step:100}),'覆盖限制：capacity_events，曾达 100%'+lasting+rest);
assert.equal(show('network_collection',{...full,conditions:[],step:0,active:false}),'当前采集状态已恢复'+ended+rest);
assert.equal(show('network_collection',full),'覆盖限制：capacity_events'+lasting+rest,'notices of earlier releases have no step');
""")


def test_console_names_current_problems_and_escapes_them():
    run_dashboard(NOTIFICATION_PAGE + r"""
const hostile='<img src=x onerror=attack()>';
const lines=problems([
 {key:'capacity',status:'ok',title:'磁盘空间已恢复',since:null},
 {key:'backup-1',status:'stale',title:hostile,directory:hostile,newest,since},
 {key:'offsite',status:'unknown',title:'无法核实异地副本',since}]);
assert.equal(lines.length,2);assert(lines.every(line=>line.tag==='li'&&line.children.length===0));
assert.equal(lines[0].textContent.split(hostile).length,3);assert.match(lines[1].textContent,/^无法核实异地副本 · /);
assert.match($('notification-summary').textContent,/运行异常 2$/);assert.match($('notification-worker').textContent,/ · 已安装异地副本监测$/);
assert.equal(describe('health',{key:hostile,status:'stale',title:hostile,active:true}),`检查本机备份目录 ${hostile}。`);
assert.equal(describe('network_collection',{source_id:hostile,conditions:[hostile],title:hostile}),`${hostile} · 覆盖限制：${hostile}。采集问题不代表发现攻击。`);
// A dip that has not lasted long enough yet is not named as a problem either.
assert.equal(problems([{key:'capacity',status:'low',title:'磁盘可用空间不足',since:null,waiting_since:since}]).length,0);
assert.match($('notification-summary').textContent,/运行异常 0$/);assert.match($('notification-worker').textContent,/ · 异地副本监测尚未安装$/);
""")


def test_briefing_resumes_keyset_pages_and_excludes_late_arrivals(store, monkeypatch):
    when = (NOW - timedelta(days=1)).isoformat()
    for source in ("source-a", "source-b", "source-c"):
        for batch in range(2):
            rows = [{"event_id": str(batch * 500 + index), "timestamp": when,
                     "identifier": "cron", "message": "scheduled synthetic job"}
                    for index in range(500 if batch == 0 else 1)]
            store.ingest(source, source, str(batch), rows)
    assert notifications.advance_briefing(store, NOW.timestamp()) is True
    assert store.list_notifications()["briefing_in_progress"] == (NOW - timedelta(days=1)).date().isoformat()
    monkeypatch.setattr(module, "_now", lambda: NOW + timedelta(seconds=1))
    store.ingest("source-a", "source-a", "late", [{"event_id": "late", "timestamp": when,
        "identifier": "cron", "message": "late synthetic job"}])
    restarted = TelemetryStore(store.path)
    assert notifications.advance_briefing(restarted, NOW.timestamp() + 1) is False
    tick(restarted, 1)
    brief, = inbox(restarted, "briefing")
    assert brief["payload"]["log_count"] == 1503
    assert brief["payload"]["data_as_of"] == NOW.timestamp()
    assert restarted.list_notifications()["briefing_in_progress"] is None


def test_failed_historical_query_does_not_block_urgent_delivery(store, monkeypatch):
    import sqlite3
    activity(store)

    def slow(*args):
        raise sqlite3.OperationalError("interrupted")

    monkeypatch.setattr(notifications, "advance_briefing", slow)
    tick(store)
    assert len(inbox(store)) == 1
    assert store.list_notifications()["briefing_error"] == "简报汇总暂时失败，将自动重试"


def test_multiple_workers_checkpoint_briefing_once(store):
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(lambda _: notifications.advance_briefing(store, NOW.timestamp()), range(2)))
    tick(store)
    brief, = inbox(store, "briefing")
    assert brief["payload"]["log_count"] == 0


def test_the_tab_says_what_is_unread():
    run_dashboard(r"""
const badge=$('notification-badge'),shown=()=>[document.title,badge.hidden,badge.textContent,badge.title,badge.dataset.scans];
renderUnread({others:0,scans:0});assert.deepEqual(shown().slice(0,4),['',true,'','']);
renderUnread({others:3,scans:12});assert.deepEqual(shown(),['(3) ',false,'3','3 条未读通知，12 条未读的扫描通知','false']);
renderUnread({others:0,scans:12});assert.deepEqual(shown(),['(扫描 12) ',false,'12','12 条未读的扫描通知','true']);
renderUnread({others:100,scans:0});assert.deepEqual(shown(),['(99+) ',false,'99+','100 条未读通知','false']);
renderUnread({others:undefined,scans:NaN});assert.equal(document.title,'(99+) ');   // an older answer without these numbers
renderUnread({others:0,scans:2,late:true});assert.deepEqual(shown(),['(?) ',false,'?','2 条未读的扫描通知，通知任务超过 10 分钟没有运行，新情况可能还没有变成通知，请检查服务','false']);
renderUnread({others:0,scans:0,late:false});assert.equal(document.title,'');
""")


def test_the_tab_asks_every_minute_and_never_leaves_an_old_number_standing():
    run_dashboard(r"""
let now=1000,answer={others:1,scans:0};Date.now=()=>now;
route=path=>{assert.equal(path,'/api/notifications/unread');if(!answer)throw new Error('offline');return response(answer);};
await pollUnread();assert.equal(document.title,'(1) ');assert.equal(timers.at(-1).ms,60000);
answer=null;now+=299000;await timers.at(-1).fn();assert.equal(document.title,'(1) ');
now+=60000;await timers.at(-1).fn();assert.equal(document.title,'(?) ');assert.match($('notification-badge').title,/没有取到/);
answer={others:0,scans:0};await timers.at(-1).fn();assert.equal(document.title,'');assert.equal(timers.at(-1).ms,60000);assert.equal(calls.length,4);
""")


def test_all_can_be_marked_as_read_up_to_what_the_list_has_shown():
    run_dashboard(NOTIFICATION_PAGE + r"""
const button=$('notification-read-all');controlsData={csrf_token:'test-csrf'};
renderNotifications(page);assert.equal(button.disabled,true);assert.equal(button.textContent,'全部标为已读');
renderNotifications({...page,unread:5,unread_scans:4,unread_of_kind:5,newest:77});
assert.equal(button.disabled,false);assert.equal(button.textContent,'全部标为已读（5）');assert.equal(document.title,'(1) ');
assert.match($('notification-summary').textContent,/^未读 5（其中扫描 4） /);
$('notification-kind').value='network_scan';
renderNotifications({...page,unread:5,unread_scans:4,unread_of_kind:4,newest:77});assert.equal(button.textContent,'此类全部标为已读（4）');
let fail=true;
route=(path,options)=>{
 if(options.method!=='POST')return response({...page,unread:1,unread_scans:0,unread_of_kind:0,newest:78});
 assert.equal(path,'/api/notifications/read-all');assert.deepEqual(JSON.parse(options.body),{upto:77,kind:'network_scan'});
 if(fail)throw new Error('offline');return response({changed:4});};
await readAllNotifications();assert.match($('notification-status').textContent,/核对已读状态/);assert.equal(button.disabled,false);
fail=false;await readAllNotifications();assert.equal(button.disabled,true);assert.equal(button.textContent,'此类全部标为已读');assert.equal(document.title,'(1) ');
""")


def test_the_page_asks_by_itself_and_the_button_is_connected():
    run_dashboard(r"""
route=()=>response({state:'warming'});await refresh();await refresh();
assert.equal(timers.filter(timer=>timer.fn===pollUnread).length,1);
assert.equal($('notification-read-all').listeners.click,readAllNotifications);
""")


def test_a_request_without_an_answer_ends_and_the_tab_goes_on_asking():
    run_dashboard(r"""
let now=1e12;Date.now=()=>now;unreadAt=now;
route=(path,{signal})=>new Promise((_,fail)=>signal.addEventListener('abort',()=>fail(new Error('too late'))));
const waiting=pollUnread();assert.equal(timers.at(-1).ms,55000);now+=400000;timers.at(-1).fn();await waiting;
assert.equal(document.title,'(?) ');assert.equal(timers.at(-1).ms,60000);
""")


def test_only_the_kind_of_the_shown_list_is_marked():
    run_dashboard(NOTIFICATION_PAGE + r"""
controlsData={csrf_token:'test-csrf'};$('notification-kind').value='network_scan';
renderNotifications({...page,unread:5,unread_scans:4,unread_of_kind:4,newest:77});
$('notification-kind').value='';route=()=>{throw new Error('offline');};await loadNotifications(1);
route=(path,options)=>response(options.method==='POST'?{changed:4}:page);await readAllNotifications();
assert.equal(calls.filter(call=>call.options.method==='POST').map(call=>call.options.body).join('|'),'{"upto":77,"kind":"network_scan"}');
""")


def test_a_job_that_stands_still_is_no_peace(client):
    auth, store = ("operator", PASSWORD), client.app.state.store

    def late():
        answers = [client.get(path, auth=auth).json()["late"] for path in ("/api/notifications/unread", "/api/notifications")]
        assert answers[0] == answers[1]
        return answers[0]

    assert late() is False      # The job is switched off here, so nobody waits for it.
    client.app.state.config = client.app.state.config.model_copy(update={"notifications_enabled": True})
    assert late() is True       # It has never run.
    for ago, expected in (0, False), (590, False), (620, True), (-620, True):
        with store._connection(write=True) as db:
            notifications._set(db, "last_run", time.time() - ago)
        assert late() is expected, ago


def test_the_list_says_too_that_the_job_stands_still():
    run_dashboard(NOTIFICATION_PAGE + r"""
renderNotifications({...page,unread:0,unread_scans:0,unread_of_kind:0,newest:77,late:true});assert.equal(document.title,'(?) ');
renderNotifications({...page,unread:0,unread_scans:0,unread_of_kind:0,newest:77,late:false});assert.equal(document.title,'');
""")


def test_a_page_that_stayed_open_works_after_a_new_start_of_the_program():
    run_dashboard(r"""
let token='old',refused=0,reason='操作校验已过期，请刷新控制区域';
route=(path,options)=>{
 if(path==='/api/controls')return response({enabled:true,csrf_token:token,sources:[],blocks:[],source_checks:[],jobs:[]});
 if(options.headers['X-RiskOps-CSRF']===token&&token!=='other')return response({changed:1});
 refused++;return {ok:false,status:403,json:async()=>({detail:reason})};
};
await csrfPost('/api/notifications/read',{ids:[1]});token='new';
assert.equal((await csrfPost('/api/notifications/read',{ids:[2]})).changed,1);assert.equal(refused,1);
// Blocking an address is not repeated by itself, but the check is new for the next click.
token='third';await assert.rejects(controlPost('/api/controls/execute',{plan_id:'x'}),/操作校验已过期/);
assert.equal(refused,2);assert.equal(controlsData,null);assert.equal(calls.filter(call=>call.path==='/api/controls/execute').length,1);
await loadControls();assert.equal((await controlPost('/api/controls/execute',{plan_id:'x'})).changed,1);
// If it is refused for another reason, it ends after the second time.
token='other';reason='不允许跨站操作';refused=0;
await assert.rejects(csrfPost('/api/notifications/read',{ids:[3]}),/不允许跨站操作/);assert.equal(refused,2);
""")


def test_an_overview_without_an_answer_ends_and_the_page_goes_on_asking():
    run_dashboard(r"""
route=(path,{signal})=>{assert.equal(path,'/api/console/bootstrap');return new Promise((_,fail)=>signal.addEventListener('abort',()=>fail(signal.reason)));};
scheduleBootstrap();const waiting=timers.at(-1).fn();assert.equal(timers.at(-1).ms,55000);timers.at(-1).fn();await waiting;
assert.match($('console-sync').textContent,/同步暂不可用/);assert.equal(timers.at(-1).ms,15000);assert.equal(bootstrapPromise,null);
""")


def test_two_clicks_after_a_new_start_are_both_done():
    """Each asks for the new check, and the later question overtakes the earlier one."""
    run_dashboard(r"""
const waiting=[];let done=0;controlsData={csrf_token:'old'};
route=(path,options)=>{
 if(path==='/api/controls')return new Promise(resolve=>waiting.push(()=>resolve(response({enabled:false,csrf_token:'new',sources:[],blocks:[],source_checks:[],jobs:[]}))));
 if(options.headers['X-RiskOps-CSRF']==='new'){done++;return response({changed:1});}
 return {ok:false,status:403,json:async()=>({detail:'操作校验已过期，请刷新控制区域'})};
};
const clicks=[csrfPost('/api/notifications/read',{ids:[1]}),csrfPost('/api/notifications/read',{ids:[2]})];
while(waiting.length<2)await Promise.resolve();
for(const answer of waiting.splice(0))answer();                // The earlier question is answered first, but the later one counts.
await Promise.all(clicks);assert.equal(done,2);
""")


def test_every_question_of_a_view_ends_without_an_answer():
    """Otherwise 刷新数据 stays grey, and nothing asks again. Half an answer counts as none."""
    run_dashboard(r"""
const limits=[],stopped=()=>{limits.at(-1).aborted=true;throw Object.assign(new Error('The user aborted a request.'),{name:'AbortError'});};
globalThis.AbortSignal=Object.assign(function(){},{timeout:ms=>{limits.push({ms,aborted:false});return limits.at(-1);},any:parts=>({parts})});
controlsData={csrf_token:'test-csrf'};const own=new AbortController();
const asks={get:()=>get('/api/events?page=1',own.signal),joint:()=>jointGet('/api/joint/cases',own.signal),http:()=>httpIncidentGet('/api/http/incidents',own.signal,true),logs:()=>getNetworkLogs('x=1',own.signal)};
route=stopped;
for(const [name,ask] of Object.entries(asks)){await assert.rejects(ask(),/^Error: 中控没有回答。$/,name);assert.equal(calls.at(-1).options.signal.parts[1],own.signal,name);}
await assert.rejects(csrfPost('/api/notifications/read',{ids:[1]}),/^Error: 中控没有回答，不知道是否已经执行。$/);
assert.equal(limits.map(limit=>limit.ms).join(),'120000,120000,120000,120000,120000');
route=()=>({ok:true,status:200,json:async()=>stopped()});
for(const name of ['get','joint'])await assert.rejects(asks[name](),/^Error: 中控没有回答。$/,name);
own.abort(new Error('another filter'));route=()=>{throw new Error('The user aborted a request.');};
for(const [name,ask] of Object.entries(asks))await assert.rejects(ask(),/^Error: another filter$/,name);
route=()=>{throw new TypeError('Failed to fetch');};await assert.rejects(get('/api/summary'),TypeError);
""")
