"""Durable console notifications. No external transport or incident mutation.

Producers coalesce by topic; the local inbox and outbox acknowledgement commit
together. A failed attempt is retried, including after a service restart.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import errno
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import threading
import time

from . import scoring

SCHEMA = """
CREATE TABLE IF NOT EXISTS notification_outbox (
    topic TEXT PRIMARY KEY, kind TEXT NOT NULL, object_id TEXT,
    priority INTEGER NOT NULL, payload_json TEXT NOT NULL,
    revision INTEGER NOT NULL, state TEXT NOT NULL,
    due_at REAL NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
    last_error TEXT, last_delivered_at REAL, updated_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS notification_due ON notification_outbox(state,due_at);
CREATE TABLE IF NOT EXISTS notification_inbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT, topic TEXT NOT NULL,
    revision INTEGER NOT NULL, kind TEXT NOT NULL, payload_json TEXT NOT NULL,
    delivered_at REAL NOT NULL, read_at REAL,
    UNIQUE(topic,revision)
);
CREATE INDEX IF NOT EXISTS notification_unread ON notification_inbox(id DESC) WHERE read_at IS NULL;
CREATE TABLE IF NOT EXISTS notification_meta (name TEXT PRIMARY KEY,value TEXT NOT NULL);
"""
COOLDOWN_SECONDS = 3600
REMINDER_SECONDS = 86400
SMALL_FILE_BYTES = 16 * 1024
OFFSITE_STATUS = Path("/var/lib/secagent-riskops-status/recovery.json")
OFFSITE_FIELDS = {"format", "checked_at", "newest_package_at", "newest_captured_bytes", "newest_stored_bytes",
                  "newest_confirmed_at", "packages", "unreadable"}
SPACE_WAIT_SECONDS = 6 * 3600  # The nightly jobs need a lot of space for a while and give it back.
JOINT_WAIT_SECONDS = 12 * 3600  # The nightly jobs stop the joint cases while they run.
NETWORK_WAIT_SECONDS = 2 * 3600  # The first start after an update can have a lot to read.
VISITORS_WAIT_SECONDS = 3600
ONGOING_SECONDS = 6 * 3600  # An incident without a new line for so long does not go on.
RECORD_WAIT_SECONDS = 70 * 60  # The timer renews an old record two minutes after boot or on the next full hour.
QUIET_SECONDS = 6 * 3600  # The log of a server on the Internet hardly ever pauses for so long by itself.
CALM_SECONDS = 3600  # Silence says nothing until a server, and the hub that asks it, have worked for so long.
LATE_SECONDS = 600
PACKAGE_RESERVE_BYTES = int(1.2 * 1024 ** 3)
SCAN_LIMIT = 200
DELIVERY_LIMIT = 50


def _json(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _get(db, key, default=None):
    row = db.execute("SELECT value FROM notification_meta WHERE name=?", (key,)).fetchone()
    return json.loads(row[0]) if row else default


def _set(db, key, value):
    db.execute("INSERT INTO notification_meta VALUES(?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value",
               (key, _json(value)))


def enqueue(db, topic, kind, payload, now, *, priority=0, object_id=None, cooldown=COOLDOWN_SECONDS, repeat=None):
    encoded = _json(payload)
    old = db.execute("SELECT * FROM notification_outbox WHERE topic=?", (topic,)).fetchone()
    if old and old["payload_json"] == encoded and old["state"] != "cancelled":
        # A pending notice is still on its way; only a delivered one can be due again.
        # abs(): a delivery far ahead of now was dated by a wrong clock.
        if repeat is None or old["state"] != "delivered" or abs(now - old["last_delivered_at"]) < repeat:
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


def incident(db, incident_id, now):
    # ``back_at``: when lines from after its latest handling brought it back.
    row = db.execute("""SELECT i.incident_id,i.src_ip,i.last_seen,s.score,s.priority,s.reasons_json,d.evidence_count,i.last_ts,
        CASE WHEN t.actor='system' AND i.last_ts>(SELECT max(l.ts) FROM incident_triage_log l
            WHERE l.incident_id=i.incident_id AND l.to_state!='pending') THEN t.state_ts END AS back_at
        FROM incidents i JOIN incident_scores s USING(incident_id) JOIN incident_details d USING(incident_id)
        LEFT JOIN incident_triage t USING(incident_id)
        WHERE i.incident_id=? AND i.status!='merged' AND coalesce(t.state,'pending')='pending'
        AND s.version=? AND s.evidence_count=d.evidence_count AND s.surfaced=1""",
        (incident_id, scoring.VERSION)).fetchone()
    topic = "incident:" + incident_id
    if not row:
        db.execute("UPDATE notification_outbox SET state='cancelled' WHERE topic=? AND state='pending'", (topic,))
        return
    payload = {"title": "需要关注的 SSH 事件", **dict(row),
               "reasons": json.loads(row["reasons_json"]),
               "source_ids": [r[0] for r in db.execute(
                   "SELECT source_id FROM incident_sources WHERE incident_id=? ORDER BY source_id", (incident_id,))]}
    del payload["reasons_json"], payload["last_ts"], payload["back_at"]
    rank = {"P1": 3, "P2": 2, "P3": 1}[row["priority"]]
    old = db.execute("SELECT payload_json,priority,state,last_delivered_at FROM notification_outbox WHERE topic=?", (topic,)).fetchone()
    if old and old["last_delivered_at"] is not None and row["back_at"] is not None and row["back_at"] > old["last_delivered_at"]:
        payload.update(title="处理过的 SSH 事件又有新日志", back=True)       # Perhaps the block does not work.
    elif old and old["state"] in ("pending", "delivered"):
        before = json.loads(old["payload_json"])
        succeeded = [any("login succeeded" in reason for reason in some["reasons"]) for some in (before, payload)]
        worse = rank > old["priority"] or not set(payload["source_ids"]) <= set(before["source_ids"]) or succeeded == [False, True]
        if old["state"] == "pending":
            payload["title"] = payload["title"] if worse else before["title"]
        elif not worse:
            # It goes on and only its numbers change. The list shows them, and a reminder comes once a day. A delivery of
            # lines can have begun a moment before the notice went out, so its ``now`` can be the earlier one.
            if (payload["evidence_count"] == before["evidence_count"] or now - row["last_ts"] > ONGOING_SECONDS
                    or abs(now - old["last_delivered_at"]) < REMINDER_SECONDS):
                return
            payload["title"] = "SSH 事件仍在继续"
    enqueue(db, topic, "incident", payload, now, priority=rank, object_id=incident_id)


def last_payload(db, topic):
    """What the latest notice says, whether it has been delivered or not."""
    row = db.execute("SELECT payload_json FROM notification_outbox WHERE topic=?", (topic,)).fetchone()
    return json.loads(row["payload_json"]) if row else {}


def _since(db, topic, now):
    """When an active problem began. Releases before the reminders did not record it in the
    notice, so look for the first notice after the last recovery."""
    since = last_payload(db, topic).get("since")
    if since is not None:
        return since
    since = now
    for row in db.execute("""SELECT payload_json,delivered_at FROM notification_inbox
            WHERE topic=? ORDER BY revision DESC""", (topic,)):
        payload = json.loads(row["payload_json"])
        if not payload.get("active"):
            break
        since = payload.get("since", row["delivered_at"])
    return since


def _condition(db, topic, kind, problem, payload, now, *, seen=None, wait=0):
    """Report a change, repeat a lasting problem daily, and return when that problem began.

    A problem first ``seen`` less than ``wait`` seconds ago changes nothing yet. Nothing in
    ``payload`` may change while the problem lasts: every change is a new notice.
    """
    previous = _get(db, "condition:" + topic, False)
    seen = now if seen is None else seen
    since = _since(db, topic, now) if previous else seen
    if problem and now - seen < wait:
        return since if previous else None
    if problem or previous:
        enqueue(db, topic, kind, {**payload, "active": problem, "since": since}, now,
                priority=2 if problem else 0, cooldown=COOLDOWN_SECONDS if problem else 0, repeat=REMINDER_SECONDS)
    _set(db, "condition:" + topic, problem)
    return since if problem else None


def _looking_since(db, now):
    """When the present looks at the servers began. A pause of more than an hour is a standstill of this hub."""
    return now if abs(now - _get(db, "last_run", 0)) > CALM_SECONDS else _get(db, "looking_since", 0)


def is_quiet(db, topic, newest, codes, now):
    """Whether a server that answers has sent no new line for too long. Its log can end without any error.

    ``newest`` is the time of its last line, or of the first contact if there is none, and ``codes`` are its other
    problems. No line could come during one of those, or while this hub stood still, so silence only counts an hour
    after the end. Once reported, it lasts until there is a new line, whatever else fails meanwhile.
    """
    if now - newest <= QUIET_SECONDS:
        return False
    row = db.execute("SELECT payload_json,updated_at FROM notification_outbox WHERE topic=?", (topic,)).fetchone()
    before = json.loads(row["payload_json"]) if row else {}
    if before.get("active"):
        return "no_recent_records" in before.get("conditions", ())
    ends = _looking_since(db, now), row["updated_at"] if row else 0
    # abs(): another worker can be a moment ahead. An end far in the future was dated by a wrong clock.
    return not codes and all(abs(now - end) > CALM_SECONDS for end in ends)


def quiet_since(store, config, topics):
    """Since when servers have been silent, for the pages: they say what the notices of these topics say."""
    if not config.notifications_enabled:
        return {}
    with store._connection() as db:
        notices = {topic: last_payload(db, topic) for topic in topics}
    return {topic: notice["since"] for topic, notice in notices.items() if "no_recent_records" in notice.get("conditions", ())}


def _sources(db, sources, heartbeat_timeout, now):
    for source in sources:
        row = db.execute("SELECT last_seen,coalesce(last_event_at,first_seen) FROM sources WHERE source_id=?", (source,)).fetchone()
        last, newest = (datetime.fromisoformat(at.replace("Z", "+00:00")).timestamp() for at in row) if row else (None, None)
        codes = [r[0] for r in db.execute("""SELECT kind FROM collection_issues
            WHERE source_id=? AND ended_at IS NULL AND kind='source_error' ORDER BY kind""", (source,))]
        if last is None:
            codes.append("never_seen")
        elif now - last > heartbeat_timeout:
            codes.append("offline")
        behind = db.execute("""SELECT started_at FROM collection_issues
            WHERE source_id=? AND kind='catching_up' AND ended_at IS NULL LIMIT 1""", (source,)).fetchone()
        if behind and behind[0] and now - datetime.fromisoformat(behind[0].replace("Z", "+00:00")).timestamp() > heartbeat_timeout:
            codes.append("catching_up")
        topic = "source:" + source
        if row and is_quiet(db, topic, newest, codes, now):
            codes.insert(0, "no_recent_records")
        _condition(db, topic, "collection", bool(codes),
                   {"title": "采集异常" if codes else "采集已恢复", "source_id": source, "conditions": codes}, now,
                   seen=newest if codes == ["no_recent_records"] else None)
    cursor = _get(db, "gap_cursor", 0)
    rows = db.execute("""SELECT issue_id,source_id,kind,started_at,ended_at FROM collection_issues
        WHERE issue_id>? AND category='gap' AND kind!='coverage_start'
        ORDER BY issue_id LIMIT ?""", (cursor, SCAN_LIMIT)).fetchall()
    for row in rows:
        # Existing history stays in the collection timeline; avoid an upgrade storm.
        opened = db.execute("SELECT opened_at FROM collection_issues WHERE issue_id=?", (row["issue_id"],)).fetchone()[0]
        if datetime.fromisoformat(opened.replace("Z", "+00:00")).timestamp() >= now - 86400:
            enqueue(db, "gap:" + str(row["issue_id"]), "collection", {"title": "发现采集缺口", **dict(row)}, now, priority=2)
    if rows:
        _set(db, "gap_cursor", rows[-1]["issue_id"])


def _read_json(path):
    """Parse a small regular file. ValueError: it is something else. OSError: it could not be read."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as error:
        if error.errno != errno.ELOOP:
            raise
        raise ValueError("symbolic link") from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("not a regular file")
        raw = os.read(fd, SMALL_FILE_BYTES + 1)
    finally:
        os.close(fd)
    if len(raw) > SMALL_FILE_BYTES:
        raise ValueError("file too large")
    return json.loads(raw)


def _finished(snapshot):
    """A plain snapshot is published whole; an archive needs the manifest that is published after it."""
    try:
        info = snapshot.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_size == 0:
            return False
        if snapshot.suffix != ".zst":
            return True
        manifest = _read_json(snapshot.with_name(snapshot.name + ".manifest.json"))
    except (FileNotFoundError, ValueError, RecursionError):
        return False
    return (isinstance(manifest, dict) and manifest.get("format") == "riskops-local-sqlite-zstd-v1"
            and manifest.get("original_name") == snapshot.stem
            and type(manifest.get("size")) is int and manifest["size"] > 0
            and all(isinstance(manifest.get(name), str) and re.fullmatch("[0-9a-f]{64}", manifest[name])
                    for name in ("sha256", "archive_sha256")))


def _newest_backup(directory, now):
    """Time of the newest finished snapshot, or None. Only metadata and manifests are read.

    The daily job writes a plain snapshot, compresses it and removes it. Next to archives a
    plain file is therefore unfinished work or the remains of a failed run, never a backup.
    """
    plain, archives = [], []
    for count, path in enumerate(Path(directory).iterdir()):
        if count >= 10000:
            raise OSError("directory scan limit")
        if re.fullmatch(r"live-\d{8}T\d{12}\.sqlite(\.zst)?", path.name):
            (archives if path.suffix == ".zst" else plain).append(path)
    for path in sorted(archives or plain, reverse=True):
        stamp = datetime.strptime(path.name[5:26], "%Y%m%dT%H%M%S%f").replace(tzinfo=timezone.utc).timestamp()
        if stamp <= now + 300 and _finished(path):
            return stamp
    return None


def _offsite_status(path, now):
    """The record of scripts/offsite_status.py. The account that writes it also serves the
    backup node, so nothing in it is trusted."""
    status = _read_json(path)
    if (not isinstance(status, dict) or set(status) != OFFSITE_FIELDS
            or status["format"] != "riskops-offsite-status-v1"):
        raise ValueError("unexpected fields")
    numbers = [status[name] for name in ("checked_at", "packages", "unreadable")]
    package = [status[name] for name in ("newest_package_at", "newest_captured_bytes", "newest_stored_bytes")]
    if package != [None] * 3:
        numbers += package
    if status["newest_confirmed_at"] is not None:
        numbers.append(status["newest_confirmed_at"])
    if any(type(value) is not int or value < 0 for value in numbers):
        raise ValueError("unexpected values")
    if max(status["checked_at"], status["newest_package_at"] or 0, status["newest_confirmed_at"] or 0) > now + 300:
        raise ValueError("time in the future")
    return status


def _age_check(checked, label, hours, newest, now):
    stale = newest is None or now - newest > hours * 3600
    return {**checked, "status": "stale" if stale else "ok", "newest": newest,
            "title": f"{label}缺失或超过 {hours} 小时" if stale else f"{label}已恢复正常"}


def _space_check(key, low, problem, recovered, *, wait=SPACE_WAIT_SECONDS):
    return {"key": key, "status": "low" if low else "ok", "title": problem if low else recovered, "wait": wait}


def _offsite_checks(path, free, now):
    try:
        status = _offsite_status(path, now)
    except FileNotFoundError:
        return []  # The units are not installed. That is a choice, not a fault.
    except (OSError, ValueError, RecursionError):
        status = None
    if status is None or now - status["checked_at"] > 3 * 3600:
        wait = {} if status is None else {"wait": RECORD_WAIT_SECONDS}
        return [{"key": "recovery-package", "status": "unknown", "title": "无法核实加密恢复包", **wait},
                {"key": "offsite", "status": "unknown", "title": "无法核实异地副本", **wait}]
    checks = [_age_check({"key": "recovery-package"}, "加密恢复包", 36, status["newest_package_at"], now),
              _age_check({"key": "offsite"}, "异地副本", 72, status["newest_confirmed_at"], now)]
    if free is not None and status["newest_package_at"] is not None:
        needed = status["newest_captured_bytes"] + status["newest_stored_bytes"] + PACKAGE_RESERVE_BYTES
        checks.append(_space_check("package-room", free < needed,
                                   "下一份加密恢复包可能因空间不足而失败", "生成加密恢复包的空间已恢复"))
    return checks


def monitor_health(database, backup_directories, now, *, disk_usage=shutil.disk_usage, offsite_status=OFFSITE_STATUS):
    """Check free space, the local backups and the recovery packages. Snapshots are never opened.

    ``wait`` in a check is how long its problem has to last before it counts.
    """
    checks, free = [], None
    try:
        usage = disk_usage(Path(database).parent)
        free = usage.free
        checks.append(_space_check("capacity", free < max(1024 ** 3, usage.total * .1), "磁盘可用空间不足",
                                   "磁盘空间已恢复", wait=0 if free < 1024 ** 3 else SPACE_WAIT_SECONDS))
    except OSError:
        checks.append({"key": "capacity", "status": "unknown", "title": "无法核实磁盘容量"})
    for index, directory in enumerate(backup_directories, 1):
        checked = {"key": f"backup-{index}", "directory": str(directory)}
        try:
            checks.append(_age_check(checked, "本机备份", 36, _newest_backup(directory, now), now))
        except (OSError, ValueError):
            checks.append({**checked, "status": "unknown", "title": "无法核实本机备份"})
    return checks + _offsite_checks(offsite_status, free, now)


def _joint_checks(config, now):
    """A job that stands still has to report itself: nobody should have to open its page for that."""
    from .joint_book import health
    found = health(config, now)
    if found is None:
        return []  # There is no automatic update.
    late, used = found
    checks = [{"key": "joint-cases", "status": "late" if late else "ok", "wait": JOINT_WAIT_SECONDS,
               "title": "联合案件超过 12 小时没有完成核对，请告知维护人员" if late else "联合案件已恢复核对"}]
    if used is not None:  # A book that cannot be read says nothing about its room, also not that there is enough again.
        checks.append(_space_check("joint-room", used >= .8, "联合案件簿已用八成空间，请告知维护人员",
                                   "联合案件簿空间已恢复", wait=0))
    return checks


def _network_checks(store, now):
    """Network lines that nobody looks at would be scans that nobody hears of."""
    if store is None:
        return []
    from .network_scans import oldest_waiting
    check = {"key": "network-analysis", "wait": NETWORK_WAIT_SECONDS}
    try:
        oldest = oldest_waiting(store)
    except Exception:   # Whatever it is: this must not hold up the other notices.
        return [{**check, "status": "unknown", "title": "无法核实网络日志是否在检测，请告知维护人员"}]
    late = oldest is not None and now - oldest > 3600
    return [{**check, "status": "late" if late else "ok", "title": "网络日志超过 3 小时没有检测，期间的扫描要等恢复后才会提醒，请告知维护人员" if late else "网络日志已恢复检测"}]


def visitors_check(db, failed):
    """A look at the login lines that fails in every round must not look like peace. ``ok`` is only there to end a problem."""
    if not failed and not _get(db, "condition:health:visitors"):
        return []
    return [{"key": "visitors", "status": "unknown" if failed else "ok", "wait": VISITORS_WAIT_SECONDS,
             "title": "登录日志里的新访客无法检查，期间的陌生登录要等恢复后才会提醒，请告知维护人员" if failed else "新访客检查已恢复"}]


def advance_briefing(store, now, *, batch_size=1000):
    """Read one bounded page without a write lock; checkpoint with compare-and-set.

    The received-at cutoff and keyset cursor give a stable population across
    restarts. Retention may remove older logs, which the report discloses.
    """
    today = datetime.fromtimestamp(now, timezone.utc).date()
    with store._connection() as db:
        work = _get(db, "briefing_work")
        last = _get(db, "briefing_date")
        if work is None:
            day = datetime.fromisoformat(last).date() + timedelta(days=1) if last else today - timedelta(days=1)
            earliest = today - timedelta(days=max(1, store.retention_days - 1))
            skipped = max(0, (earliest - day).days)
            day = max(day, earliest)
            if day >= today:
                return False
            work = {"date": day.isoformat(), "cutoff": now, "cursor": None, "counts": {}, "skipped_days": skipped}
        old_work = _get(db, "briefing_work")
        start = datetime.fromisoformat(work["date"]).replace(tzinfo=timezone.utc)
        end = start + timedelta(days=1)
        cutoff = datetime.fromtimestamp(work["cutoff"], timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
        params = [start.timestamp(), end.timestamp(), cutoff]
        after = ""
        if work["cursor"]:
            stamp, source, event = work["cursor"]
            after = " AND event_ts<=? AND (event_ts<? OR source_id>? OR (source_id=? AND event_id>?))"
            params.extend([stamp, stamp, source, source, event])
        deadline = time.monotonic() + 5
        db.set_progress_handler(lambda: int(time.monotonic() > deadline), 10000)
        rows = db.execute("SELECT event_ts,source_id,event_id,event_type FROM events "
                          "WHERE event_ts>=? AND event_ts<? AND received_at<=?" + after +
                          " ORDER BY event_ts DESC,source_id,event_id LIMIT ?", (*params, batch_size)).fetchall()
        counts = dict(work["counts"])
        for row in rows:
            counts[row["event_type"]] = counts.get(row["event_type"], 0) + 1
        more = len(rows) == batch_size
        next_work = {**work, "counts": counts, "cursor": list(rows[-1][:3]) if rows else work["cursor"]}
        if not more:
            new = db.execute("""SELECT count(*),coalesce(sum(s.surfaced=1),0),
                coalesce(sum(s.surfaced=0),0),coalesce(sum(s.incident_id IS NULL),0)
                FROM incidents i LEFT JOIN incident_scores s ON s.incident_id=i.incident_id
                AND s.version=? AND s.evidence_count=(SELECT evidence_count FROM incident_details WHERE incident_id=i.incident_id)
                WHERE i.status!='merged' AND julianday(i.created_at)>=julianday(?) AND julianday(i.created_at)<julianday(?)""",
                (scoring.VERSION, start.isoformat(), end.isoformat())).fetchone()
            gaps = db.execute("""SELECT count(*) FROM collection_issues WHERE category='gap'
                AND julianday(opened_at)>=julianday(?) AND julianday(opened_at)<julianday(?)""",
                (start.isoformat(), end.isoformat())).fetchone()[0]
    # The read transaction is closed before trying to acquire the write lock.
    with store._connection(write=True) as db:
        if _get(db, "briefing_work") != old_work or _get(db, "briefing_date") != last:
            return True
        _set(db, "briefing_error", None)
        if more:
            _set(db, "briefing_work", next_work)
        else:
            enqueue(db, "briefing:" + work["date"], "briefing", {
                "title": work["date"] + " 每日简报（UTC）", "date": work["date"],
                "start": start.isoformat(), "end": end.isoformat(), "generated_at": now,
                "data_as_of": work["cutoff"], "log_count": sum(counts.values()), "event_types": counts,
                "new_incidents": new[0], "attention": new[1], "low": new[2], "unscored": new[3],
                "collection_gaps": gaps, "skipped_days": work["skipped_days"],
                "note": "按日志发生时间统计汇总开始时已采集的日志；事件按创建时间统计，评分为生成简报时的状态。迟到日志、保留期限和采集缺口可能影响完整性。"}, now)
            _set(db, "briefing_date", work["date"])
            _set(db, "briefing_work", None)
    return more


def deliver_console(db, row, now):
    db.execute("""INSERT OR IGNORE INTO notification_inbox(topic,revision,kind,payload_json,delivered_at)
        VALUES(?,?,?,?,?)""", (row["topic"], row["revision"], row["kind"], row["payload_json"], now))


def tick(db, sources, heartbeat_timeout, now, *, health=(), deliver=deliver_console):
    cursor = _get(db, "incident_cursor", "")
    rows = db.execute("""SELECT i.incident_id FROM incidents i JOIN incident_scores s USING(incident_id)
        WHERE i.status!='merged' AND s.surfaced=1 AND i.incident_id>? ORDER BY i.incident_id LIMIT ?""",
        (cursor, SCAN_LIMIT)).fetchall()
    for row in rows:
        incident(db, row[0], now)
    _set(db, "incident_cursor", rows[-1][0] if len(rows) == SCAN_LIMIT else "")
    _set(db, "looking_since", _looking_since(db, now))
    _sources(db, sources, heartbeat_timeout, now)
    # Kept in this value because an older release overwrites it: no waiting time outlives a rollback.
    waiting = {check["key"]: check.get("waiting_since") for check in _get(db, "health", [])}
    current = []
    for check in health:
        check, problem = dict(check), check["status"] != "ok"
        wait = check.pop("wait", 0)
        seen = min(waiting.get(check["key"]) or now, now)
        since = _condition(db, "health:" + check["key"], "health", problem, check, now, seen=seen, wait=wait)
        current.append({**check, "since": since, "waiting_since": seen if problem and wait else None})
    _set(db, "health", current)
    # No notice is put off by more than an hour. A much later time was set by a wrong clock.
    db.execute("UPDATE notification_outbox SET due_at=? WHERE state='pending' AND due_at>?",
               (now, now + 2 * COOLDOWN_SECONDS))
    sent = failed = 0
    # Most places go to the important ones, because many small ones must not hold them up, and the rest to the oldest.
    places = [db.execute(f"SELECT * FROM notification_outbox WHERE state='pending' AND due_at<=? ORDER BY {order} LIMIT ?", (now, limit)).fetchall()
              for order, limit in (("priority DESC,due_at,topic", DELIVERY_LIMIT * 4 // 5), ("due_at,topic", DELIVERY_LIMIT))]
    due = list({row["topic"]: row for rows in places for row in rows}.values())[:DELIVERY_LIMIT]
    for row in due:
        if row["kind"] == "incident":
            incident(db, row["object_id"], now)
            row = db.execute("SELECT * FROM notification_outbox WHERE topic=?", (row["topic"],)).fetchone()
            if row["state"] != "pending" or row["due_at"] > now:
                continue
        db.execute("SAVEPOINT notification_delivery")
        try:
            deliver(db, row, now)
            db.execute("""UPDATE notification_outbox SET state='delivered',last_delivered_at=?,
                attempts=0,last_error=NULL WHERE topic=?""", (now, row["topic"]))
        except Exception:
            db.execute("ROLLBACK TO notification_delivery")
            attempts = row["attempts"] + 1
            db.execute("UPDATE notification_outbox SET attempts=?,due_at=?,last_error=? WHERE topic=?",
                       (attempts, now + min(3600, 30 * 2 ** min(attempts - 1, 7)),
                        "站内通知写入失败，将自动重试", row["topic"]))
            failed += 1
        else:
            sent += 1
        finally:
            db.execute("RELEASE notification_delivery")
    _set(db, "last_run", now)
    _set(db, "last_error", None)
    return {"delivered": sent, "failed": failed}


def _of_kind(kind):
    if kind == "not_scans":     # On the Internet somebody scans all the time. The rest must stay easy to find.
        return " AND kind!='network_scan'", []
    return (" AND kind=?", [kind]) if kind else ("", [])


def unread_counts(db):
    """What nobody has read yet. Scans are counted on their own, for the same reason."""
    counts = dict(db.execute("SELECT kind='network_scan',count(*) FROM notification_inbox WHERE read_at IS NULL GROUP BY 1").fetchall())
    return {"others": counts.get(0, 0), "scans": counts.get(1, 0)}


def is_late(db, now):
    """The job that makes the notices has not finished a run for ten minutes. Then no number is no peace."""
    return abs(now - (_get(db, "last_run") or 0)) > LATE_SECONDS


def read_all(db, upto, kind, now):
    """Mark everything of a kind as read, but nothing that came after the list was shown."""
    clause, params = _of_kind(kind)
    return db.execute("UPDATE notification_inbox SET read_at=? WHERE read_at IS NULL AND id<=?" + clause, (now, upto, *params)).rowcount


def snapshot(db, *, page=1, limit=20, unread=False, kind=None):
    of_kind, params = _of_kind(kind)
    clause = ("read_at IS NULL" if unread else "1=1") + of_kind
    total = db.execute("SELECT count(*) FROM notification_inbox WHERE " + clause, params).fetchone()[0]
    pages = max(1, (total + limit - 1) // limit)
    page = min(page, pages)
    rows = db.execute("SELECT * FROM notification_inbox WHERE " + clause + " ORDER BY id DESC LIMIT ? OFFSET ?",
                      (*params, limit, (page - 1) * limit)).fetchall()
    items = [{"id": row["id"], "kind": row["kind"], "payload": json.loads(row["payload_json"]),
              "delivered_at": row["delivered_at"], "read_at": row["read_at"]} for row in rows]
    counts = unread_counts(db)
    return {"items": items, "total": total, "page": page, "total_pages": pages,
            "unread": counts["others"] + counts["scans"], "unread_scans": counts["scans"],
            "unread_of_kind": counts["others"] + counts["scans"] if not kind else counts["others"] if kind == "not_scans" else
            db.execute("SELECT count(*) FROM notification_inbox WHERE read_at IS NULL" + of_kind, params).fetchone()[0],
            "newest": db.execute("SELECT coalesce(max(id),0) FROM notification_inbox").fetchone()[0],
            "pending": db.execute("SELECT count(*) FROM notification_outbox WHERE state='pending'").fetchone()[0],
            "retrying": db.execute("SELECT count(*) FROM notification_outbox WHERE state='pending' AND attempts>0").fetchone()[0],
            "last_run": _get(db, "last_run"), "last_error": _get(db, "last_error"),
            "health": _get(db, "health", []),
            "briefing_in_progress": (_get(db, "briefing_work") or {}).get("date"),
            "briefing_error": _get(db, "briefing_error")}


class NotificationWorker:
    def __init__(self, store, config, *, interval=30, protected=lambda address: False, wrong_logins=lambda: 0, network=None):
        self.store, self.config, self.interval, self.protected = store, config, interval, protected
        self.wrong_logins, self.network = wrong_logins, network
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._run, name="console-notifications", daemon=True)

    def start(self):
        self.thread.start()

    def close(self):
        self.stop.set()
        self.thread.join(timeout=35)

    def _run(self):
        while not self.stop.is_set():
            delay = self.interval
            try:
                now = time.time()
                health = (monitor_health(self.store.path, self.config.notification_backup_directories, now)
                          + _joint_checks(self.config, now) + _network_checks(self.network, now))
                result = self.store.run_notifications([s.id for s in self.config.sources], self.config.heartbeat_timeout_seconds,
                                                      now=now, health=health, protected=self.protected,
                                                      wrong_logins=self.wrong_logins())
                if result["briefing_pending"]:
                    delay = min(self.interval, 1)
            except Exception:
                # A worker problem must never stop ingestion or leak exception content.
                try:
                    with self.store._connection(write=True) as db:
                        _set(db, "last_error", "通知任务暂时失败，将自动重试")
                except sqlite3.Error:
                    pass
            self.stop.wait(delay)
