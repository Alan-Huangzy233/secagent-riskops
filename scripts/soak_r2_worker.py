"""One disposable process per synthetic write. Invoke through soak_r2.py only."""

from __future__ import annotations

from collections import Counter
from contextlib import closing, contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import time
from unittest.mock import patch

if __name__ == "__main__":
    # Spawned in isolated mode. Never import another checkout through PYTHONPATH.
    here = Path(__file__).resolve().parent
    sys.path[:0] = [str(here.parent / "backend"), str(here)]

from soak_r2_report import (
    BASE,
    FORMAL_CYCLES,
    LIMITS,
    ROOT,
    SIMULATED_STEP,
    STEPS,
    TICKS,
    StopRun,
    cursor,
    digest,
    peak_rss,
    require,
    restrict,
)

if __name__ == "__main__":
    os.umask(0o077)
    restrict(worker=True)

from app.investigation import network
from app.telemetry import network_totals, notifications, source_totals, store
from app.telemetry.network_parse import SourceProfile
from app.telemetry.network_protocol import fingerprint, journal_entry
from app.telemetry.network_store import NetworkStore
import telemetry_collector as collector

PROFILE = SourceProfile(
    source_id="soak-net",
    ruleset_sha256="b" * 64,
    log_labels=("[UFW BLOCK]",),
    rejection_labels=("[UFW BLOCK]",),
    local_input_labels=("[UFW BLOCK]",),
    local_input_interfaces=("eth0",),
)
HITS = (1, 50, 128, 256)
PEER = "203.0.113.42"


def _size(path):
    return path.stat().st_size if path.exists() else 0


@contextmanager
def _meter(root, values):
    """Observe the writers' own commits before close or WAL truncation."""
    paths = {str(root / name) for name in ("ssh.db", "net.db")}
    original = sqlite3.connect

    class Measured(sqlite3.Connection):
        def commit(self):
            if not self.in_transaction or not self.total_changes:
                return super().commit()
            require(
                self.execute("PRAGMA synchronous").fetchone()[0] == 2, "sync_changed"
            )
            started = time.perf_counter_ns()
            super().commit()
            values["commits_us"].append((time.perf_counter_ns() - started) // 1000)
            wal = sum(_size(Path(p + "-wal")) for p in paths)
            values["wal_bytes"] = max(wal, values["wal_bytes"])

    def connect(path, *args, **kwargs):
        if (
            str(path) in paths
            and kwargs.get("factory", sqlite3.Connection) is sqlite3.Connection
        ):
            kwargs["factory"] = Measured
        return original(path, *args, **kwargs)

    with patch.object(sqlite3, "connect", connect):
        yield


def _records(stream, number, first, count, now):
    lines = []
    for i in range(first, first + count):
        identifier, message = "service", "Synthetic heartbeat"
        if stream == "burst" and i < 5:
            action = "Failed password" if i < 4 else "Accepted publickey"
            message = f"{action} for training from 198.51.100.{number} port 42000 ssh2"
            identifier = "sshd"
        lines.append(
            dict(
                __CURSOR=cursor(stream, number, i),
                __REALTIME_TIMESTAMP=str((now - 30 + i % 20) * 1_000_000),
                MESSAGE=message,
                SYSLOG_IDENTIFIER=identifier,
            )
        )
    return lines


def _export(lines):
    page = [*lines, {"__riskops_checkpoint__": lines[-1]["__CURSOR"]}]
    return b"\n".join(collector.encode(line) for line in page)


def _state(spool, stream):
    path = spool / f"{stream}.state.json"
    return json.loads(path.read_bytes())["cursor"] if path.exists() else None


def _collect(root, db, stream, number, now, operation):
    """Use the real collector, including its rename/fsync and pending-first rule."""
    spool = root / "spool"
    cfg = dict(
        endpoint="offline",
        state_dir=str(spool),
        ssh_timeout_seconds=1,
        http_timeout_seconds=1,
        max_pages_per_run=1,
        max_seconds_per_source=5,
        max_spool_bytes=LIMITS["spool_bytes"],
        sources=[dict(id=stream, hostname="soak.invalid", token=None)],
    )
    pulse = stream == "pulse"
    first, count = (
        (0, 20) if pulse else (200, 7) if operation == "caught_up" else (0, 200)
    )
    previous = (
        cursor(stream, number, 199)
        if first
        else cursor(stream, number - 1, 19 if pulse else 206)
    )
    require(_state(spool, stream) == previous, "cursor_before")
    pending = spool / f"{stream}.pending.json"
    retry = operation in ("ack_lost", "ack_replayed")
    require(pending.exists() == retry, "spool_before")
    before = hashlib.sha256(pending.read_bytes()).hexdigest() if retry else None
    observed = {}
    journal = root / "journal.json"
    if operation == "busy":
        # Materialize the entire source before the first export. The last seven
        # records must survive failures and restarts too, outside the spool.
        collector.atomic_write(journal, _records(stream, number, 0, 207, now))

    def fetch(_source, saved, _timeout):
        require(not retry and saved == previous, "refetched_pending")
        records = (
            _records(stream, number, first, count, now)
            if pulse
            else json.loads(journal.read_bytes())[first : first + count]
        )
        return _export(records)

    def send(endpoint, token, body, _timeout):
        require(endpoint == "offline" and token is None, "collector_transport")
        require(
            [r["event_id"] for r in body["records"]]
            == [cursor(stream, number, i) for i in range(first, first + count)],
            "unexpected_export",
        )
        observed.update(batch_id=body["batch_id"], body_sha256=digest(body))
        if operation == "busy":
            # One real competing BEGIN IMMEDIATE. Shorten only this deliberately
            # blocked connection's wait, keeping the writer and FULL sync intact.
            original = sqlite3.connect

            def brief_lock(*args, **kwargs):
                return original(*args, **{**kwargs, "timeout": 0.05})

            with closing(original(db.path, isolation_level=None)) as held:
                held.execute("BEGIN IMMEDIATE")
                try:
                    with patch.object(sqlite3, "connect", brief_lock):
                        _ingest(db, body)
                except sqlite3.OperationalError as error:
                    require(
                        error.sqlite_errorcode & 255
                        in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED),
                        "unexpected_lock_error",
                    )
                    observed["busy_code"] = error.sqlite_errorcode & 255
                    raise collector.CollectorError(
                        "http_rejected", status=503
                    ) from None
                raise StopRun("lock_ignored")
        ack = _ingest(db, body)
        require(
            ack["durable"] and ack["batch_id"] == body["batch_id"], "receipt_identity"
        )
        replay = operation == "ack_replayed"
        require(
            ack["replayed_batch"] is replay
            and ack["accepted"] == (0 if replay else count)
            and ack["duplicates"] == (count if replay else 0),
            "receipt_replay",
        )
        observed["replay"] = ack["replayed_batch"]
        if operation == "ack_lost":
            raise collector.CollectorError("http_timeout")
        return ack

    (result,) = collector.run_once(cfg, fetch, send)
    delivery = result["delivery"]
    category = {"busy": "http_503", "ack_lost": "timeout"}.get(operation, "accepted")
    confirmed = category == "accepted"
    require(
        delivery["category"] == category
        and delivery["accepted"] == int(confirmed)
        and delivery["upload_failures"] == int(not confirmed)
        and delivery["retry_successes"] == int(operation == "ack_replayed")
        and result["caught_up"] is (confirmed and count < collector.MAX_RECORDS),
        "collector_outcome",
    )
    position = _state(spool, stream)
    require(
        position
        == (cursor(stream, number, first + count - 1) if confirmed else previous)
        and pending.exists() != confirmed,
        "cursor_after",
    )
    if not confirmed:
        spool_hash = hashlib.sha256(pending.read_bytes()).hexdigest()
        require(not retry or spool_hash == before, "pending_changed")
    with db._connection() as conn:
        row = conn.execute(
            "SELECT record_count FROM batches WHERE source_id=? AND batch_id=?",
            (stream, observed["batch_id"]),
        ).fetchone()
        actual = conn.execute(
            """SELECT count(*) FROM event_receipts r JOIN events e USING(source_id,event_id)
               WHERE r.source_id=? AND r.event_id BETWEEN ? AND ?""",
            (
                stream,
                cursor(stream, number, first),
                cursor(stream, number, first + count - 1),
            ),
        ).fetchone()[0]
        if operation == "busy":
            require(row is None and actual == 0, "busy_partial_write")
        else:
            require(row and row[0] == actual == count, "receipt_missing")
    return dict(
        cursor=position,
        status=category,
        records=actual,
        caught_up=result["caught_up"],
        body_sha256=observed["body_sha256"],
        retry_successes=delivery["retry_successes"],
        busy_code=observed.get("busy_code"),
        replay=observed.get("replay"),
    )


def _ingest(db, body):
    return db.ingest(
        body["source_id"],
        body["hostname"],
        body["batch_id"],
        body["records"],
        reports=body["reports"],
        collected_at=body["collected_at"],
    )


def _notification(db, cycle, now, step):
    writes = []

    def delivery(conn, row, when):
        before = conn.total_changes
        notifications.deliver_console(conn, row, when)
        writes.append(conn.total_changes - before)
        if step == 2:
            raise RuntimeError("synthetic_interruption_after_insert")

    with db._connection(write=True) as conn:
        result = notifications.tick(conn, [], 300, now, deliver=delivery)
        receipt = conn.execute(
            "SELECT o.* FROM notification_outbox o JOIN incidents i ON o.object_id=i.incident_id "
            "WHERE i.src_ip=? AND o.kind='incident'",
            (f"198.51.100.{cycle}",),
        ).fetchall()
        require(len(receipt) == 1, "outbox_missing")
        row = receipt[0]
        if step == 11:
            # Redeliver a committed revision after reopening the process.
            delivery(conn, row, now)
        delivered = conn.execute(
            "SELECT count(*) FROM notification_inbox WHERE topic=? AND revision=?",
            (row["topic"], row["revision"]),
        ).fetchone()[0]
        require(
            writes == [int(step != 11)]
            and delivered == int(step != 2)
            and result["failed"] == int(step == 2)
            and result["delivered"] == int(step == 6)
            and row["attempts"] == int(step == 2)
            and row["state"] == ("pending" if step == 2 else "delivered"),
            "notification_replay",
        )
    return dict(
        **result,
        inbox_writes=writes[0],
        visible=delivered,
        identity=digest([row["topic"], row["revision"]]),
    )


def _network_entries(cycle, base_us, first, end):
    entries = []
    for i in range(first, end):
        peer = PEER if i in HITS else "192.0.2.19"
        entries.append(
            journal_entry(
                dict(
                    _TRANSPORT="kernel",
                    _BOOT_ID="1" * 32,
                    __CURSOR=cursor("net", cycle, i),
                    __REALTIME_TIMESTAMP=str(base_us + i * 73 % 31),
                    __MONOTONIC_TIMESTAMP=str(1000 + cycle * 257 + i),
                    MESSAGE=(
                        f"[UFW BLOCK] IN=eth0 OUT= SRC={peer} DST=192.0.2.15 "
                        "LEN=60 PROTO=TCP SPT=40000 DPT=443 WINDOW=1024 RES=0x00 SYN URGP=0"
                    ),
                ),
                PROFILE,
            )
        )
    return entries


def _network_batch(net, cycle, now, step, base_us):
    first, end = {3: (0, 100), 5: (100, 200), 7: (200, 257)}[step]
    entries = _network_entries(cycle, base_us, first, end)
    body = dict(
        version=1,
        source_id=PROFILE.source_id,
        profile_revision=PROFILE.revision,
        batch_id=f"net-{cycle}-{first}",
        collected_at_us=now * 1_000_000,
        cursor_before=(
            cursor("net", cycle, first - 1) if first else cursor("net", cycle - 1, 256)
        ),
        cursor_after=cursor("net", cycle, end - 1),
        entries=entries,
        reports=[],
        caught_up=True,
    )
    ack = net.ingest(body, PROFILE, now_us=now * 1_000_000)
    require(
        ack["durable"] and ack["accepted"] == end - first and not ack["duplicates"],
        "network_receipt",
    )
    replayed = False
    if step == 5:
        replayed = net.ingest(body, PROFILE, now_us=now * 1_000_000 + 1) == ack
        require(replayed, "network_replay")
    return dict(appended=ack["accepted"], replayed=replayed)


def _projection(root, cycle, now, step):
    """Exercise real v2 storage and explicitly resume the expired private index."""
    net = NetworkStore(root / "net.db")
    path = root / "network.keys"
    anchor = root / "page.json"
    base = BASE + (cycle - 1) * TICKS * SIMULATED_STEP
    args = dict(
        source_id=PROFILE.source_id,
        ip=PEER,
        start=datetime.fromtimestamp(base, timezone.utc),
        end=datetime.fromtimestamp(base + 1, timezone.utc),
    )
    detail = {}
    if step == 3 and cycle == 1:
        require(network.build(net, path)["count"] == 0, "initial_projection")
    if step in (3, 5, 7):
        detail = _network_batch(net, cycle, now, step, base * 1_000_000)
    if step in (9, 10):
        report = network.refresh(net, path, max_batches=1)
        require(
            report["kind"] == "incremental"
            and report["ready"] is (step == 10)
            and report["resumed"] is (step == 10)
            and report["added"] == (256 if step == 9 else 1),
            "refresh_checkpoint",
        )
        detail.update(
            added=report["added"],
            generation=report["generation"],
            resumed=report["resumed"],
            high=report["high"],
        )
    if step in (7, 9):
        try:
            network.search(net, path, **args)
        except network.Expired as exc:
            state = exc.projection
            require(
                state["reason"] == "tail_limit" and state["backlog"] == 257,
                "unexpected_expiry",
            )
            detail.update(status=state["reason"], backlog=state["backlog"])
            return detail
        raise StopRun("published_partial_page")
    end = {3: 100, 5: 200, 10: 257}[step]
    result = network.search(net, path, **args)
    expected = [
        (cycle - 1) * 257 + i + 1
        for i in sorted(HITS, key=lambda i: (i * 73 % 31, i))
        if i < end
    ]
    require(
        [r["seq"] for r in result["items"]] == expected and not result["position"],
        "projection_truth",
    )
    if step == 3:
        page = network.search(net, path, **args, limit=1)["position"]
        require(page is not None, "missing_page")
        collector.atomic_write(anchor, page)
    if step == 10:
        try:
            network.search(
                net, path, **args, limit=1, position=json.loads(anchor.read_bytes())
            )
        except network.Expired as exc:
            detail["old_page"] = exc.projection["reason"]
            require(detail["old_page"] == "cursor_changed", "unexpected_cursor_reason")
        else:
            raise StopRun("old_page_accepted")
    state = result["projection"]
    return dict(
        **detail, status=state["state"], backlog=state["backlog"], matches=len(expected)
    )


def _minute(root, ssh, now, cycle):
    spool = root / "spool"
    files = list(spool.glob("*.pending.json"))
    burst = _state(spool, "burst")
    available = [
        row["__CURSOR"] for row in json.loads((root / "journal.json").read_bytes())
    ]
    require(
        available == [cursor("burst", cycle, i) for i in range(207)], "source_drift"
    )
    if burst in available:
        backlog = len(available) - available.index(burst) - 1
    else:
        require(burst == cursor("burst", cycle - 1, 206), "unknown_cursor")
        backlog = len(available)
    stamps = [
        datetime.fromisoformat(json.loads(p.read_bytes())["body"]["collected_at"])
        for p in files
    ]
    with ssh._connection() as db:
        totals = dict(db.execute("SELECT source_id,accepted_total FROM sources"))
        pending = db.execute(
            "SELECT count(*),min(updated_at) FROM notification_outbox WHERE state='pending'"
        ).fetchone()
        counts = {
            name: db.execute(f"SELECT count(*) FROM {name}").fetchone()[0]
            for name in ("events", "event_receipts", "batches", "notification_inbox")
        }
        counts["summarized"] = db.execute("SELECT sum(n) FROM event_totals").fetchone()[
            0
        ]
        counts["source_totals"] = sum(totals.values())
        counts["retried_records"] = db.execute(
            "SELECT sum(duplicate_total) FROM sources"
        ).fetchone()[0]
    with closing(
        sqlite3.connect((root / "net.db").as_uri() + "?mode=ro", uri=True)
    ) as db:
        counts.update(
            {
                "network_" + name: db.execute(
                    f"SELECT count(*) FROM network_{name}"
                ).fetchone()[0]
                for name in ("events", "receipts", "batches")
            }
        )
        row = db.execute(
            "SELECT accepted_total,checkpoint FROM network_sources WHERE source_id=?",
            (PROFILE.source_id,),
        ).fetchone()
        counts["network_total"] = row[0]
    return dict(
        counts=counts,
        cursors=dict(pulse=_state(spool, "pulse"), burst=burst, network=row[1]),
        queue=dict(
            source_backlog=backlog,
            spool_files=len(files),
            spool_bytes=sum(p.stat().st_size for p in files),
            pending_rows=sum(
                len(json.loads(p.read_bytes())["body"]["records"]) for p in files
            ),
            oldest_pending_ms=(
                max(0, time.time_ns() - min(p.stat().st_mtime_ns for p in files))
                // 1_000_000
                if files
                else None
            ),
            oldest_pending_simulated_s=(
                int(now - min(stamps).timestamp()) if stamps else None
            ),
            notification_pending=pending[0],
            notification_oldest_simulated_s=int(now - pending[1])
            if pending[1] is not None
            else None,
        ),
    )


def run_tick(root, tick, origin, *, batch_writes=False):
    require(type(batch_writes) is bool, "writer_mode")
    step, cycle = tick % TICKS, tick // TICKS + 1
    now = BASE + tick * SIMULATED_STEP
    stamp = datetime.fromtimestamp(now, timezone.utc)
    result = dict(
        tick=tick, step=STEPS[step], pid=os.getpid(), commits_us=[], wal_bytes=0
    )
    with (
        patch.object(store, "_now", return_value=stamp),
        patch.object(collector, "utc_now", return_value=stamp.isoformat()),
    ):
        options = {"batch_writes": True} if batch_writes else {}
        ssh = store.TelemetryStore(root / "ssh.db", **options)
        result["batch_writes"] = getattr(ssh, "batch_writes", False)
        require(result["batch_writes"] is batch_writes, "writer_mode")
        with _meter(root, result):
            result["pulse"] = _collect(root, ssh, "pulse", tick + 1, now, "pulse")
            if step in (0, 1, 4, 8):
                detail = _collect(root, ssh, "burst", cycle, now, STEPS[step])
            elif step in (2, 6, 11):
                detail = _notification(ssh, cycle, now, step)
            else:
                detail = _projection(root, cycle, now, step)
            result.update(
                detail=detail, completed_ms=(time.monotonic_ns() - origin) // 1_000_000
            )
        if step in (3, 7, 11):
            result["snapshot"] = _minute(root, ssh, now, cycle)
    result["rss_bytes"] = peak_rss()
    return result


def _source_digests(cycles):
    """Recreate all exported content independently of the receipts and stores."""
    ssh, net = {}, {}
    for stream, pages, width, stride in (
        ("pulse", cycles * TICKS, 20, 1),
        ("burst", cycles, 207, TICKS),
    ):
        for n in range(1, pages + 1):
            now = BASE + (n - 1) * stride * SIMULATED_STEP
            for row in _records(stream, n, 0, width, now):
                time_utc = datetime.fromtimestamp(
                    int(row["__REALTIME_TIMESTAMP"]) // 1_000_000, timezone.utc
                )
                fields = dict(
                    event_id=row["__CURSOR"],
                    timestamp=time_utc.strftime("%Y-%m-%dT%H:%M:%S.000000Z"),
                    message=row["MESSAGE"],
                    unit="",
                    priority=None,
                    identifier=row["SYSLOG_IDENTIFIER"],
                )
                ssh[(stream, row["__CURSOR"])] = "sha256:" + digest(fields)
    for n in range(1, cycles + 1):
        base = (BASE + (n - 1) * TICKS * SIMULATED_STEP) * 1_000_000
        for entry in _network_entries(n, base, 0, 257):
            item = entry["event"]
            net[item["journal_cursor"]] = digest(dict(kind="event", record=item))
    return ssh, net


def final_check(root, cycles):
    """One complete independent pass after the timed load, never on the minute path."""
    ssh, net = store.TelemetryStore(root / "ssh.db"), NetworkStore(root / "net.db")
    ssh_truth, net_truth = _source_digests(cycles)
    wanted_ssh, wanted_net = ssh_truth.keys(), net_truth.keys()
    seen_ssh, seen_net = set(), set()
    mismatch = 0
    with ssh._connection() as db:
        require(
            db.execute("PRAGMA integrity_check(1)").fetchone()[0] == "ok",
            "ssh_integrity",
        )
        for source, event_id, saved, raw in db.execute(
            "SELECT r.source_id,r.event_id,r.record_hash,e.record_json FROM event_receipts r "
            "JOIN events e USING(source_id,event_id)"
        ):
            item = json.loads(raw)
            fields = {
                k: item[k]
                for k in (
                    "event_id",
                    "timestamp",
                    "message",
                    "unit",
                    "priority",
                    "identifier",
                )
            }
            mismatch += int(
                not (
                    item["event_id"] == event_id
                    and item["source_id"] == source
                    and store._hash(store._json(fields)) == saved == item["record_hash"]
                    and ssh_truth.get((source, event_id)) == saved
                )
            )
            seen_ssh.add((source, event_id))
        delivered = Counter()
        for topic, revision, payload, latest, state, queued in db.execute(
            "SELECT i.topic,i.revision,i.payload_json,o.revision,o.state,o.payload_json FROM notification_inbox i "
            "LEFT JOIN notification_outbox o USING(topic)"
        ):
            item = json.loads(payload)
            mismatch += int(
                not (
                    revision == latest == 1
                    and state == "delivered"
                    and topic == "incident:" + item["incident_id"]
                    and payload == queued
                )
            )
            delivered[item["src_ip"]] += 1
        mismatch += db.execute(
            "SELECT count(*) FROM notification_outbox o "
            "LEFT JOIN notification_inbox i USING(topic,revision) "
            "WHERE o.state!='delivered' OR i.id IS NULL"
        ).fetchone()[0]
    with net.connection() as db:
        require(
            db.execute("PRAGMA integrity_check(1)").fetchone()[0] == "ok",
            "net_integrity",
        )
        for position, event_id, stored, raw in db.execute(
            "SELECT r.journal_cursor,r.event_id,r.record_hash,e.event_json FROM network_receipts r "
            "JOIN network_events e USING(source_id,event_id)"
        ):
            item = json.loads(raw)
            mismatch += int(
                not (
                    item["source_id"] == PROFILE.source_id
                    and item["event_id"] == event_id
                    and item["journal_cursor"] == position
                    and stored == fingerprint(dict(kind="event", record=item))
                    and net_truth.get(position) == stored
                )
            )
            seen_net.add(position)
    ssh_check, net_check = source_totals.verify(ssh), network_totals.verify(net)
    require(ssh_check["ready"] and net_check["ready"], "totals_not_ready")
    mismatch += ssh_check["differing_groups"] + net_check["differing_groups"]
    mismatch += abs(net_check["heartbeat_difference"]) + abs(
        net_check["source_receipt_difference"]
    )
    expected_notices = Counter(f"198.51.100.{n}" for n in range(1, cycles + 1))
    return dict(
        ssh_verified=len(seen_ssh),
        network_verified=len(seen_net),
        confirmed_loss=len(wanted_ssh - seen_ssh) + len(wanted_net - seen_net),
        unexpected_events=len(seen_ssh - wanted_ssh) + len(seen_net - wanted_net),
        notifications=sum(delivered.values()),
        duplicate_notifications=sum(max(0, n - 1) for n in delivered.values()),
        unexpected_notifications=sum(
            n for peer, n in delivered.items() if peer not in expected_notices
        ),
        missing_notifications=sum((expected_notices - delivered).values()),
        pending_files=len(list((root / "spool").glob("*.pending.json"))),
        mismatches=mismatch,
        receipts_sha256=digest([sorted(seen_ssh), sorted(seen_net)]),
        rss_bytes=peak_rss(),
    )


def main():
    try:
        require(
            Path(store.__file__).resolve().is_relative_to(ROOT / "backend"),
            "wrong_backend",
        )
        request = json.loads(sys.stdin.buffer.read(4097))
        root = Path(request["root"])
        require(
            root.resolve(strict=True) == root
            and root.name.startswith("r2-soak-")
            and root.stat().st_uid == os.geteuid()
            and not root.stat().st_mode & 0o077
            and (root / ".run").read_text() == request["run_id"],
            "workspace_identity",
        )
        if request["action"] == "final":
            require(
                type(request["cycles"]) is int
                and 1 <= request["cycles"] <= FORMAL_CYCLES,
                "cycle_limit",
            )
            response = final_check(root, request["cycles"])
        else:
            require(
                request["action"] == "tick"
                and type(request["tick"]) is int
                and 0 <= request["tick"] < FORMAL_CYCLES * TICKS
                and type(request["origin"]) is int
                and 0 < request["origin"] <= time.monotonic_ns(),
                "invalid_tick_request",
            )
            response = run_tick(
                root,
                request["tick"],
                request["origin"],
                batch_writes=request["batch_writes"],
            )
        print(json.dumps(response, allow_nan=False))
        return 0
    except StopRun as exc:
        print(json.dumps({"failure": str(exc)}))
    except Exception as exc:
        print(json.dumps({"failure": type(exc).__name__}))
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
