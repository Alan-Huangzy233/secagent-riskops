"""Durable, read-only SSH telemetry, isolated from the demonstration workflow.

One SQLite transaction acknowledges each batch. Source identity is supplied by
the authenticated API, never inferred from a log message. Raw events expire;
incident evidence stays, and event/batch receipts until nothing can repeat them
(receipt_trim).
This module never invokes the agent, policy engine, or a remediation executor.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import re
import sqlite3
import time
import uuid
from contextlib import AbstractContextManager, contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterator

from . import collection, evidence_base, notifications, scoring, source_totals, visitors
from .detection import MAX_WINDOW_SECONDS, RuleMatch, detect_matches
from .event_batch import EventBatch
from .sshd_parse import FAILURE_KINDS, parse_sshd
from .write_window import WriteWindow


_WINDOW_SECONDS = 300
_EVIDENCE_RESPONSE_LIMIT = 20
# Bound the receipt tail inspected when counting a recently frozen log view.
_SNAPSHOT_COUNT_TAIL_LIMIT = 10_000
# A daily expiry backlog must not hold the batch ACK's write lock unboundedly.
_INGEST_CLEANUP_LIMIT = 1000
_SLOW_TRANSACTION_SECONDS = 2
# Only explicit operator searches use this cooperative SQL-work budget. Default
# cached pages, ingestion and maintenance keep their existing connection policy.
_SEARCH_DEADLINE_SECONDS = 5.0
_SEARCH_LOCK_WAIT_SECONDS = 0.25
_SEARCH_PROGRESS_STEPS = 1000
_search_now = time.monotonic


class SearchQueryUnavailable(RuntimeError):
    """A filtered read exhausted its deadline or could not acquire a DB lock."""


class _SearchConnection(sqlite3.Connection):
    search_deadline: float | None = None

    def check_search_deadline(self) -> None:
        if self.search_deadline is not None and _search_now() >= self.search_deadline:
            raise SearchQueryUnavailable("Filtered search is temporarily unavailable")

    def execute(self, *args, **kwargs):
        # The progress callback bounds long statements; this check also catches
        # sequences of small count/item/facet reads below the callback interval.
        self.check_search_deadline()
        return super().execute(*args, **kwargs)


logger = logging.getLogger(__name__)
_SSH_PREFIX = re.compile(
    r"^(?:\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+)?"
    r"sshd(?:-session|-auth)?(?:\[\d+\])?:\s*"
)
_SSH_IDENTIFIERS = {"sshd", "sshd-session", "sshd-auth"}
_SSH_UNITS = {"ssh.service", "sshd.service"}
# Message shapes that count toward the failure threshold, plus the vocabulary
# this column used before parse_sshd so a restored older database still detects.
_FAILURE_TYPES = tuple(sorted(FAILURE_KINDS | {"ssh_failure"}))
_SUCCESS_TYPES = ("auth_success", "ssh_success")
_FAILURE_SQL = ",".join("?" * len(_FAILURE_TYPES))
# Operator triage of an incident, kept apart from the detector's own status
# column so an older release can still read and write this database.
TRIAGE_STATES = ("pending", "acknowledged", "resolved")
# Transitions an operator may request. System changes have separate checks
# and are also logged with their cause.
TRIAGE_TRANSITIONS = {"pending": {"acknowledged", "resolved"},
                      "acknowledged": {"pending", "resolved"},
                      "resolved": {"pending"}}
_TRIAGE_RANK = {state: rank for rank, state in enumerate(TRIAGE_STATES)}
_PROTECTED_ACCOUNTS = frozenset({
    "root", "admin", "administrator", "superuser", "sudo", "su", "daemon", "nobody",
    "ubuntu", "ec2-user", "debian", "centos", "oracle", "postgres", "mysql", "www-data",
})
_TRIAGE_STATE = "coalesce(incident_triage.state,'pending')"
_INCIDENT_FROM = ("FROM incidents LEFT JOIN incident_triage ON incident_triage.incident_id=incidents.incident_id "
                  "LEFT JOIN incident_scores ON incident_scores.incident_id=incidents.incident_id "
                  f"AND incident_scores.version='{scoring.VERSION}' "
                  "AND incident_scores.evidence_count=(SELECT evidence_count FROM incident_details "
                  "WHERE incident_details.incident_id=incidents.incident_id)")


def _compatible_evidence_kind(old: str, new: str) -> bool:
    """Parser upgrades must preserve the authentication outcome in evidence."""
    return ((old in _FAILURE_TYPES and new in _FAILURE_TYPES)
            or (old in _SUCCESS_TYPES and new in _SUCCESS_TYPES))


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _hash(value: str) -> str:
    return "sha256:" + hashlib.sha256(value.encode("utf-8")).hexdigest()


def _bounded_text(value: Any, name: str, maximum: int, *, empty: bool = False) -> str:
    if not isinstance(value, str) or len(value) > maximum or (not empty and not value.strip()):
        raise ValueError(f"{name} must be {'an optional' if empty else 'a nonempty'} string of at most {maximum} characters")
    if "\x00" in value:
        raise ValueError(f"{name} must not contain a NUL character")
    return value


def _classify(message: str, identifier: str, unit: str) -> tuple[str, str | None, str | None]:
    """Map one journal message to (event_kind, peer_ip, username).

    Only sshd messages reach parse_sshd. Everything else the exporter ships
    (systemd-logind, per-user managers, cron) is labelled non_sshd, so "other"
    keeps its narrow meaning -- an sshd line no rule matched -- and a nonzero
    "other" count stays a real signal that sshd printed a shape we do not read.
    """
    if identifier in _SSH_IDENTIFIERS or (
            not identifier and (unit in _SSH_UNITS or _SSH_PREFIX.match(message))):
        text = _SSH_PREFIX.sub("", message, count=1)
    else:
        return "non_sshd", None, None
    parsed = parse_sshd(text)
    peer = parsed["peer_ip"]
    if peer is not None:
        try:
            # Canonicalise so one peer correlates as one peer, and drop an
            # address whose shape matched but which is not a real IP.
            peer = str(ipaddress.ip_address(peer))
        except ValueError:
            peer = None
    return parsed["event_kind"], peer, parsed["username"]


def _normalize(record: dict[str, Any], now: datetime, *, memo: dict | None = None) -> dict[str, Any]:
    if not isinstance(record, dict):
        raise ValueError("each record must be an object")
    event_id = _bounded_text(record.get("event_id"), "event_id", 2048)
    timestamp = _bounded_text(record.get("timestamp"), "timestamp", 80)
    try:
        at = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        if at.tzinfo is None or at.utcoffset() is None:
            raise ValueError("timestamp must include a timezone")
        at = at.astimezone(timezone.utc)
    except (ValueError, OverflowError) as exc:
        raise ValueError("timestamp must be a valid timezone-aware ISO timestamp") from exc
    # A bad source clock must not create incidents far into the future.
    if at > now + timedelta(minutes=10):
        raise ValueError("timestamp is more than ten minutes in the future")
    message = _bounded_text(record.get("message"), "message", 65536, empty=True)
    unit = _bounded_text(record.get("unit") or "", "unit", 256, empty=True)
    identifier = _bounded_text(record.get("identifier") or "", "identifier", 256, empty=True)
    priority = record.get("priority")
    if priority is not None and (isinstance(priority, bool) or not isinstance(priority, (str, int))):
        raise ValueError("priority must be a string, integer, or null")
    if priority is not None and str(priority) not in {str(i) for i in range(8)}:
        raise ValueError("priority must be between 0 and 7")
    raw = dict(event_id=event_id, timestamp=_iso(at), message=message, unit=unit,
               priority=priority, identifier=identifier)
    # Parsing depends on this exact triple. Never share results across
    # batches or skip validation and the input-bound receipt fingerprint.
    key = (message, identifier, unit)
    cacheable = (memo is not None and len(message) <= 1024
                 and all(type(part) is str for part in key))
    fields = memo.get(key) if cacheable else None
    if fields is None:
        fields = (*_classify(message, identifier, unit), _hash(message))
        if cacheable and len(memo) < 32:
            memo[key] = fields
    kind, peer, username, message_hash = fields
    return {**raw, "record_hash": _hash(_json(raw)), "message_hash": message_hash,
            "event_type": kind, "src_ip": peer, "ssh_user": username, "event_ts": at.timestamp()}


COLLABORATION_APP_ID = 0x524F5053


class TelemetryStore:
    """A filesystem-backed store; each operation owns its database connection."""

    _batch_writes = False  # Read-only team snapshots do not run the writer constructor.
    _window: WriteWindow | None = None
    _closed = False

    @property
    def batch_writes(self) -> bool:
        return self._batch_writes

    def __init__(self, path: str | Path, retention_days: int = 14, *, batch_writes: bool = False) -> None:
        if type(batch_writes) is not bool:
            raise ValueError("batch_writes must be a boolean")
        self._batch_writes = batch_writes
        if str(path) == ":memory:":
            raise ValueError("live telemetry requires a durable filesystem database")
        if isinstance(retention_days, bool) or not isinstance(retention_days, int) or retention_days < 1:
            raise ValueError("retention_days must be a positive integer")
        self.path = str(Path(path).expanduser().resolve())
        self.retention_days = retention_days
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        if batch_writes:
            WriteWindow.preflight(self.path)
        with self._connection(transaction=False) as db:
            if db.execute("PRAGMA application_id").fetchone()[0] == COLLABORATION_APP_ID:
                raise ValueError("isolated collaboration database")
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS sources (
                    source_id TEXT PRIMARY KEY, hostname TEXT NOT NULL,
                    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
                    last_event_at TEXT, last_error TEXT, status TEXT NOT NULL,
                    accepted_total INTEGER NOT NULL DEFAULT 0,
                    duplicate_total INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS batches (
                    source_id TEXT NOT NULL, batch_id TEXT NOT NULL, payload_hash TEXT NOT NULL,
                    received_at TEXT NOT NULL, record_count INTEGER NOT NULL,
                    response_json TEXT NOT NULL, PRIMARY KEY (source_id, batch_id)
                );
                CREATE TABLE IF NOT EXISTS event_receipts (
                    source_id TEXT NOT NULL, event_id TEXT NOT NULL, record_hash TEXT NOT NULL,
                    received_at TEXT NOT NULL, PRIMARY KEY (source_id, event_id)
                );
                CREATE TABLE IF NOT EXISTS events (
                    source_id TEXT NOT NULL, event_id TEXT NOT NULL, hostname TEXT NOT NULL,
                    timestamp TEXT NOT NULL, event_ts REAL NOT NULL, received_at TEXT NOT NULL,
                    event_type TEXT NOT NULL, src_ip TEXT, ssh_user TEXT,
                    record_json TEXT NOT NULL, incident_id TEXT,
                    PRIMARY KEY (source_id, event_id)
                );
                CREATE INDEX IF NOT EXISTS events_detection
                    ON events(source_id, src_ip, event_type, event_ts);
                CREATE INDEX IF NOT EXISTS events_paging
                    ON events(event_ts DESC, source_id, event_id);
                CREATE INDEX IF NOT EXISTS events_source_paging
                    ON events(source_id, event_ts DESC, event_id);
                CREATE INDEX IF NOT EXISTS events_username_paging
                    ON events(ssh_user, event_ts DESC, source_id, event_id);
                CREATE INDEX IF NOT EXISTS events_type_paging
                    ON events(event_type, event_ts DESC, source_id, event_id);
                -- The complete ordering above also covers timestamp retention.
                DROP INDEX IF EXISTS events_recent;
                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY, source_id TEXT NOT NULL,
                    hostname TEXT NOT NULL, src_ip TEXT NOT NULL,
                    title TEXT NOT NULL, status TEXT NOT NULL,
                    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
                    first_ts REAL NOT NULL, last_ts REAL NOT NULL,
                    failure_count INTEGER NOT NULL, created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL, merged_into TEXT
                );
                CREATE INDEX IF NOT EXISTS incidents_peer
                    ON incidents(source_id, src_ip, status, first_ts, last_ts);
                CREATE INDEX IF NOT EXISTS incidents_paging
                    ON incidents(last_ts DESC, incident_id) WHERE status!='merged';
                CREATE INDEX IF NOT EXISTS incidents_source_paging
                    ON incidents(source_id, last_ts DESC, incident_id) WHERE status!='merged';
                -- Across-source IP pivots must seek directly to a peer rather
                -- than scan every incident; raw events/evidence are untouched.
                CREATE INDEX IF NOT EXISTS incidents_ip_paging
                    ON incidents(src_ip, last_ts DESC, incident_id, first_ts) WHERE status!='merged';
                CREATE TABLE IF NOT EXISTS incident_evidence (
                    source_id TEXT NOT NULL, event_id TEXT NOT NULL,
                    incident_id TEXT NOT NULL REFERENCES incidents(incident_id),
                    event_ts REAL NOT NULL, snapshot_json TEXT NOT NULL,
                    PRIMARY KEY (source_id, event_id)
                );
                CREATE INDEX IF NOT EXISTS incident_evidence_incident
                    ON incident_evidence(incident_id, event_ts);
                CREATE TABLE IF NOT EXISTS maintenance (name TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE INDEX IF NOT EXISTS events_peer_detection
                    ON events(src_ip, event_ts, source_id, event_id);
                CREATE TABLE IF NOT EXISTS incident_sources (
                    incident_id TEXT NOT NULL REFERENCES incidents(incident_id),
                    source_id TEXT NOT NULL, hostname TEXT NOT NULL,
                    PRIMARY KEY (incident_id, source_id)
                );
                CREATE INDEX IF NOT EXISTS incident_sources_source ON incident_sources(source_id, incident_id);
                CREATE TABLE IF NOT EXISTS incident_rules (
                    incident_id TEXT NOT NULL REFERENCES incidents(incident_id),
                    rule_id TEXT NOT NULL, rule_version INTEGER NOT NULL,
                    window_seconds INTEGER NOT NULL, reason TEXT NOT NULL,
                    PRIMARY KEY (incident_id, rule_id)
                );
                CREATE TABLE IF NOT EXISTS incident_details (
                    incident_id TEXT PRIMARY KEY REFERENCES incidents(incident_id),
                    success_count INTEGER NOT NULL, evidence_count INTEGER NOT NULL,
                    username_count INTEGER NOT NULL, usernames_json TEXT NOT NULL
                );
                -- Absent row means pending. Additive so a rollback keeps working.
                CREATE TABLE IF NOT EXISTS incident_triage (
                    incident_id TEXT PRIMARY KEY REFERENCES incidents(incident_id),
                    state TEXT NOT NULL, state_ts REAL NOT NULL, state_at TEXT NOT NULL,
                    actor TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS incident_triage_log (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT NOT NULL REFERENCES incidents(incident_id),
                    at TEXT NOT NULL, ts REAL NOT NULL, actor TEXT NOT NULL,
                    from_state TEXT NOT NULL, to_state TEXT NOT NULL, cause TEXT NOT NULL,
                    note TEXT, reference TEXT
                );
                CREATE INDEX IF NOT EXISTS incident_triage_log_incident
                    ON incident_triage_log(incident_id, seq);
            """)
            db.executescript(collection.SCHEMA)
            db.executescript(scoring.SCHEMA)
            db.executescript(evidence_base.SCHEMA)
            db.executescript(notifications.SCHEMA)
        # Additive migration: old IDs, receipts and raw evidence remain intact.
        with self._connection(write=True) as db:
            source_totals.install(db)
            self._legacy_metadata(db, 16, startup=True)
        if batch_writes:
            self._window = WriteWindow(self.path)

    def close(self) -> None:
        """Stop callers first. Closing a batch writer releases its idle WAL connection."""
        if self._window is not None:
            self._window.close()
        self._closed = True

    def __enter__(self) -> TelemetryStore:
        if self._closed:
            raise sqlite3.ProgrammingError("telemetry store closed")
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    def _legacy_metadata(self, db, limit, *, startup=False):
        if db.execute("SELECT 1 FROM maintenance WHERE name='detection_metadata_v1'").fetchone():
            return True
        key = "detection_metadata_v1_progress"
        row = db.execute("SELECT value FROM maintenance WHERE name=?", (key,)).fetchone()
        last, end = json.loads(row[0]) if row else ("", db.execute(
            "SELECT coalesce(max(incident_id),'') FROM incidents").fetchone()[0])
        rows = db.execute("""SELECT incident_id,status FROM incidents
            WHERE incident_id>? AND incident_id<=? ORDER BY incident_id LIMIT ?""",
            (last, end, limit + 1)).fetchall()
        remaining = 256
        for identity, status in rows[:limit]:
            # New cases created during an upgrade already carry their own rules.
            if status != "merged" and not db.execute(
                    "SELECT 1 FROM incident_rules WHERE incident_id=? LIMIT 1", (identity,)).fetchone():
                if startup:
                    remaining -= len(db.execute(
                        "SELECT 1 FROM incident_evidence WHERE incident_id=? LIMIT ?",
                        (identity, remaining + 1)).fetchall())
                    if remaining < 0:
                        break
                self._record_rule(db, identity, RuleMatch("burst", 1, _WINDOW_SECONDS, [],
                    "同一来源、同一 IP，滚动 5 分钟内至少 3 条 SSH 认证失败日志。"))
                self._refresh_incident(db, identity)
            last = identity
        if remaining < 0 or len(rows) > limit:
            db.execute("INSERT OR REPLACE INTO maintenance VALUES(?,?)", (key, _json([last, end])))
            return False
        db.execute("DELETE FROM maintenance WHERE name=?", (key,))
        db.execute("INSERT INTO maintenance VALUES('detection_metadata_v1',?)", (_iso(_now()),))
        return True

    def backfill_legacy_metadata(self, limit=16):
        self._page(limit, 0)
        with self._connection(write=True, operation="legacy_metadata") as db:
            return self._legacy_metadata(db, limit)

    def _connection(self, *, write: bool = False, transaction: bool = True,
                    operation: str = "telemetry", search: bool = False) -> AbstractContextManager[sqlite3.Connection]:
        operation_db = self._operation(write, transaction, operation, search)
        if self._window is not None:
            return self._window.use(self.path, operation_db)
        return operation_db

    @contextmanager
    def _operation(self, write: bool, transaction: bool, operation: str, search: bool) -> Iterator[sqlite3.Connection]:
        if self._closed:
            raise sqlite3.ProgrammingError("telemetry store closed")
        started = time.monotonic()
        ready = worked = None
        outcome = "failed"
        deadline = _search_now() + _SEARCH_DEADLINE_SECONDS if search else None
        db = sqlite3.connect(self.path, timeout=_SEARCH_LOCK_WAIT_SECONDS if search else 30,
                             isolation_level=None, factory=_SearchConnection if search else sqlite3.Connection)
        db.row_factory = sqlite3.Row
        if search:
            db.search_deadline = deadline
            db.set_progress_handler(lambda: int(_search_now() >= deadline), _SEARCH_PROGRESS_STEPS)
        try:
            if self._window is not None:
                self._window.check_file(self.path)
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA synchronous=FULL")
            if transaction:
                db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            ready = time.monotonic()
            try:
                yield db
            finally:
                worked = time.monotonic()
            if search:
                db.check_search_deadline()
            if transaction:
                db.commit()
            outcome = "ok"
        except BaseException as exc:
            # An expired callback must not interrupt rollback/cleanup, and no
            # connection is shared with the collector or a subsequent request.
            if search:
                db.set_progress_handler(None, 0)
                db.search_deadline = None
            if transaction:
                db.rollback()
            if search and isinstance(exc, sqlite3.OperationalError) and (getattr(exc, "sqlite_errorcode", 0) & 255) in (
                    sqlite3.SQLITE_INTERRUPT, sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
                raise SearchQueryUnavailable("Filtered search is temporarily unavailable") from None
            raise
        finally:
            if search:
                db.set_progress_handler(None, 0)
                db.search_deadline = None
            db.close()
            finished = time.monotonic()
            if finished - started >= _SLOW_TRANSACTION_SECONDS:
                # Fixed operation labels and timings only: never SQL, evidence,
                # request parameters, credentials or exception messages.
                ready = finished if ready is None else ready
                worked = finished if worked is None else worked
                logger.warning("telemetry_db_slow operation=%s write=%s outcome=%s wait_ms=%d work_ms=%d finish_ms=%d",
                               operation, write, outcome, int((ready - started) * 1000),
                               int((worked - ready) * 1000), int((finished - worked) * 1000))

    def healthcheck(self) -> bool:
        try:
            with self._connection() as db:
                return db.execute("SELECT count(*) FROM sources").fetchone()[0] >= 0
        except sqlite3.Error:
            return False

    def run_notifications(self, sources, heartbeat_timeout=300, *, now=None, health=(), protected=lambda address: False,
                          wrong_logins=0, **kwargs):
        moment = _now().timestamp() if now is None else now
        pending = False
        try:
            pending = notifications.advance_briefing(self, moment)
        except sqlite3.Error:
            # A slow/unavailable historical query must not stall urgent delivery.
            with self._connection(write=True) as db:
                notifications._set(db, "briefing_error", "简报汇总暂时失败，将自动重试")
        failed = False
        try:    # On its own: trouble with the login lines must not hold up a notice about a full disk.
            with self._connection(write=True) as db:
                visitors.tick(db, moment, protected=protected, wrong_logins=wrong_logins)
        except Exception as error:
            logger.warning("notifications step=visitors error=%s", type(error).__name__)
            failed = True
        with self._connection(write=True) as db:
            health = [*health, *notifications.visitors_check(db, failed)]
            return {**notifications.tick(db, sources, heartbeat_timeout, moment, health=health, **kwargs),
                    "briefing_pending": pending}

    @staticmethod
    def _notification_kind(kind):
        if kind not in (None, "incident", "http_incident", "network_incident", "network_scan", "access", "network_collection",
                        "collection", "health", "briefing", "not_scans"):
            raise ValueError("invalid notification kind")

    def list_notifications(self, *, page=1, limit=20, unread=False, kind=None):
        if isinstance(page, bool) or not isinstance(page, int) or page < 1:
            raise ValueError("page must be a positive integer")
        self._page(limit, 0)
        self._notification_kind(kind)
        with self._connection() as db:
            return {**notifications.snapshot(db, page=page, limit=limit, unread=unread, kind=kind),
                    "late": notifications.is_late(db, _now().timestamp())}

    def unread_notifications(self):
        with self._connection() as db:
            return {**notifications.unread_counts(db), "late": notifications.is_late(db, _now().timestamp())}

    def read_all_notifications(self, upto, kind=None):
        if isinstance(upto, bool) or not isinstance(upto, int) or upto < 1:
            raise ValueError("expected a positive notification ID")
        self._notification_kind(kind)
        with self._connection(write=True) as db:
            return {"changed": notifications.read_all(db, upto, kind, _now().timestamp())}

    def read_notifications(self, ids):
        if not isinstance(ids, list) or not 1 <= len(ids) <= 100 or any(
                isinstance(item, bool) or not isinstance(item, int) or item < 1 for item in ids):
            raise ValueError("expected 1–100 positive notification IDs")
        with self._connection(write=True) as db:
            changed = db.execute("UPDATE notification_inbox SET read_at=? WHERE read_at IS NULL AND id IN ("
                                 + ",".join("?" for _ in ids) + ")", (_now().timestamp(), *ids)).rowcount
        return {"changed": changed}

    def ingest(self, source_id: str, hostname: str, batch_id: str,
               records: list[dict[str, Any]], error: str | None = None, *,
               reports: list[dict[str, Any]] | None = None, collected_at: str | None = None) -> dict[str, Any]:
        """Commit one batch. ``reports`` and ``collected_at`` feed collection
        integrity; they are not part of the batch's idempotency hash, so a batch
        replayed from an older collector's spool is still recognised."""
        source_id = _bounded_text(source_id, "source_id", 128)
        hostname = _bounded_text(hostname, "hostname", 255)
        batch_id = _bounded_text(batch_id, "batch_id", 256)
        if not isinstance(records, list) or len(records) > 500:
            raise ValueError("records must be a list of at most 500 objects")
        if error is not None:
            error = _bounded_text(error, "error", 8192, empty=True) or None
        now = _now()
        received_at = _iso(now)
        memo = {} if self.batch_writes else None
        normalized = [_normalize(record, now, memo=memo) for record in records]
        latest = max((record["timestamp"] for record in normalized), default=None)
        # Bind receipts to normalized raw input, not classifier output. A later
        # parser release must still acknowledge an already committed batch.
        payload_hash = _hash(_json({"hostname": hostname,
                                   "record_hashes": [record["record_hash"] for record in normalized],
                                   "error": error}))
        batch = None
        if self.batch_writes:
            batch = EventBatch(source_id, hostname, received_at, normalized, _json)
        with self._connection(write=True, operation="ingest") as db:
            receipt = db.execute("SELECT payload_hash,response_json FROM batches WHERE source_id=? AND batch_id=?",
                                 (source_id, batch_id)).fetchone()
            if receipt and receipt["payload_hash"] != payload_hash:
                raise ValueError("batch_id was already used for different content")
            # The schema only changes collection intervals in record_batch and
            # the cleanup marker in _cleanup. Read both under BEGIN IMMEDIATE,
            # together with the prior source, before either can run.
            if batch is not None and not receipt:
                previous = db.execute("""SELECT first_seen,last_seen,last_event_at,
                    EXISTS(SELECT 1 FROM collection_issues WHERE source_id=? AND ended_at IS NULL) AS has_open,
                    (SELECT value FROM maintenance WHERE name='last_cleanup') AS cleanup_day
                    FROM sources WHERE source_id=?""", (source_id, source_id)).fetchone()
            else:
                previous = db.execute("SELECT first_seen,last_seen,last_event_at FROM sources WHERE source_id=?",
                                      (source_id,)).fetchone()
            # An existing source can be updated once, after receipt
            # reconciliation but before detection needs the latest hostname.
            combined = batch is not None and previous is not None and not receipt
            status = "error" if error else "ok"
            # A delivery that is stored already is no contact. If its confirmation never arrives, it comes again and
            # again, nothing new is collected, and that has to be seen.
            contact = previous["last_seen"] if receipt and previous is not None else received_at
            if not combined:
                saved = db.execute("""INSERT INTO sources(source_id,hostname,first_seen,last_seen,last_error,status)
                    VALUES(?,?,?,?,?,?) ON CONFLICT(source_id) DO UPDATE SET
                    hostname=excluded.hostname,last_seen=excluded.last_seen,
                    last_error=excluded.last_error,status=excluded.status""",
                    (source_id, hostname, received_at, contact, error, status))
                if batch is not None and saved.rowcount != 1:
                    raise sqlite3.IntegrityError("missing source")
            if receipt:
                original = json.loads(receipt["response_json"])
                saved = db.execute("UPDATE sources SET duplicate_total=duplicate_total+? WHERE source_id=?",
                                   (len(records), source_id))
                if batch is not None and saved.rowcount != 1:
                    raise sqlite3.IntegrityError("missing source update")
                return {**original, "accepted": 0, "duplicates": len(records),
                        "incident_ids": sorted({self._canonical_incident(db, item) for item in original["incident_ids"]}),
                        "replayed_batch": True, "last_seen": received_at}

            if batch is not None:
                inserted = batch.write(db)
                accepted = len(inserted)
                duplicates = len(normalized) - accepted
                detection_rows = [s for s in inserted
                                  if s["src_ip"] is not None and s["event_type"] in (*_FAILURE_TYPES, *_SUCCESS_TYPES)]
            else:
                accepted = duplicates = 0
                detection_rows: list[dict[str, Any]] = []
                for record in normalized:
                    prior = db.execute("SELECT record_hash FROM event_receipts WHERE source_id=? AND event_id=?",
                                       (source_id, record["event_id"])).fetchone()
                    if prior:
                        if prior["record_hash"] != record["record_hash"]:
                            raise ValueError("event_id was already used for different content")
                        duplicates += 1
                        continue
                    db.execute("INSERT INTO event_receipts VALUES(?,?,?,?)",
                               (source_id, record["event_id"], record["record_hash"], received_at))
                    snapshot = {**record, "source_id": source_id, "hostname": hostname,
                                "received_at": received_at}
                    db.execute("""INSERT INTO events(source_id,event_id,hostname,timestamp,event_ts,
                        received_at,event_type,src_ip,ssh_user,record_json) VALUES(?,?,?,?,?,?,?,?,?,?)""",
                        (source_id, record["event_id"], hostname, record["timestamp"], record["event_ts"],
                         received_at, record["event_type"], record["src_ip"], record["ssh_user"], _json(snapshot)))
                    accepted += 1
                    if record["event_type"] in (*_FAILURE_TYPES, *_SUCCESS_TYPES) and record["src_ip"] is not None:
                        detection_rows.append(snapshot)
            if combined:
                saved = db.execute("""UPDATE sources SET hostname=?,last_seen=?,last_error=?,status=?,
                    accepted_total=accepted_total+?,duplicate_total=duplicate_total+?,last_event_at=CASE
                    WHEN last_event_at IS NULL OR last_event_at < ? THEN ? ELSE last_event_at END
                    WHERE source_id=?""",
                    (hostname, received_at, error, status, accepted, duplicates, latest, latest, source_id))
                if saved.rowcount != 1:
                    raise sqlite3.IntegrityError("missing source update")
            incident_ids = self._detect_advanced(db, detection_rows, received_at)
            # Out-of-order input can join two prior windows. Return canonical IDs.
            incident_ids = {self._canonical_incident(db, item) for item in incident_ids}
            for incident_id in incident_ids:
                self._refresh_incident(db, incident_id)
                notifications.incident(db, incident_id, now.timestamp())
            if not combined:
                saved = db.execute("""UPDATE sources SET accepted_total=accepted_total+?,
                    duplicate_total=duplicate_total+?, last_event_at=CASE
                    WHEN last_event_at IS NULL OR last_event_at < ? THEN ? ELSE last_event_at END
                    WHERE source_id=?""", (accepted, duplicates, latest, latest, source_id))
                if batch is not None and saved.rowcount != 1:
                    raise sqlite3.IntegrityError("missing source update")
            result = {"source_id": source_id, "batch_id": batch_id, "durable": True,
                      "accepted": accepted, "duplicates": duplicates,
                      "incident_ids": sorted(incident_ids), "last_seen": received_at,
                      "replayed_batch": False}
            saved = db.execute("INSERT INTO batches VALUES(?,?,?,?,?,?)",
                               (source_id, batch_id, payload_hash, received_at, len(records), _json(result)))
            if batch is not None and saved.rowcount != 1:
                raise sqlite3.IntegrityError("missing batch receipt")
            collection.record_batch(db, source_id=source_id, batch_id=batch_id, received_at=received_at,
                                    previous=previous, reports=reports or [],
                                    record_times=[record["timestamp"] for record in normalized],
                                    collected_at=collected_at, batched=batch is not None)
            day = received_at[:10]
            if combined:
                cleaned = previous["cleanup_day"]
            else:
                row = db.execute("SELECT value FROM maintenance WHERE name='last_cleanup'").fetchone()
                cleaned = row[0] if row else None
            if cleaned != day:
                self._cleanup(db, now, limit=_INGEST_CLEANUP_LIMIT)
            return result

    @staticmethod
    def _canonical_incident(db: sqlite3.Connection, incident_id: str) -> str:
        while True:
            row = db.execute("SELECT merged_into FROM incidents WHERE incident_id=?", (incident_id,)).fetchone()
            if not row or not row[0]:
                return incident_id
            incident_id = row[0]

    @staticmethod
    def _record_rule(db: sqlite3.Connection, incident_id: str, match: RuleMatch) -> None:
        db.execute("""INSERT INTO incident_rules VALUES(?,?,?,?,?)
            ON CONFLICT(incident_id,rule_id) DO UPDATE SET rule_version=excluded.rule_version,
            window_seconds=excluded.window_seconds,reason=excluded.reason""",
            (incident_id, match.rule_id, match.rule_version, match.window_seconds, match.reason))

    @staticmethod
    def _merge_incident(db: sqlite3.Connection, target: str, other: str, now: str) -> None:
        if target == other:
            return
        # Evidence has an incident index; raw events do not. Resolve just the
        # other incident's keys before reparenting, including expired evidence
        # whose raw row no longer exists. Never scan all retained log payloads.
        db.execute("""UPDATE events SET incident_id=? WHERE incident_id=?
            AND (source_id,event_id) IN (
                SELECT source_id,event_id FROM incident_evidence WHERE incident_id=?)""", (target, other, other))
        db.execute("UPDATE incident_evidence SET incident_id=? WHERE incident_id=?", (target, other))
        db.execute("""INSERT OR IGNORE INTO incident_rules
            SELECT ?,rule_id,rule_version,window_seconds,reason FROM incident_rules WHERE incident_id=?""", (target, other))
        db.execute("UPDATE incidents SET status='merged',merged_into=?,updated_at=? WHERE incident_id=?",
                   (target, now, other))
        # A merge must never hide unhandled activity behind a handled identity.
        absorbed = TelemetryStore._triage_state(db, other)
        current = TelemetryStore._triage_state(db, target)
        # A model decision covers one evidence revision only, even if the
        # survivor and the absorbed incident were both previously resolved.
        if ((current == "resolved" and TelemetryStore._ai_resolved(db, target))
                or (absorbed == "resolved" and TelemetryStore._ai_resolved(db, other))):
            absorbed = "pending"
        if _TRIAGE_RANK[absorbed] < _TRIAGE_RANK[current]:
            TelemetryStore._set_triage(db, target, absorbed, now, actor="system", cause="merge", reference=other)

    @staticmethod
    def _ai_resolved(db: sqlite3.Connection, incident_id: str) -> bool:
        # An operator name is not proof of an automatic disposition.
        row = db.execute("""SELECT cause, to_state FROM incident_triage_log
            WHERE incident_id=? ORDER BY seq DESC LIMIT 1""", (incident_id,)).fetchone()
        return bool(row and row["cause"] == "ai" and row["to_state"] == "resolved")

    @staticmethod
    def _triage_state(db: sqlite3.Connection, incident_id: str) -> str:
        row = db.execute("SELECT state FROM incident_triage WHERE incident_id=?", (incident_id,)).fetchone()
        return row[0] if row else "pending"

    @staticmethod
    def _set_triage(db: sqlite3.Connection, incident_id: str, state: str, now: str, *, actor: str,
                    cause: str, note: str | None = None, reference: str | None = None) -> bool:
        previous = TelemetryStore._triage_state(db, incident_id)
        if previous == state:
            return False
        stamp = datetime.fromisoformat(now.replace("Z", "+00:00")).timestamp()
        db.execute("""INSERT INTO incident_triage VALUES(?,?,?,?,?) ON CONFLICT(incident_id) DO UPDATE SET
            state=excluded.state,state_ts=excluded.state_ts,state_at=excluded.state_at,actor=excluded.actor""",
            (incident_id, state, stamp, now, actor))
        db.execute("""INSERT INTO incident_triage_log(incident_id,at,ts,actor,from_state,to_state,cause,note,reference)
            VALUES(?,?,?,?,?,?,?,?,?)""", (incident_id, now, stamp, actor, previous, state, cause, note, reference))
        # The collaboration reader can overlay read-only evidence. Human
        # triage and its compatibility timestamp always belong to main.
        db.execute("UPDATE main.incidents SET updated_at=? WHERE incident_id=?", (now, incident_id))
        return True

    def _refresh_incident(self, db: sqlite3.Connection, incident_id: str) -> None:
        # Counts cover retained evidence, including after raw-event expiry.
        case = evidence_base.read(db, incident_id, keep=True)
        if case is None:
            row = db.execute("SELECT source_id,hostname FROM incidents WHERE incident_id=?", (incident_id,)).fetchone()
            db.execute("INSERT OR IGNORE INTO incident_sources VALUES(?,?,?)", (incident_id, row[0], row[1]))
            return
        db.execute("INSERT OR REPLACE INTO incident_details VALUES(?,?,?,?,?)",
                   (incident_id, case.successes, case.lines, len(case.users), _json(sorted(case.users)[:100])))
        db.execute("DELETE FROM incident_sources WHERE incident_id=?", (incident_id,))
        db.executemany("INSERT INTO incident_sources VALUES(?,?,?)",
                       [(incident_id, source, host) for source, host in case.hosts.items()])
        db.execute("""UPDATE incidents SET failure_count=?,first_ts=?,last_ts=?,first_seen=?,last_seen=?
            WHERE incident_id=?""", (case.failures, case.first, case.last,
            _iso(datetime.fromtimestamp(case.first, timezone.utc)), _iso(datetime.fromtimestamp(case.last, timezone.utc)), incident_id))
        self._refresh_score(db, incident_id, case)

    @staticmethod
    def _refresh_score(db: sqlite3.Connection, incident_id: str, case=None) -> None:
        if scoring.refresh(db, incident_id, case) == 0:
            # This is a derived rule projection, not evidence or an operator
            # decision. An old preauth-only match must not keep severity=high
            # after its success weight has been corrected.
            db.execute("DELETE FROM incident_rules WHERE incident_id=? AND rule_id='success_after_failures'",
                       (incident_id,))

    def backfill_scores(self, limit: int = 100) -> dict[str, Any]:
        """One bounded transaction, repeatable between live batches.

        Startup and GET requests never rescan historical evidence. An incident
        without evidence remains visibly unscored instead of receiving a zero.
        """
        self._page(limit, 0)
        with self._connection(write=True) as db:
            rows = db.execute(f"""SELECT incidents.incident_id {_INCIDENT_FROM}
                WHERE incidents.status!='merged' AND incident_scores.incident_id IS NULL
                AND EXISTS (SELECT 1 FROM incident_evidence
                    WHERE incident_evidence.incident_id=incidents.incident_id)
                ORDER BY incidents.last_ts DESC,incidents.incident_id LIMIT ?""", (limit,)).fetchall()
            for row in rows:
                self._refresh_score(db, row[0])
        return {"scored": len(rows), "limit": limit, "version": scoring.VERSION}

    def _apply_match(self, db: sqlite3.Connection, match: RuleMatch, now: str) -> str:
        evidence = match.evidence
        first = min(evidence, key=lambda row: (row["event_ts"], row["source_id"], row["event_id"]))
        new, linked = [], set()
        for row in evidence:
            prior = db.execute("SELECT incident_id FROM incident_evidence WHERE source_id=? AND event_id=?",
                               (row["source_id"], row["event_id"])).fetchone()
            if prior:
                linked.add(prior[0])
            # In a long attack nearly all lines are linked already. Writing them
            # again would rewrite two hours of raw events at every delivery.
            if not prior or row["incident_id"] != prior[0]:
                new.append(row)
        linked = {self._canonical_incident(db, item) for item in linked}
        if linked:
            # Preserve the oldest existing identity. Old batch acknowledgments
            # continue resolving through merged_into, even after restart.
            incident_id = min(linked, key=lambda item: tuple(db.execute(
                "SELECT created_at,incident_id FROM incidents WHERE incident_id=?", (item,)).fetchone()))
            for other in linked - {incident_id}:
                self._merge_incident(db, incident_id, other, now)
        else:
            incident_id = "SSH-" + uuid.uuid4().hex
            timestamp = _iso(datetime.fromtimestamp(first["event_ts"], timezone.utc))
            db.execute("""INSERT INTO incidents(incident_id,source_id,hostname,src_ip,title,status,first_seen,
                last_seen,first_ts,last_ts,failure_count,created_at,updated_at,merged_into)
                VALUES(?,?,?,?,?,'open',?,?,?,?,0,?,?,NULL)""",
                (incident_id, first["source_id"], first["hostname"], first["src_ip"],
                 f"SSH authentication activity from {first['src_ip']}", timestamp, timestamp,
                 first["event_ts"], first["event_ts"], now, now))
        newest = None
        for row in new:
            added = db.execute("INSERT OR IGNORE INTO incident_evidence VALUES(?,?,?,?,?)",
                               (row["source_id"], row["event_id"], incident_id, row["event_ts"], row["record_json"])).rowcount
            db.execute("UPDATE events SET incident_id=? WHERE source_id=? AND event_id=?",
                       (incident_id, row["source_id"], row["event_id"]))
            if added and (newest is None or row["event_ts"] > newest["event_ts"]):
                newest = row
        self._record_rule(db, incident_id, match)
        db.execute("UPDATE incidents SET updated_at=? WHERE incident_id=?", (now, incident_id))
        if newest is not None:
            # Preserve an operator's handling of late events. An automatic
            # disposition is invalidated by *any* previously unseen evidence.
            triage = db.execute("SELECT state,state_ts FROM incident_triage WHERE incident_id=?", (incident_id,)).fetchone()
            if triage and triage["state"] == "resolved" and (
                    newest["event_ts"] > triage["state_ts"] or self._ai_resolved(db, incident_id)):
                self._set_triage(db, incident_id, "pending", now, actor="system", cause="evidence",
                                 reference=_json({"source_id": newest["source_id"], "event_id": newest["event_id"]}))
        return incident_id

    def _detect_advanced(self, db: sqlite3.Connection, triggers: list[dict[str, Any]], now: str) -> set[str]:
        by_peer: dict[str, list[dict[str, Any]]] = {}
        for row in triggers:
            by_peer.setdefault(row["src_ip"], []).append(row)
        changed: set[str] = set()
        for peer, rows in by_peer.items():
            # Only fetch the affected peer's temporal neighbourhoods. Separate
            # distant late arrivals instead of querying all intervening history.
            intervals: list[list[float]] = []
            for at in sorted(row["event_ts"] for row in rows):
                left, right = at - MAX_WINDOW_SECONDS, at + MAX_WINDOW_SECONDS
                if intervals and left <= intervals[-1][1]:
                    intervals[-1][1] = max(intervals[-1][1], right)
                else:
                    intervals.append([left, right])
            keys = {(row["source_id"], row["event_id"]) for row in rows}
            for left, right in intervals:
                candidates = [dict(row) for row in db.execute(f"""SELECT * FROM events
                    WHERE src_ip=? AND event_ts BETWEEN ? AND ? AND event_type IN ({_FAILURE_SQL},?,?)
                    ORDER BY event_ts,source_id,event_id""", (peer, left, right, *_FAILURE_TYPES, *_SUCCESS_TYPES))]
                for match in detect_matches(candidates, keys, include_burst=True):
                    changed.add(self._apply_match(db, match, now))
        return {self._canonical_incident(db, item) for item in changed}

    def rebuild_detections(self) -> dict[str, int]:
        """Re-evaluate retained raw rows transactionally; never replay ingestion.

        This explicit maintenance operation keeps all raw data and receipts,
        retains old incident identities (including merged aliases), and adds
        evidence only. Expired raw rows cannot be reconstructed from this call.
        """
        with self._connection(write=True) as db:
            before = [db.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
                      for table in ("incidents", "incident_evidence")]
            merged_before = db.execute("SELECT count(*) FROM incidents WHERE status='merged'").fetchone()[0]
            evaluated = 0
            now = _iso(_now())
            peers = db.execute(f"""SELECT DISTINCT src_ip FROM events WHERE src_ip IS NOT NULL
                AND event_type IN ({_FAILURE_SQL},?,?)""", (*_FAILURE_TYPES, *_SUCCESS_TYPES)).fetchall()
            for peer in peers:
                rows = [dict(row) for row in db.execute(f"""SELECT * FROM events WHERE src_ip=?
                    AND event_type IN ({_FAILURE_SQL},?,?) ORDER BY event_ts,source_id,event_id""",
                    (peer[0], *_FAILURE_TYPES, *_SUCCESS_TYPES))]
                evaluated += len(rows)
                changed = set()
                keys = {(row["source_id"], row["event_id"]) for row in rows}
                for match in detect_matches(rows, keys, include_burst=True):
                    changed.add(self._apply_match(db, match, now))
                for incident_id in {self._canonical_incident(db, item) for item in changed}:
                    self._refresh_incident(db, incident_id)
            return {"events_evaluated": evaluated,
                    "incidents_created": db.execute("SELECT count(*) FROM incidents").fetchone()[0] - before[0],
                    "incidents_merged": db.execute("SELECT count(*) FROM incidents WHERE status='merged'").fetchone()[0] - merged_before,
                    "evidence_added": db.execute("SELECT count(*) FROM incident_evidence").fetchone()[0] - before[1]}

    @staticmethod
    def _page(limit: int, offset: int) -> None:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 200:
            raise ValueError("limit must be between 1 and 200")
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise ValueError("offset must be a nonnegative integer")

    @staticmethod
    def _event(record: dict[str, Any]) -> dict[str, Any]:
        return {**record, "event_kind": record["event_type"], "peer_ip": record["src_ip"],
                "username": record["ssh_user"]}

    def _events(self, db: sqlite3.Connection, source_id: str | None,
                limit: int, offset: int, **filters) -> list[dict[str, Any]]:
        where, params = self._event_filter(source_id, **filters)
        rows = db.execute(f"SELECT record_json,incident_id FROM events {where} ORDER BY event_ts DESC,source_id,event_id LIMIT ? OFFSET ?",
                          (*params, limit, offset)).fetchall()
        return [self._event({**json.loads(row["record_json"]), "incident_id": row["incident_id"]}) for row in rows]

    def list_events(self, source_id: str | None = None, limit: int = 100, offset: int = 0, **filters) -> list[dict[str, Any]]:
        self._page(limit, offset)
        with self._connection(search=self._has_search(filters)) as db:
            return self._events(db, source_id, limit, offset, **filters)

    @staticmethod
    def _has_search(filters: dict) -> bool:
        return any(filters.get(key) is not None for key in ("ip", "start", "end", "username", "event_type", "q"))

    @staticmethod
    def _search_ip(value: str | None) -> str | None:
        if value is None:
            return None
        if not isinstance(value, str) or not value or len(value) > 64 or "%" in value:
            raise ValueError("Search requires a complete IP without a zone identifier")
        return str(ipaddress.ip_address(value))

    @staticmethod
    def _search_times(start: str | None, end: str | None) -> tuple[float | None, float | None]:
        times = []
        for value in (start, end):
            if value is None:
                times.append(None)
                continue
            if not isinstance(value, str) or not value or len(value) > 64:
                raise ValueError("Invalid search time")
            moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if moment.tzinfo is None or moment.utcoffset() is None:
                raise ValueError("Search time requires timezone")
            times.append(moment.timestamp())
        if times[0] is not None and times[1] is not None and times[0] > times[1]:
            raise ValueError("Search start must precede end")
        return times[0], times[1]

    @staticmethod
    def _event_filter(source_id=None, *, ip=None, username=None, event_type=None,
                      q=None, start=None, end=None, snapshot=None):
        clauses, params = [], []
        ip = TelemetryStore._search_ip(ip)
        start_ts, end_ts = TelemetryStore._search_times(start, end)
        for column, value in (("source_id", source_id), ("src_ip", ip),
                              ("ssh_user", username), ("event_type", event_type)):
            if value is not None:
                if not isinstance(value, str) or not value or len(value) > 256:
                    raise ValueError("Invalid search value")
                clauses.append(column + "=?")
                params.append(value)
        for value, operator in ((start_ts, ">="), (end_ts, "<=")):
            if value is not None:
                clauses.append("event_ts" + operator + "?")
                params.append(value)
        if q is not None:
            if not isinstance(q, str) or not 1 <= len(q) <= 256:
                raise ValueError("Invalid keyword")
            clauses.append("instr(json_extract(record_json,'$.message'),?)>0")
            params.append(q)
        if snapshot is not None:
            if not isinstance(snapshot, str) or not re.fullmatch(r"r1:[0-9]{1,19}", snapshot):
                raise ValueError("Invalid snapshot")
            bound = int(snapshot[3:])
            if bound > 9223372036854775807:
                raise ValueError("Invalid snapshot")
            clauses.append("EXISTS (SELECT 1 FROM event_receipts r WHERE r.source_id=events.source_id AND r.event_id=events.event_id AND r.rowid<=?)")
            params.append(bound)
        return ("WHERE " + " AND ".join(clauses) if clauses else ""), params

    @staticmethod
    def _pagination(total: int, limit: int, page: int) -> dict[str, int]:
        total_pages = max(1, (total + limit - 1) // limit)
        page = min(page, total_pages)
        return {"total": total, "total_pages": total_pages, "page": page,
                "limit": limit, "offset": (page - 1) * limit}

    def _page_number(self, limit: int, page: int) -> None:
        self._page(limit, 0)
        if isinstance(page, bool) or not isinstance(page, int) or page < 1:
            raise ValueError("page must be a positive integer")

    def paginate_events(self, source_id: str | None = None, limit: int = 100,
                        page: int = 1, **filters) -> dict[str, Any]:
        """Count and read one page from the same SQLite snapshot.

        The ordering indexes let SQLite skip old rows without sorting or loading
        their JSON. Page numbers beyond the available range resolve to the last
        page, including when retention removed rows since the previous request.
        """
        self._page_number(limit, page)
        where, params = self._event_filter(source_id, **filters)
        # The running totals know a plain global or source-only count. Until they
        # are filled, use the covering index without journal cursor IDs, which can
        # dominate the paging indexes' size. SQLite may otherwise choose the
        # two-column cursor primary key, which is expensive to read cold despite
        # having fewer indexed columns.
        plain_count = all(value is None for name, value in filters.items() if name != "snapshot")
        count_table = "events INDEXED BY events_detection" if plain_count else "events"
        with self._connection(operation="event_page", search=self._has_search(filters)) as db:
            # This first read pins the transaction for both counts and items.
            # Receipts outlive raw retention and append monotonically, including
            # arrivals whose event timestamps are older than this view.
            head = db.execute("SELECT coalesce(max(rowid),0) FROM event_receipts").fetchone()[0]
            stored = source_totals.total(db, source_id) if plain_count else None
            snapshot = filters.get("snapshot")
            if snapshot is None:
                snapshot = "r1:" + str(head)
                bound = head
            else:
                bound = int(snapshot[3:])  # Validated by _event_filter above.
            if bound == 0:
                total = 0
            elif bound >= head:
                # No receipt falls outside this view yet. The current read
                # transaction excludes concurrent arrivals without a row lookup.
                filters = {**filters, "snapshot": None}
                where, params = self._event_filter(source_id, **filters)
                # A bare COUNT(*) uses SQLite's own index shortcut even with
                # INDEXED BY. WHERE 1 retains the chosen compact scan instead.
                total = stored if stored is not None else db.execute(
                    f"SELECT count(*) FROM {count_table} {where or 'WHERE 1'}", params).fetchone()[0]
            elif head - bound <= _SNAPSHOT_COUNT_TAIL_LIMIT:
                # Count all matching retained rows, then subtract only matching
                # arrivals after the boundary. Both counts see the same read
                # transaction; expired rows and other sources subtract nothing.
                base_where, base_params = self._event_filter(source_id, **{**filters, "snapshot": None})
                retained = stored if stored is not None else db.execute(
                    f"SELECT count(*) FROM {count_table} {base_where or 'WHERE 1'}", base_params).fetchone()[0]
                extra = " AND " + base_where.removeprefix("WHERE ") if base_where else ""
                # Force the rowid range and loop order: a source equality must
                # not switch this to scanning that source's entire receipt index.
                newer = db.execute(f"""SELECT count(*) FROM event_receipts r NOT INDEXED
                    CROSS JOIN events USING(source_id,event_id)
                    WHERE r.rowid>? {extra}""", (bound, *base_params)).fetchone()[0]
                total = retained - newer
            else:
                # Old views must not build or scan an unbounded receipt tail.
                total = db.execute(f"SELECT count(*) FROM events {where}", params).fetchone()[0]
            pagination = self._pagination(total, limit, page)
            items = self._events(db, source_id, limit, pagination["offset"], **filters) if total else []
            return {"items": items, **pagination, "snapshot": snapshot}

    def _incidents(self, db: sqlite3.Connection, source_id: str | None,
                   limit: int, offset: int, *, include_evidence: bool = True,
                   incident_id: str | None = None, triage: str | None = None,
                   focus: str = "all", sort: str = "recent", ip: str | None = None,
                   start: str | None = None, end: str | None = None) -> list[dict[str, Any]]:
        where, params = self._incident_filter(source_id, triage, focus, ip=ip, start=start, end=end)
        order = self._incident_order(sort)
        if incident_id is not None:
            where += " AND incidents.incident_id=?"
            params += (incident_id,)
        rows = db.execute(f"""SELECT incidents.*,{_TRIAGE_STATE} AS triage_status,
            incident_triage.state_at AS triage_updated_at {_INCIDENT_FROM}
            WHERE incidents.status!='merged' {where} ORDER BY {order} LIMIT ? OFFSET ?""",
            (*params, limit, offset)).fetchall()
        result = []
        for row in rows:
            evidence = db.execute("SELECT source_id,event_id,snapshot_json FROM incident_evidence WHERE incident_id=? ORDER BY event_ts,source_id,event_id LIMIT ?",
                                  (row["incident_id"], _EVIDENCE_RESPONSE_LIMIT)).fetchall() if include_evidence else []
            sources = db.execute("SELECT source_id,hostname FROM incident_sources WHERE incident_id=? ORDER BY source_id", (row["incident_id"],)).fetchall()
            rules = [dict(rule) for rule in db.execute("SELECT rule_id,rule_version,window_seconds,reason FROM incident_rules WHERE incident_id=? ORDER BY rule_id", (row["incident_id"],))]
            detail = db.execute("SELECT * FROM incident_details WHERE incident_id=?", (row["incident_id"],)).fetchone()
            count = detail["evidence_count"] if detail else row["failure_count"]
            usernames = json.loads(detail["usernames_json"]) if detail else []
            result.append({**dict(row), "peer_ip": row["src_ip"],
                           "assessment": scoring.read(db, row["incident_id"]),
                           "severity": "high" if any(rule["rule_id"] == "success_after_failures" for rule in rules) else "medium",
                           "source_ids": [source["source_id"] for source in sources] or [row["source_id"]],
                           "hostnames": [source["hostname"] for source in sources] or [row["hostname"]],
                           "rules": rules, "success_count": detail["success_count"] if detail else 0,
                           "username_count": detail["username_count"] if detail else 0,
                           "usernames": usernames, "usernames_truncated": bool(detail and detail["username_count"] > len(usernames)),
                           "evidence_count": count,
                           "evidence_truncated": count > len(evidence),
                           "evidence_refs": [{"source_id": item["source_id"], "event_id": item["event_id"]} for item in evidence],
                           "event_ids": [item["event_id"] for item in evidence],
                           "evidence_snapshots": [self._event(json.loads(item["snapshot_json"])) for item in evidence]})
        return result

    @staticmethod
    def _incident_filter(source_id: str | None, triage: str | None = None,
                         focus: str = "all", *, ip: str | None = None,
                         start: str | None = None, end: str | None = None) -> tuple[str, tuple]:
        where, params = "", ()
        peer = TelemetryStore._search_ip(ip)
        start_ts, end_ts = TelemetryStore._search_times(start, end)
        if peer is not None:
            where += " AND incidents.src_ip=?"
            params += (peer,)
        # Match a retained evidence interval that intersects the query window,
        # including either boundary; do not filter by processing/triage times.
        for column, value, operator in (("last_ts", start_ts, ">="), ("first_ts", end_ts, "<=")):
            if value is not None:
                where += " AND incidents." + column + operator + "?"
                params += (value,)
        if source_id is not None:
            if peer is not None:
                # With a selective peer seek, check each matching incident's
                # membership instead of materializing a source's whole history.
                where += " AND (incidents.source_id=? OR EXISTS (SELECT 1 FROM incident_sources WHERE incident_id=incidents.incident_id AND source_id=?))"
            else:
                where += " AND (incidents.source_id=? OR incidents.incident_id IN (SELECT incident_id FROM incident_sources WHERE source_id=?))"
            params += (source_id, source_id)
        if triage is not None and triage != "all":
            if triage not in TRIAGE_STATES:
                raise ValueError("triage must be pending, acknowledged, resolved or all")
            where += f" AND {_TRIAGE_STATE}=?"
            params += (triage,)
        if focus not in ("all", "attention", "low", "unscored"):
            raise ValueError("focus must be all, attention, low or unscored")
        if focus == "attention":
            # Unknown is never silently treated as low risk.
            where += " AND (incident_scores.surfaced=1 OR incident_scores.incident_id IS NULL)"
        elif focus == "low":
            where += " AND incident_scores.surfaced=0"
        elif focus == "unscored":
            where += " AND incident_scores.incident_id IS NULL"
        return where, params

    @staticmethod
    def _incident_order(sort: str) -> str:
        if sort not in ("recent", "score"):
            raise ValueError("sort must be recent or score")
        recent = "incidents.last_ts DESC,incidents.incident_id"
        # Unscored history stays visible until explicitly backfilled.
        return ("(incident_scores.incident_id IS NULL) DESC,incident_scores.score DESC," + recent
                if sort == "score" else recent)

    def _score_counts(self, db: sqlite3.Connection, source_id: str | None,
                      triage: str | None, **search) -> dict[str, int]:
        where, params = self._incident_filter(source_id, triage, **search)
        counts = {"attention": 0, "low": 0, "unscored": 0, "total": 0}
        for state, count in db.execute(f"""SELECT CASE
            WHEN incident_scores.incident_id IS NULL THEN 'unscored'
            WHEN incident_scores.surfaced=1 THEN 'attention' ELSE 'low' END AS bucket,count(*)
            {_INCIDENT_FROM} WHERE incidents.status!='merged' {where} GROUP BY bucket""", params):
            counts[state] = count
        counts["total"] = counts["attention"] + counts["low"] + counts["unscored"]
        return counts

    def count_incidents(self) -> int:
        with self._connection() as db:
            return db.execute("SELECT count(*) FROM incidents WHERE status!='merged'").fetchone()[0]

    def _triage_counts(self, db: sqlite3.Connection, source_id: str | None, **search) -> dict[str, int]:
        where, params = self._incident_filter(source_id, **search)
        counts = {state: 0 for state in TRIAGE_STATES}
        for state, total in db.execute(f"""SELECT {_TRIAGE_STATE} AS state,count(*) {_INCIDENT_FROM}
                WHERE incidents.status!='merged' {where} GROUP BY state""", params):
            counts[state] = total
        counts["total"] = sum(counts.values())
        return counts

    def triage_counts(self, source_id: str | None = None) -> dict[str, int]:
        with self._connection() as db:
            return self._triage_counts(db, source_id)

    def get_incident(self, incident_id: str) -> dict[str, Any] | None:
        with self._connection() as db:
            canonical = self._canonical_incident(db, incident_id)
            rows = self._incidents(db, None, 1, 0, include_evidence=False, incident_id=canonical)
            if not rows:
                return None
            log = [dict(row) for row in db.execute("""SELECT seq,at,actor,from_state,to_state,cause,note,reference
                FROM incident_triage_log WHERE incident_id=? ORDER BY seq DESC LIMIT 50""", (canonical,))]
            return {**rows[0], "requested_incident_id": incident_id, "triage_log": log}

    def ai_snapshot(self, incident_id: str, limit: int = 40) -> dict[str, Any] | None:
        """One read transaction; only a bounded evidence sample leaves SQLite."""
        if type(limit) is not int or not 1 <= limit <= 40:
            raise ValueError("AI evidence limit must be between 1 and 40")
        with self._connection() as db:
            return self._ai_snapshot(db, incident_id, limit)

    def _ai_snapshot(self, db: sqlite3.Connection, incident_id: str, limit: int) -> dict[str, Any] | None:
        """Use the caller's snapshot so a disposition can recheck it under the write lock."""
        canonical = self._canonical_incident(db, incident_id)
        row = db.execute("SELECT * FROM incidents WHERE incident_id=?", (canonical,)).fetchone()
        if row is None:
            return None
        detail = db.execute("SELECT evidence_count FROM incident_details WHERE incident_id=?",
                            (canonical,)).fetchone()
        total = detail[0] if detail else db.execute(
            "SELECT count(*) FROM incident_evidence WHERE incident_id=?", (canonical,)).fetchone()[0]
        records = [json.loads(r[0]) for r in db.execute(
            "SELECT snapshot_json FROM incident_evidence WHERE incident_id=? "
            "ORDER BY event_ts DESC,source_id DESC,event_id DESC LIMIT ?", (canonical, limit))]
        records.reverse()
        sources = {r["source_id"] for r in db.execute(
            "SELECT source_id FROM incident_sources WHERE incident_id=?", (canonical,))}
        sources.add(row["source_id"])
        reasons = []
        for source_id in sorted(sources):
            coverage = db.execute("SELECT * FROM source_collection WHERE source_id=?", (source_id,)).fetchone()
            if coverage is None:
                reasons.append("collection_coverage_unknown")
            else:
                start = coverage["tracking_since"] if coverage["coverage_note"] else coverage["coverage_start"]
                if start is None or start > row["first_seen"]:
                    reasons.append("collection_coverage_unknown")
                if not coverage["caught_up"]:
                    reasons.append("collection_not_caught_up")
            gap = db.execute("""SELECT 1 FROM collection_issues
                WHERE source_id=? AND category='gap'
                AND (started_at IS NULL OR started_at<=?)
                AND (ended_at IS NULL OR ended_at>?) LIMIT 1""",
                (source_id, row["last_seen"], row["first_seen"])).fetchone()
            if gap:
                reasons.append("collection_gap")
            if db.execute("""SELECT 1 FROM collection_issues WHERE source_id=?
                AND kind='message_truncated' AND opened_at>=? AND opened_at<=? LIMIT 1""",
                (source_id, row["created_at"], row["updated_at"])).fetchone():
                reasons.append("upstream_message_truncated")
        # Human disposition changes updated_at but not the analysis evidence.
        material = [canonical, row["first_seen"], total, records, sorted(set(reasons))]
        revision = hashlib.sha256(_json(material).encode()).hexdigest()
        return {"incident_id": canonical, "requested_incident_id": incident_id, "kind": "ssh",
                "related_incident_ids": [r[0] for r in db.execute("""WITH RECURSIVE family(id) AS (
                    SELECT ? UNION SELECT i.incident_id FROM incidents i JOIN family f ON i.merged_into=f.id
                ) SELECT id FROM family""", (canonical,))],
                "first_seen": row["first_seen"], "evidence_count": total, "records": records,
                "revision": revision, "completeness_reasons": sorted(set(reasons))}

    def scheduled_ai_snapshot(self, incident_id: str, now: float, limit: int) -> dict | None:
        """Bind eligibility and evidence to one read snapshot, without a write lock."""
        with self._connection() as db:
            if not db.execute("""
                SELECT 1 FROM incidents i WHERE incident_id=? AND status!='merged'
                AND last_ts BETWEEN ? AND ?
                AND NOT EXISTS (SELECT 1 FROM incident_triage t WHERE t.incident_id=i.incident_id)
            """, (incident_id, now - 3600, now - 120)).fetchone():
                return None
            return self._ai_snapshot(db, incident_id, limit)

    def ai_candidates(self, since: float, before: float, limit: int = 30) -> list[str]:
        """Newest untouched incidents in an inclusive interval, sampling at most 1,000."""
        if (type(limit) is not int or not 1 <= limit <= 100
                or any(type(t) not in (float, int) or not 0 <= t < 253402300800 for t in (since, before))
                or since > before):
            raise ValueError("invalid AI candidate window or limit")
        with self._connection() as db:
            return [row[0] for row in db.execute("""
                SELECT incident_id FROM (
                    SELECT incident_id, last_ts FROM incidents INDEXED BY incidents_paging
                    WHERE status!='merged' AND last_ts BETWEEN ? AND ?
                    ORDER BY last_ts DESC, incident_id LIMIT 1000
                ) AS recent
                WHERE NOT EXISTS (SELECT 1 FROM incident_triage WHERE incident_id=recent.incident_id)
                ORDER BY last_ts DESC, incident_id LIMIT ?""", (since, before, limit))]

    def ai_resolution_status(self, incident_id: str) -> dict[str, str] | None:
        """Return the last AI disposition, with the current canonical state."""
        with self._connection() as db:
            canonical = self._canonical_incident(db, incident_id)
            row = db.execute("""SELECT reference AS job_id, at FROM incident_triage_log
                WHERE incident_id IN (?,?) AND cause='ai' AND to_state='resolved'
                ORDER BY seq DESC LIMIT 1""", (incident_id, canonical)).fetchone()
            return {**dict(row), "state": self._triage_state(db, canonical)} if row else None

    @staticmethod
    def _safe_ai_evidence(incident: sqlite3.Row, records: list[dict[str, Any]]) -> bool:
        if not records:
            return False
        account = records[0].get("ssh_user")
        if (not isinstance(account, str) or not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_.-]{0,63}", account)
                or account.casefold() in _PROTECTED_ACCOUNTS):
            return False
        # A failed attempt for an invalid account can also be classified
        # auth_failure. Verify the original message and reject that ambiguity.
        for record in records:
            message = record.get("message")
            if (record.get("source_id") != incident["source_id"] or record.get("hostname") != incident["hostname"]
                    or record.get("src_ip") != incident["src_ip"] or record.get("ssh_user") != account
                    or record.get("event_type") != "auth_failure" or not isinstance(message, str)
                    or re.search(r"\b(?:invalid|illegal) user\b", message, re.IGNORECASE)
                    or _classify(message, record.get("identifier", ""), record.get("unit", ""))
                    != ("auth_failure", incident["src_ip"], account)):
                return False
        return True

    def resolve_ai(self, incident_id: str, *, revision: str, job_id: str, limit: int, daily_limit: int,
                   verify_policy: Callable[[], bool] | None = None) -> str:
        """Apply one previously approved AI job to an unchanged SSH incident.

        The caller validates the model receipt and the trusted authorization.
        This transaction serializes concurrent operators, ingestion and the
        daily cap. The optional final authorization check must be local and
        bounded. The only write is the audited disposition.
        """
        if (type(limit) is not int or not 1 <= limit <= 40 or type(daily_limit) is not int
                or not 1 <= daily_limit <= 2**31 - 1 or not isinstance(job_id, str)
                or not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", job_id)):
            raise ValueError("invalid AI resolution limits or job ID")
        with self._connection(write=True, operation="ai_resolution") as db:
            now = _now().astimezone(timezone.utc)
            incident = db.execute("SELECT * FROM incidents WHERE incident_id=?", (incident_id,)).fetchone()
            if incident is None:
                return "missing"
            if incident["status"] != "open" or incident["merged_into"] is not None:
                return "merged"
            # No second automated closure after a manual or evidence-driven
            # reopen. An explicit pending row is distinct from a new incident.
            if (db.execute("SELECT 1 FROM incident_triage WHERE incident_id=?", (incident_id,)).fetchone()
                    or db.execute("SELECT 1 FROM incident_triage_log WHERE incident_id=? LIMIT 1",
                                  (incident_id,)).fetchone()):
                return "prior_triage"
            snapshot = self._ai_snapshot(db, incident_id, limit)
            if snapshot["related_incident_ids"] != [incident_id]:
                return "merged"
            if revision != snapshot["revision"]:
                return "stale"
            records = snapshot["records"]
            if (snapshot["completeness_reasons"] or len(records) != snapshot["evidence_count"]
                    or db.execute("SELECT 1 FROM incident_evidence WHERE incident_id=? LIMIT 1 OFFSET ?",
                                  (incident_id, len(records))).fetchone()):
                return "incomplete"
            source = db.execute("""SELECT s.status, c.last_batch_at FROM sources s
                JOIN source_collection c USING(source_id) WHERE s.source_id=?""", (incident["source_id"],)).fetchone()
            if (not source or source["status"] != "ok" or not source["last_batch_at"]
                    or not _iso(now - timedelta(seconds=collection.SILENCE_SECONDS)) <= source["last_batch_at"] <= _iso(now)
                    or incident["last_ts"] > now.timestamp()):
                return "incomplete"
            score = scoring.read(db, incident_id)
            rules = {r[0] for r in db.execute("SELECT rule_id FROM incident_rules WHERE incident_id=?", (incident_id,))}
            if (score["status"] != "scored" or score["surfaced"] or not 0 <= score["score"] < score["threshold"]
                    or rules != {"burst"}):
                return "high_risk"
            if not self._safe_ai_evidence(incident, records):
                return "unsafe_evidence"
            day = now.replace(hour=0, minute=0, second=0, microsecond=0)
            count = db.execute("""SELECT count(*) FROM incident_triage_log
                WHERE cause='ai' AND to_state='resolved' AND ts>=? AND ts<?""",
                (day.timestamp(), (day + timedelta(days=1)).timestamp())).fetchone()[0]
            if count >= daily_limit:
                return "daily_limit"
            if verify_policy is not None and verify_policy() is not True:
                return "authorization_changed"
            self._set_triage(db, incident_id, "resolved", _iso(now), actor="system:ai", cause="ai", reference=job_id)
            return "resolved"

    def set_triage(self, incident_ids: list[str], state: str, *, actor: str,
                   note: str | None = None) -> dict[str, Any]:
        """Apply one operator transition to each listed incident.

        Results are reported per incident: a merged alias resolves to its
        canonical identity, an already matching state is unchanged, and a
        transition outside TRIAGE_TRANSITIONS is refused rather than forced.
        """
        if state not in TRIAGE_STATES:
            raise ValueError("state must be pending, acknowledged or resolved")
        if not isinstance(incident_ids, list) or not 1 <= len(incident_ids) <= 100:
            raise ValueError("incident_ids must list between 1 and 100 incidents")
        actor = _bounded_text(actor, "actor", 128)
        if note is not None:
            note = _bounded_text(note, "note", 300, empty=True).strip() or None
        now = _iso(_now())
        results, changed = [], 0
        with self._connection(write=True) as db:
            for requested in incident_ids:
                requested = _bounded_text(requested, "incident_id", 256)
                canonical = self._canonical_incident(db, requested)
                if not db.execute("SELECT 1 FROM incidents WHERE incident_id=?", (canonical,)).fetchone():
                    results.append({"incident_id": requested, "result": "missing"})
                    continue
                previous = self._triage_state(db, canonical)
                if previous == state:
                    result = "unchanged"
                elif state not in TRIAGE_TRANSITIONS[previous]:
                    result = "invalid"
                else:
                    self._set_triage(db, canonical, state, now, actor=actor, cause="manual", note=note)
                    result = "changed"
                    changed += 1
                results.append({"incident_id": requested, "canonical_incident_id": canonical, "previous": previous,
                                "state": self._triage_state(db, canonical), "result": result})
            counts = self._triage_counts(db, None)
        return {"results": results, "changed": changed, "triage_counts": counts}

    def resolve_blocked_incidents(self, ip: str, source_ids: list[str], *, actor: str,
                                  reference: str, note: str | None = None) -> list[str]:
        """Resolve unhandled incidents for a peer once every participating source blocks it.

        Called after a block was verified on a source. An incident that also
        involves a source without a verified SSH-covering block stays as it is,
        so a partially blocked peer is never shown as handled.
        """
        ip = str(ipaddress.ip_address(ip))
        covered = sorted({_bounded_text(item, "source_id", 128) for item in source_ids})
        if not covered:
            return []
        actor = _bounded_text(actor, "actor", 128)
        reference = _bounded_text(reference, "reference", 256)
        if note is not None:
            note = _bounded_text(note, "note", 300, empty=True).strip() or None
        marks = ",".join("?" * len(covered))
        with self._connection(write=True) as db:
            rows = db.execute(f"""SELECT incidents.incident_id {_INCIDENT_FROM}
                WHERE incidents.status!='merged' AND incidents.src_ip=? AND {_TRIAGE_STATE}!='resolved'
                AND NOT EXISTS (SELECT 1 FROM incident_sources WHERE incident_sources.incident_id=incidents.incident_id
                    AND incident_sources.source_id NOT IN ({marks}))
                AND (incidents.source_id IN ({marks})
                    OR EXISTS (SELECT 1 FROM incident_sources WHERE incident_sources.incident_id=incidents.incident_id))
                ORDER BY incidents.incident_id""", (ip, *covered, *covered)).fetchall()
            now = _iso(_now())
            for row in rows:
                self._set_triage(db, row[0], "resolved", now, actor=actor, cause="block", note=note, reference=reference)
            return [row[0] for row in rows]

    def paginate_incident_evidence(self, incident_id: str, limit: int = 100,
                                   page: int = 1, source_id: str | None = None):
        self._page_number(limit, page)
        with self._connection() as db:
            canonical = self._canonical_incident(db, incident_id)
            if not db.execute("SELECT 1 FROM incidents WHERE incident_id=?", (canonical,)).fetchone():
                return None
            where, params = "incident_id=?", [canonical]
            if source_id:
                where += " AND source_id=?"
                params.append(source_id)
            total = db.execute("SELECT count(*) FROM incident_evidence WHERE " + where, params).fetchone()[0]
            pagination = self._pagination(total, limit, page)
            rows = db.execute("SELECT snapshot_json FROM incident_evidence WHERE " + where +
                              " ORDER BY event_ts,source_id,event_id LIMIT ? OFFSET ?",
                              (*params, limit, pagination["offset"])).fetchall()
            return {"items": [self._event(json.loads(row[0])) for row in rows], **pagination,
                    "incident_id": canonical, "requested_incident_id": incident_id}

    def list_incidents(self, source_id: str | None = None, limit: int = 100, offset: int = 0,
                       triage: str | None = None, *, focus: str = "all", sort: str = "recent",
                       ip: str | None = None, start: str | None = None,
                       end: str | None = None) -> list[dict[str, Any]]:
        self._page(limit, offset)
        with self._connection(search=self._has_search({"ip": ip, "start": start, "end": end})) as db:
            return self._incidents(db, source_id, limit, offset, triage=triage, focus=focus, sort=sort,
                                   ip=ip, start=start, end=end)

    def paginate_incidents(self, source_id: str | None = None, limit: int = 100,
                           page: int = 1, *, include_evidence: bool = True,
                           triage: str | None = None, focus: str = "all", sort: str = "recent",
                           ip: str | None = None, start: str | None = None,
                           end: str | None = None) -> dict[str, Any]:
        self._page_number(limit, page)
        search = {"ip": ip, "start": start, "end": end}
        where, params = self._incident_filter(source_id, triage, focus, **search)
        with self._connection(operation="incident_page", search=self._has_search(search)) as db:
            total = db.execute(f"SELECT count(*) {_INCIDENT_FROM} WHERE incidents.status!='merged' {where}", params).fetchone()[0]
            pagination = self._pagination(total, limit, page)
            return {"items": self._incidents(db, source_id, limit, pagination["offset"],
                                             include_evidence=include_evidence, triage=triage, focus=focus, sort=sort, **search),
                    **pagination, "triage": triage or "all", "triage_counts": self._triage_counts(db, source_id, **search),
                    "focus": focus, "sort": sort, "score_counts": self._score_counts(db, source_id, triage, **search)}

    def list_sources(self, limit: int = 100, offset: int = 0) -> list[dict[str, Any]]:
        self._page(limit, offset)
        with self._connection(operation="source_summary") as db:
            rows = db.execute("SELECT * FROM sources ORDER BY source_id LIMIT ? OFFSET ?", (limit, offset)).fetchall()
            return [self._source(db, row, single_pass=self.batch_writes) for row in rows]

    @staticmethod
    def _source(db: sqlite3.Connection, row: sqlite3.Row, *, single_pass: bool = False) -> dict[str, Any]:
        counts = source_totals.read(db, row["source_id"], _FAILURE_TYPES, _SUCCESS_TYPES)
        if counts is None:
            counts = db.execute(f"""SELECT count(*),
                coalesce(sum(event_type IN ({_FAILURE_SQL})),0),
                coalesce(sum(event_type IN (?,?)),0) FROM events WHERE source_id=?""",
                (*_FAILURE_TYPES, *_SUCCESS_TYPES, row["source_id"])).fetchone()
        where, params = TelemetryStore._incident_filter(row["source_id"])
        incidents = db.execute(f"SELECT count(*) FROM incidents WHERE status!='merged' {where}", params).fetchone()[0]
        return {**dict(row), "event_count": counts[0], "ssh_failure_count": counts[1],
                "ssh_success_count": counts[2], "incident_count": incidents,
                "collection": collection.summary(db, row["source_id"], single_pass=single_pass)}

    def paginate_collection_issues(self, source_id: str | None = None, limit: int = 50,
                                   page: int = 1) -> dict[str, Any]:
        """Gaps and delays, newest first; the history is append-only."""
        self._page_number(limit, page)
        with self._connection() as db:
            total, items = collection.issues(db, source_id, limit, (page - 1) * limit)
            return {"items": items, **self._pagination(total, limit, page)}

    def get_source(self, source_id: str) -> dict[str, Any] | None:
        with self._connection(operation="source_summary") as db:
            row = db.execute("SELECT * FROM sources WHERE source_id=?", (source_id,)).fetchone()
            return self._source(db, row, single_pass=self.batch_writes) if row else None

    def _cleanup(self, db: sqlite3.Connection, now: datetime, *, limit: int | None = None) -> dict[str, int]:
        cutoff = (now - timedelta(days=self.retention_days)).timestamp()
        # Use rowid selection instead of optional SQLite DELETE LIMIT support.
        # An incomplete pass leaves the marker unchanged, so later new batches
        # (including empty heartbeats) resume it, also after a process restart.
        if limit is None:
            deleted = db.execute("DELETE FROM events WHERE event_ts<?", (cutoff,)).rowcount
        else:
            deleted = db.execute("""DELETE FROM events WHERE rowid IN (
                SELECT rowid FROM events WHERE event_ts<? ORDER BY event_ts LIMIT ?)""", (cutoff, limit)).rowcount
        if not db.execute("SELECT 1 FROM events WHERE event_ts<? LIMIT 1", (cutoff,)).fetchone():
            db.execute("INSERT INTO maintenance VALUES('last_cleanup',?) ON CONFLICT(name) DO UPDATE SET value=excluded.value",
                       (_iso(now)[:10],))
        return {"deleted_events": deleted, "deleted_batches": 0}

    def cleanup(self) -> dict[str, int]:
        """Expire raw rows; retain compact dedup receipts and incident snapshots."""
        with self._connection(write=True) as db:
            return self._cleanup(db, _now())

    def reparse_sshd(self) -> dict[str, int]:
        """Re-enrich retained records atomically without changing raw evidence.

        Run explicitly after a consistent backup with collection paused. Do not
        replay ingestion: receipts intentionally reject duplicate raw records.
        Existing incident IDs, receipts, original messages and hashes survive.
        """
        changed_events = changed_evidence = 0
        newly_detectable = []

        def enrich(snapshot: dict[str, Any]) -> dict[str, Any]:
            kind, peer, user = _classify(snapshot["message"], snapshot.get("identifier") or "",
                                         snapshot.get("unit") or "")
            updated = {**snapshot, "event_type": kind, "src_ip": peer, "ssh_user": user}
            for alias, value in (("event_kind", kind), ("peer_ip", peer), ("username", user)):
                if alias in updated:
                    updated[alias] = value
            return updated

        with self._connection(write=True) as db:
            rows = db.execute("SELECT source_id,event_id,event_type,src_ip,ssh_user,record_json,event_ts,incident_id FROM events ORDER BY source_id,event_id")
            while batch := rows.fetchmany(500):
                for row in batch:
                    old = json.loads(row["record_json"])
                    updated = enrich(old)
                    if old == updated and (row["event_type"], row["src_ip"], row["ssh_user"]) == (updated["event_type"], updated["src_ip"], updated["ssh_user"]):
                        continue
                    if row["incident_id"] and (row["src_ip"] != updated["src_ip"]
                            or not _compatible_evidence_kind(row["event_type"], updated["event_type"])):
                        raise ValueError("Parser changes an existing incident's peer or evidence classification; review before applying")
                    db.execute("UPDATE events SET event_type=?,src_ip=?,ssh_user=?,record_json=? WHERE source_id=? AND event_id=?",
                               (updated["event_type"], updated["src_ip"], updated["ssh_user"], _json(updated), row["source_id"], row["event_id"]))
                    changed_events += 1
                    if (updated["event_type"] in FAILURE_KINDS and updated["src_ip"] is not None
                            and (row["event_type"] not in _FAILURE_TYPES or row["src_ip"] != updated["src_ip"])):
                        newly_detectable.append((row["event_ts"], row["source_id"], row["event_id"]))
            rows = db.execute("SELECT source_id,event_id,incident_id,snapshot_json FROM incident_evidence ORDER BY source_id,event_id")
            while batch := rows.fetchmany(500):
                for row in batch:
                    old = json.loads(row["snapshot_json"])
                    updated = enrich(old)
                    if old != updated:
                        if old.get("src_ip") != updated["src_ip"] or not _compatible_evidence_kind(old["event_type"], updated["event_type"]):
                            raise ValueError("Parser changes retained incident evidence; review before applying")
                        db.execute("UPDATE incident_evidence SET snapshot_json=? WHERE source_id=? AND event_id=?",
                                   (_json(updated), row["source_id"], row["event_id"]))
                        if self._ai_resolved(db, row["incident_id"]):
                            self._set_triage(db, row["incident_id"], "pending", _iso(_now()), actor="system",
                                             cause="evidence", reference=_json({"source_id": row["source_id"],
                                                                               "event_id": row["event_id"]}))
                        changed_evidence += 1
            dirty = set()
            triggers = []
            for _, source, event_id in sorted(newly_detectable):
                triggers.append(dict(db.execute("SELECT * FROM events WHERE source_id=? AND event_id=?", (source, event_id)).fetchone()))
            dirty.update(self._detect_advanced(db, triggers, _iso(_now())))
            if changed_evidence:
                dirty.update(row[0] for row in db.execute("SELECT incident_id FROM incidents WHERE status!='merged'"))
            for incident_id in {self._canonical_incident(db, item) for item in dirty}:
                self._refresh_incident(db, incident_id)
        return {"changed_events": changed_events, "changed_evidence": changed_evidence,
                "newly_detectable": len(newly_detectable)}
