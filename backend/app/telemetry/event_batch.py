"""Optional SSH ingestion plan. No connection, commit or schema of its own."""

from __future__ import annotations

import sqlite3
import sys
from typing import Any, Callable

# Bounded additional serialized text per batch. A legal packet can have 500
# messages of 65,536 characters apiece, including escaping and wide Unicode.
_MAX_CACHED_BYTES = 2 * 1024**2
_CONFLICT = "event_id was already used for different content"
_INSERT = """INSERT INTO events(source_id,event_id,hostname,timestamp,event_ts,
              received_at,event_type,src_ip,ssh_user,record_json) VALUES"""
_VALUES = "(?,?,?,?,?,?,?,?,?,?)"
_PRIOR = (
    "SELECT event_id,record_hash FROM event_receipts "
    "WHERE source_id=? AND event_id IN ("
)
_PAGE = 32
_RECEIPTS = "INSERT INTO event_receipts VALUES"
_RECEIPT_ROW = "(?,?,?,?)"


class EventBatch:
    """Prepare immutable input outside the write lock and reconcile under it."""

    def __init__(
        self,
        source: str,
        hostname: str,
        received: str,
        records: list[dict[str, Any]],
        encode: Callable[[Any], str],
    ):
        self.source = source
        self._encode = encode
        self._hashes: dict[str, str] = {}
        self._rows = []
        self._conflict = False
        self._values = self._receipt_values = None
        for row in records:
            key, fingerprint = row["event_id"], row["record_hash"]
            if key in self._hashes:
                if self._hashes[key] != fingerprint:
                    # The committed batch ID and its payload take precedence.
                    self._conflict = True
                    break
                continue
            self._hashes[key] = fingerprint
            doc = dict(row, source_id=source, hostname=hostname, received_at=received)
            receipt = (source, key, fingerprint, received)
            fields = (
                source,
                key,
                hostname,
                row["timestamp"],
                row["event_ts"],
                received,
                row["event_type"],
                row["src_ip"],
                row["ssh_user"],
            )
            self._rows.append((receipt, fields, doc, None))

        # Preparing one small page shortens the write lock. Avoid a long
        # run of encodes before opening the database on multi-page input.
        # Never retain a partial cache alongside the streaming page.
        if not self._conflict and 0 < len(records) <= _PAGE:
            remaining = _MAX_CACHED_BYTES
            prepared = []
            for receipt, fields, doc, _ in self._rows:
                text = encode(doc)
                remaining -= sys.getsizeof(text)
                if remaining < 0:
                    return
                prepared.append((receipt, fields, doc, text))
            self._rows = prepared
            self._receipt_values = tuple(value for row in prepared for value in row[0])
            self._values = tuple(
                x for _, fields, _, text in prepared for x in (*fields, text)
            )

    def _existing(self, db):
        # The same indexed (source_id, event_id) key as the individual lookup.
        # A select is shared by many rows, including duplicates within a packet.
        width = min(
            256,
            db.getlimit(sqlite3.SQLITE_LIMIT_VARIABLE_NUMBER) - 1,
            (db.getlimit(sqlite3.SQLITE_LIMIT_SQL_LENGTH) - len(_PRIOR)) // 2,
        )
        if width < 1:
            raise sqlite3.OperationalError("receipt query limit too small")
        keys = list(self._hashes)
        existing = set()
        for offset in range(0, len(keys), width):
            page = keys[offset : offset + width]
            marks = ",".join("?" * len(page))
            for key, fingerprint in db.execute(
                _PRIOR + marks + ")",
                (self.source, *page),
            ):
                if self._hashes[key] != fingerprint:
                    raise ValueError(_CONFLICT)
                existing.add(key)
        return existing

    def _events(self, db, rows):
        # Multi-row SQL saves repeated execution of the SQLite program. Bound
        # the number of variables, statement length and SQLite temporary data.
        # Only placeholders enter SQL. All event fields remain bound values.
        columns = _VALUES.count("?")
        width = min(
            _PAGE,
            db.getlimit(sqlite3.SQLITE_LIMIT_VARIABLE_NUMBER) // columns,
            (db.getlimit(sqlite3.SQLITE_LIMIT_SQL_LENGTH) - len(_INSERT) + 1)
            // (len(_VALUES) + 1),
        )
        if width < 1:
            raise sqlite3.OperationalError("event insert limit too small")

        def insert(values):
            count = len(values) // columns
            sql = _INSERT + ",".join([_VALUES] * count)
            if db.execute(sql, values).rowcount != count:
                raise sqlite3.IntegrityError("missing event")

        if self._values and rows is self._rows and len(rows) <= width:
            insert(self._values)
            return

        def flush():
            insert(params)
            params.clear()

        # Reuse the prepared single page. Larger batches only serialize new
        # events after deduplication, one page at a time.
        # Retain at most the page budget plus one encoding in flight. A
        # single oversize record is inserted alone with the same SQL.
        params = []
        cached = 0
        for _, fields, doc, ready in rows:
            text = ready if ready is not None else self._encode(doc)
            size = sys.getsizeof(text)
            if params and cached + size > _MAX_CACHED_BYTES:
                flush()
                cached = 0
            params.extend(fields)
            params.append(text)
            cached += size
            if len(params) == width * columns or cached >= _MAX_CACHED_BYTES:
                flush()
                cached = 0
        if params:
            flush()

    def _receipts(self, db, rows):
        # Execute a page at a time so each row doesn't cross the SQLite/Python
        # boundary under the write lock. Only the last page can be short.
        width = min(
            len(rows),
            _PAGE,
            db.getlimit(sqlite3.SQLITE_LIMIT_VARIABLE_NUMBER) // 4,
            (db.getlimit(sqlite3.SQLITE_LIMIT_SQL_LENGTH) - len(_RECEIPTS) + 1)
            // (len(_RECEIPT_ROW) + 1),
        )
        if width < 1:
            raise sqlite3.OperationalError("receipt insert limit too small")

        def sql(count):
            return _RECEIPTS + ",".join([_RECEIPT_ROW] * count)

        def values(start):
            return tuple(v for row in rows[start : start + width] for v in row[0])

        if self._receipt_values and rows is self._rows and len(rows) == width:
            if db.executemany(sql(width), (self._receipt_values,)).rowcount != width:
                raise sqlite3.IntegrityError("missing event receipt")
            return
        rest = len(rows) % width
        full = len(rows) - rest
        cursor = db.executemany(sql(width), (values(i) for i in range(0, full, width)))
        if cursor.rowcount != full:
            raise sqlite3.IntegrityError("missing event receipt")
        if rest and db.execute(sql(rest), values(full)).rowcount != rest:
            raise sqlite3.IntegrityError("missing event receipt")

    def write(self, db: sqlite3.Connection) -> list[dict[str, Any]]:
        """Call only after BEGIN IMMEDIATE and the normal batch replay guard."""
        if not db.in_transaction:
            raise RuntimeError("event batch requires the ingest transaction")
        if self._conflict:
            raise ValueError(_CONFLICT)
        if not self._rows:
            return []
        prior = self._existing(db)
        rows = self._rows
        if prior:
            rows = [row for row in rows if row[0][1] not in prior]
        if not rows:
            return []
        # Keep all triggers active, including when the counter backfill is
        # incomplete. A short insert must roll back the whole batch.
        self._receipts(db, rows)
        self._events(db, rows)
        return [row[2] for row in rows]
