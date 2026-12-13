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
              received_at,event_type,src_ip,ssh_user,record_json)
              VALUES(?,?,?,?,?,?,?,?,?,?)"""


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
        remaining = _MAX_CACHED_BYTES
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
            serialized = None
            if remaining > 0:
                text = encode(doc)
                remaining -= sys.getsizeof(text)
                if remaining >= 0:
                    serialized = text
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
            self._rows.append((receipt, fields, doc, serialized))

    def _existing(self, db):
        # The same indexed (source_id, event_id) key as the individual lookup.
        # A select is shared by many rows, including duplicates within a packet.
        width = min(256, db.getlimit(sqlite3.SQLITE_LIMIT_VARIABLE_NUMBER) - 1)
        if width < 1:
            raise sqlite3.OperationalError("receipt query limit too small")
        keys = list(self._hashes)
        existing = set()
        for offset in range(0, len(keys), width):
            page = keys[offset : offset + width]
            marks = ",".join("?" * len(page))
            for key, fingerprint in db.execute(
                "SELECT event_id,record_hash FROM event_receipts "
                f"WHERE source_id=? AND event_id IN ({marks})",
                (self.source, *page),
            ):
                if self._hashes[key] != fingerprint:
                    raise ValueError(_CONFLICT)
                existing.add(key)
        return existing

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
        # Both native loops use the original SQL semantics, including the
        # installed triggers. A short insert must roll back the whole batch.
        receipts = db.executemany(
            "INSERT INTO event_receipts VALUES(?,?,?,?)", (row[0] for row in rows)
        )
        if receipts.rowcount != len(rows):
            raise sqlite3.IntegrityError("missing event receipt")
        events = db.executemany(
            _INSERT,
            (
                (*fields, text if text is not None else self._encode(doc))
                for _, fields, doc, text in rows
            ),
        )
        if events.rowcount != len(rows):
            raise sqlite3.IntegrityError("missing event")
        return [row[2] for row in rows]
