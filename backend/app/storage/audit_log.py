"""Append-only, hash-chained audit log.

Each entry commits to the previous entry's hash, so any later edit or deletion
is detectable by re-walking the chain (Threat Model TM-03). This is the
system's tamper-evidence primitive; the pipeline writes an event for every
material decision and state transition.
"""
from __future__ import annotations

from typing import Any

from ..core.clock import Clock
from ..core.hashing import canonical_json, content_hash
from ..core.ids import IdFactory
from ..schemas.audit import AuditEvent

GENESIS = "sha256:" + "0" * 64


class AuditLog:
    def __init__(self, clock: Clock, ids: IdFactory) -> None:
        self._clock = clock
        self._ids = ids
        self._events: list[AuditEvent] = []

    def record(
        self,
        event_type: str,
        actor: str,
        *,
        flow_id: str | None = None,
        subject_ref: str | None = None,
        payload: dict[str, Any] | None = None,
    ) -> AuditEvent:
        prev_hash = self._events[-1].entry_hash if self._events else GENESIS
        event = make_event(prev_hash, _iso(self._clock), self._ids.next("AUD"),
                           event_type, actor, flow_id, subject_ref, payload)
        self._events.append(event)
        return event

    def events(self) -> list[AuditEvent]:
        return list(self._events)

    def verify_chain(self) -> bool:
        """Recompute every entry hash and confirm the chain is intact."""
        return first_break([event.model_dump() for event in self._events]) is None


def make_event(prev_hash: str, recorded_at: str, event_id: str,
               event_type: str, actor: str, flow_id: str | None,
               subject_ref: str | None, payload: dict[str, Any] | None) -> AuditEvent:
    """Use the same canonical body for in-memory and transactional audit sinks."""
    body = {
        "event_id": event_id,
        "event_type": event_type,
        "actor": actor,
        "flow_id": flow_id,
        "subject_ref": subject_ref,
        "payload": payload or {},
        "recorded_at": recorded_at,
        "prev_hash": prev_hash,
    }
    return AuditEvent(**body, entry_hash=content_hash(canonical_json(body).encode("utf-8")))


def first_break(rows: list[dict[str, Any]]) -> int | None:
    """Index of the first event whose hash or link does not hold; None if the chain is intact.

    Works on plain dicts, so an exported chain can be checked without the
    process that wrote it.
    """
    prev = GENESIS
    for index, row in enumerate(rows):
        body = {key: value for key, value in row.items() if key != "entry_hash"}
        expected = content_hash(canonical_json({**body, "prev_hash": prev}).encode("utf-8"))
        if expected != row.get("entry_hash") or row.get("prev_hash") != prev:
            return index
        prev = row["entry_hash"]
    return None


def _iso(clock: Clock) -> str:
    from ..core.clock import isoformat

    return isoformat(clock.now())
