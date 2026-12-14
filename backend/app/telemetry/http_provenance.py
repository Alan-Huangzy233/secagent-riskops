"""First accepted HTTP batch per normalized event, retained with the receipts.

The v1 writer refuses unknown tables and inserts into http_receipts by position.
Use a reserved, append-only key range of the existing indexed metadata store.
The receipt hash covers source, service, event ID and all normalized fields.
"""

from __future__ import annotations

from dataclasses import asdict
from datetime import datetime, timezone
import json
import re

from .http_incidents import canonical, sha
from .http_parse import normalize_http

PREFIX = "event-origin-v1:"
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")
_HASH = re.compile(r"[a-f0-9]{64}")


def _link(seq, record_hash, payload_hash, ack):
    # Detect an accidental reassignment, including between batches on one stream.
    # This is a consistency check, not an independent authentication mechanism.
    proof = sha(
        [
            PREFIX,
            seq,
            record_hash,
            payload_hash,
            ack["source_id"],
            ack["service_id"],
            ack["batch_id"],
            ack["collected_at"],
            ack["received_at"],
        ]
    )
    return canonical([seq, proof])


def remember(db, seq, accepted, payload_hash, ack):
    """Inside the ACK transaction. No upsert and no inferred legacy annotations."""
    db.executemany(
        "INSERT INTO http_analysis_meta(name,value) VALUES(?,?)",
        ((PREFIX + key, _link(seq, key, payload_hash, ack)) for key in accepted),
    )


def normalized(raw, source, service, event_id, event_ts):
    """Accept only the original canonical record with the expected identity."""
    data = json.loads(raw)
    fields = {
        k: data[k] for k in ("timestamp", "client_ip", "method", "path", "status")
    }
    event = normalize_http(
        fields, source_id=source, service_id=service, event_id=event_id
    )
    if event.event_ts != event_ts or canonical(asdict(event)) != raw:
        raise ValueError("Invalid normalized HTTP observation")
    return event


def utc_stamp(value):
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if (
        parsed.utcoffset() is None
        or parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z") != value
    ):
        raise ValueError("Invalid HTTP receipt time")
    return value


class Origins:
    """Validate each batch once per bounded, caller-owned read snapshot."""

    def __init__(self, db, account):
        self.db = db
        self.account = account
        self.batches = {}

    def _batch(self, seq):
        if seq not in self.batches:
            batch = self.db.execute(
                "SELECT source_id,service_id,batch_id,payload_hash,received_at,response_json "
                "FROM http_batches WHERE seq=?",
                (seq,),
            ).fetchone()
            if batch is None:
                raise ValueError("Missing HTTP receipt")
            self.account(batch["response_json"])
            ack = json.loads(batch["response_json"])
            if (
                not isinstance(ack, dict)
                or ack.get("durable") is not True
                or type(ack.get("accepted")) is not int
                or not 1 <= ack["accepted"] <= 200
                or not _HASH.fullmatch(batch["payload_hash"])
                or not _ID.fullmatch(batch["batch_id"])
                or any(
                    ack.get(k) != batch[k]
                    for k in ("source_id", "service_id", "batch_id", "received_at")
                )
            ):
                raise ValueError("Invalid HTTP receipt")
            # Retain only the fields used to check the link. In particular no
            # other event identities from collector rejection lists are needed.
            self.batches[seq] = (
                batch["payload_hash"],
                dict(
                    source_id=ack["source_id"],
                    service_id=ack["service_id"],
                    batch_id=ack["batch_id"],
                    received_at=utc_stamp(ack["received_at"]),
                    collected_at=utc_stamp(ack["collected_at"]),
                ),
            )
        return self.batches[seq]

    def resolve(self, event, record_hash, origin):
        expected = sha({"valid": True, "record": asdict(event)})
        if record_hash != expected:
            raise ValueError("HTTP receipt does not match observation")
        if origin is None:
            return dict(received=None, collected=None, batch_id=None)
        seq, _ = json.loads(origin)
        if type(seq) is not int or not 0 < seq < 2**63:
            raise ValueError("Invalid HTTP receipt reference")
        payload_hash, ack = self._batch(seq)
        if (
            ack["source_id"] != event.source_id
            or ack["service_id"] != event.service_id
            or _link(seq, record_hash, payload_hash, ack) != origin
        ):
            raise ValueError("Invalid HTTP receipt binding")
        return dict(
            received=ack["received_at"],
            collected=ack["collected_at"],
            batch_id=ack["batch_id"],
        )


def annotate_page(db, case, page):
    """Version-pinned single-operator view. Keep its query-free path contract."""
    remaining = 8 * 1024 * 1024

    def account(raw):
        nonlocal remaining
        size = len(raw.encode("utf-8"))
        remaining -= size
        if size > 65536 or remaining < 0:
            raise ValueError("Oversized HTTP evidence")

    origins = Origins(db, account)
    for item in page["items"]:
        raw = canonical(item)
        account(raw)
        event = normalized(
            raw,
            case["source_id"],
            case["service_id"],
            item["event_id"],
            item["event_ts"],
        )
        if event.client_ip != case["client_ip"]:
            raise ValueError("HTTP case peer mismatch")
        receipt = db.execute(
            """SELECT r.record_hash,o.value FROM http_receipts r
                LEFT JOIN http_analysis_meta o ON o.name=?||r.record_hash
                WHERE r.source_id=? AND r.service_id=? AND r.event_id=?""",
            (PREFIX, event.source_id, event.service_id, event.event_id),
        ).fetchone()
        if receipt is None:
            raise ValueError("Missing HTTP evidence receipt")
        first = origins.resolve(event, *receipt)
        item.update(
            received_at=first["received"],
            collected_at=first["collected"],
            batch_id=first["batch_id"],
        )
    return page
