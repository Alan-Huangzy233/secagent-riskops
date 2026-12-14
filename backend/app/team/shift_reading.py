"""Authorized, reversible reading groups for the current page. No writes."""

from __future__ import annotations

from collections import Counter
from hashlib import sha256
import json
from typing import Annotated

from pydantic import Field, model_validator

from ..investigation import review_queue
from ..investigation.access import encode
from . import shift_state
from .base import require
from .shift_schema import Queue

MAX_TASKS = 20
MAX_ROWS = 40
MAX_BYTES = 256 * 1024


Reference = Annotated[str, Field(min_length=1, max_length=256)]


class Guided(Queue):
    separated: bool = False
    locate: Reference | None = None
    remaining: list[Reference] = Field(default_factory=list, max_length=MAX_TASKS)

    @model_validator(mode="after")
    def unambiguous(self):
        if self.cursor and (self.locate or self.remaining):
            raise ValueError("choose_position_or_relocate")
        if len(self.remaining) != len(set(self.remaining)):
            raise ValueError("duplicate_navigation_item")
        return self

    def queue(self):
        return Queue.model_validate(self.model_dump(include=set(Queue.model_fields)))


def refocus(items, command):
    # The caller has already applied all viewer and queue filters. Ignore
    # missing/unreadable keys exactly alike, and never trust old ranks.
    by_id = {row["incident_id"]: pos for pos, row in enumerate(items)}
    remaining = [
        iid
        for iid in command.remaining
        if iid in by_id and items[by_id[iid]]["actions"]
    ]
    iid = remaining[0] if remaining else command.locate
    start = by_id.get(iid, 0) // command.limit * command.limit
    return start, remaining


def _context(db, site, doc):
    facts = doc["facts"]
    if doc["links"] or facts["count"] > MAX_ROWS or len(facts["sources"]) != 1:
        return None
    # A large or ambiguous history stays separate and can still be paged in
    # the investigation view. Never group a sampled fragment of a case.
    rows = []
    content = sha256()
    size = 0
    for node, event, stamp, serialized in db.execute(
        """SELECT source_id,event_id,event_ts,snapshot_json FROM incident_evidence
             WHERE incident_id=? ORDER BY event_ts,source_id,event_id LIMIT ?""",
        (doc["id"], MAX_ROWS + 1),
    ):
        data = serialized.encode()
        size += len(data)
        if size > MAX_BYTES:
            return None
        record = json.loads(data)
        require(
            "ssh/" + node in facts["sources"]
            and record["source_id"] == node
            and record["event_id"] == event
            and record["event_ts"] == stamp,
            "evidence_changed",
            409,
        )
        content.update(encode([node, event, sha256(data).hexdigest()]))
        rows.append(record)
    require(
        len(rows) == facts["count"] and content.hexdigest() == facts["evidence"],
        "evidence_changed",
        409,
    )
    return review_queue.ssh_context(
        rows,
        proof=lambda value: site.mac("reading-context", value),
        total=facts["count"],
    )


def page(db, site, viewer, command, result):
    tasks = []
    for item in result["items"]:
        iid = item["incident_id"]
        doc = shift_state.load(db, site, iid, viewer)
        require(doc["version"] == item["version"], "version_changed", 409)
        item.update(evidence=doc["facts"]["evidence"], support=doc["support"])
        tasks.append(
            review_queue.Task(
                iid,
                tuple(item["sources"]),
                item["observations"],
                None if command.separated else _context(db, site, doc),
            )
        )
    blocks = review_queue.groups(tasks, viewer, separated=command.separated)
    require(
        Counter(k for b in blocks for k in b["ids"]) == Counter(t.id for t in tasks)
        and sum(b["observations"] for b in blocks) == sum(t.count for t in tasks),
        "evidence_changed",
        409,
    )
    return dict(**result, groups=blocks, separated=command.separated)
