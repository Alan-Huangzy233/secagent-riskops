"""One authorized SSH case revision, plus explicitly linked saved projections."""

from __future__ import annotations

from contextlib import nullcontext
from datetime import datetime, timezone
import hashlib
import json
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from ..telemetry import network_search as ns
from ..telemetry.store import TRIAGE_TRANSITIONS, _bounded_text, _iso
from .access import catalog, digest, encode, Rejected
from . import large_cases, links, model
from .search import reader


class Case(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    incident_id: str = Field(min_length=1, max_length=256)
    channel: Literal["ssh", "http"] = "ssh"
    page: int = Field(1, ge=1, le=10000)
    version: str | None = Field(None, max_length=64)
    joint_cursor: str | None = Field(None, pattern="^[A-Za-z0-9_-]{43}$")
    http_snapshot: str | None = Field(None, pattern="^[a-f0-9]{64}$")
    # Only for a case with too many lines for page numbers, see large_cases.
    lines: Literal["first", "last", "before", "after"] | None = None
    line: str | None = Field(None, min_length=1, max_length=512)
    line_source: str | None = Field(None, min_length=1, max_length=64)


class Review(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    incident_id: str = Field(min_length=1, max_length=256)
    version: str = Field(pattern="^[a-f0-9]{64}$")
    state: Literal["pending", "acknowledged", "resolved"]
    note: str = Field(min_length=1, max_length=300)


def scope(db, config, viewer, iid):
    """Aliases and every contributing source are authorization inputs."""
    allowed = {s["id"] for s in catalog(config, viewer) if s["channel"] == "ssh"}
    chain = set()
    while iid not in chain and len(chain) < 128:
        chain.add(iid)
        row = db.execute(
            "SELECT source_id,merged_into FROM incidents WHERE incident_id=?", (iid,)
        ).fetchone()
        if not row or row[0] not in allowed:
            raise Rejected()
        if not row[1]:
            break
        iid = row[1]
    else:
        raise Rejected()
    sources, tables = {row[0]}, ["incident_sources", "incident_evidence"]
    if large_cases.many(db, iid):
        # The store writes the servers of a case together with its lines. Here a
        # line is compared with them when it is shown, see _shown.
        tables.pop()
    for table in tables:
        sources.update(
            r[0]
            for r in db.execute(
                "SELECT DISTINCT source_id FROM "
                + table
                + " WHERE incident_id=? LIMIT 201",
                (iid,),
            )
        )
    if not sources <= allowed:
        raise Rejected()
    return iid, sorted(sources)


def recent(state, viewer):
    if not getattr(state.ai, "enabled", False):
        return []
    with reader(state.store.path) as db:

        def accessible(identity):
            try:
                scope(db, state.config, viewer, identity)
            except Rejected:
                return False
            return True

        return model.recent(state.ai, accessible)


def _identity(db, state, viewer, iid, *, references=None, large=False):
    """``large``: also a case whose lines are too many to read all of them. Whoever needs a digest over every line leaves it out."""
    iid, sources = scope(db, state.config, viewer, iid)
    store = state.store
    items = store._incidents(db, None, 1, 0, include_evidence=False, incident_id=iid)
    if not items:
        raise Rejected()
    case = items[0]
    size = getattr(getattr(state.ai, "settings", None), "max_events", 40)
    snapshot = store._ai_snapshot(db, iid, size)
    # Bind the complete set of retained references and their exact stored
    # snapshots. Never submit the raw snapshots to a model or to this page.
    content, count, total, whole = hashlib.sha256(), 0, 0, not large_cases.many(db, iid)
    if not (whole or large):
        raise Rejected("case_too_large", 409)
    for item in db.execute(
        "SELECT source_id,event_id,event_ts,snapshot_json FROM incident_evidence "
        "WHERE incident_id=? ORDER BY event_ts,source_id,event_id LIMIT ?",
        (iid, large_cases.MANY + 1 if whole else 0),
    ):
        payload = item["snapshot_json"].encode()
        count += 1
        total += len(payload)
        if count > large_cases.MANY or total > large_cases.MANY_BYTES:
            if not large:
                raise Rejected("case_too_large", 409)
            whole = False
            break
        raw = json.loads(payload)
        if (
            raw.get("source_id") != item["source_id"]
            or raw.get("event_id") != item["event_id"]
        ):
            raise Rejected("evidence_changed", 409)
        if references is not None:
            links.retain(references, item, raw)
        content.update(
            encode(
                [
                    item["source_id"],
                    item["event_id"],
                    hashlib.sha256(payload).hexdigest(),
                ]
            )
        )
    if whole:
        changed = count != snapshot["evidence_count"]
    else:
        # The preview for the model has lines that the page does not show.
        changed = not {r["source_id"] for r in snapshot["records"]} <= set(sources)
    if changed:
        raise Rejected("evidence_changed", 409)
    log = [
        dict(r)
        for r in db.execute(
            """SELECT seq,at,actor,from_state,to_state,cause,note,reference
                                   FROM incident_triage_log WHERE incident_id=? ORDER BY seq DESC LIMIT 51""",
            (iid,),
        )
    ]
    facts = dict(
        incident_id=iid,
        source_ids=sources,
        src_ip=case["src_ip"],
        title=case["title"],
        first_seen=case["first_seen"],
        last_seen=case["last_seen"],
        failure_count=case["failure_count"],
        success_count=case["success_count"],
        evidence_count=snapshot["evidence_count"],
        rules=case["rules"],
        assessment=case["assessment"],
        evidence_sha256=content.hexdigest() if whole else None,
        gaps=snapshot["completeness_reasons"],
        triage=case["triage_status"],
        last_review=log[0]["seq"] if log else 0,
    )
    support = getattr(state, "support_version", None)
    if support is not None:
        stamp = support(db, iid)
        if stamp is not None:
            facts["support_version"] = stamp
    version = digest(facts if whole else large_cases.decisive(facts))
    return dict(
        **facts, version=version, log=log[:50], more_reviews=len(log) > 50
    ), snapshot


def _observations(db, iid, sources, page):
    return _shown(
        db.execute(
            """SELECT source_id,event_id,snapshot_json FROM incident_evidence WHERE incident_id=?
                             ORDER BY event_ts,source_id,event_id LIMIT 40 OFFSET ?""",
            (iid, (page - 1) * 40),
        ),
        sources,
    )


def _shown(rows, sources):
    items = []
    for row in rows:
        item = json.loads(row["snapshot_json"])
        if (
            row["source_id"] not in sources
            or item["source_id"] != row["source_id"]
            or item["event_id"] != row["event_id"]
        ):
            raise Rejected("evidence_changed", 409)
        items.append(
            dict(
                kind="ssh",
                event_id=row["event_id"],
                source_id=row["source_id"],
                occurred=item["timestamp"],
                received=item.get("received_at"),
                event_type=item["event_type"],
                record_hash=item.get("record_hash"),
            )
        )
    return items


def _receipt_times(state, linked, until):
    """Receipts are separate annotations. Do not mutate the saved projection."""
    store = getattr(state, "network_store", None)
    if store is None or not linked:
        return
    budget = ns._Budget()
    budget.deadline = min(until, budget.deadline)
    times = []
    try:
        with ns._snapshot(store, budget) as db:
            ns._validate_schema(db, budget)
            for joint in linked:
                for record in joint["network"]:
                    budget.check()
                    row = db.execute(
                        """SELECT received_at_us FROM network_receipts WHERE source_id=? AND
                        event_id=? AND kind='event' AND journal_realtime_us=?""",
                        (
                            record["source_id"],
                            record["event_id"],
                            record["occurred_us"],
                        ),
                    ).fetchone()
                    if (
                        row
                        and type(row[0]) is int
                        and 0 <= row[0] <= ns.MAX_REALTIME_US
                    ):
                        times.append((record, row[0]))
    except ns.NetworkSearchUnavailable:
        return
    for record, stamp in times:
        record["received_us"] = stamp


def _joint(state, viewer, facts, family, references, cursor=None):
    return links.linked_cases(
        state, viewer, facts, family, references, cursor, _receipt_times
    )


def _check(request, version, count):
    if (request.version is not None or request.page > 1) and request.version != version:
        raise Rejected("evidence_changed", 409)
    if request.page > max(1, (count + 39) // 40):
        raise Rejected("expired", 409)


def _http(state, viewer, request):
    from . import http_timeline

    facts, events = http_timeline.case_page(state, viewer, request)
    _check(request, facts["version"], facts["evidence_count"])
    return dict(
        channel="http",
        requested_id=request.incident_id,
        case=facts,
        events=events,
        page=request.page,
        note=http_timeline.NOTE,
        review_allowed=False,
        joint=dict(status="unsupported", items=[]),
        ai=None,
    )


def detail(state, viewer, request):
    if request.http_snapshot and request.channel != "http":
        raise Rejected("invalid_query", 422)
    if request.joint_cursor and (
        request.channel != "ssh" or request.page != 1 or not request.version
    ):
        raise Rejected("expired", 409)
    large_cases.validate(request)
    if request.channel == "http":
        return _http(state, viewer, request)
    references = set() if getattr(state.config, "joint_cases", None) else None
    with reader(state.store.path, bytes_limit=524288,
                prepare=getattr(state.store, "prepare", None)) as db:
        facts, snapshot = _identity(
            db, state, viewer, request.incident_id, references=references, large=True
        )
        whole = facts["evidence_sha256"] is not None
        if whole:
            if request.lines:
                raise Rejected("invalid_query", 422)
            _check(request, facts["version"], facts["evidence_count"])
            events, shown = _observations(
                db, facts["incident_id"], facts["source_ids"], request.page
            ), None
        else:
            # Refused attempts alone do not change it. So everything that does is something the reader has to hear about.
            if request.version is not None and request.version != facts["version"]:
                raise Rejected("evidence_changed", 409)
            rows, shown = large_cases.lines(db, facts, request)
            events = _shown(rows, facts["source_ids"])
    single = references is not None and not whole
    with large_cases.stored(state.store, facts["incident_id"]) if single else nullcontext(references) as references:
        linked = _joint(
            state,
            viewer,
            facts,
            snapshot["related_incident_ids"],
            references,
            request.joint_cursor,
        )
    return dict(
        channel="ssh",
        requested_id=request.incident_id,
        case=facts,
        events=events,
        lines=shown,
        page=request.page,
        review_allowed=viewer.review,
        joint=linked,
        ai=model.preview(state, viewer, snapshot),
    )


def review(state, viewer, request):
    """Single-operator CAS. Collaboration uses its separately audited transaction."""
    if not viewer.review:
        raise Rejected("forbidden", 403)
    try:
        note = _bounded_text(request.note.strip(), "note", 300)
    except ValueError:
        raise Rejected("invalid_note", 422) from None
    store = state.store
    with store._connection(
        write=True, search=True, operation="investigation_review"
    ) as db:
        facts, _ = _identity(db, state, viewer, request.incident_id, large=True)
        if (
            facts["version"] != request.version
            or facts["incident_id"] != request.incident_id
            or request.state not in TRIAGE_TRANSITIONS[facts["triage"]]
        ):
            raise Rejected("evidence_changed", 409)
        store._set_triage(
            db,
            request.incident_id,
            request.state,
            _iso(datetime.now(timezone.utc)),
            actor=viewer.actor,
            cause="manual",
            note=note,
        )
    state.console_cache.invalidate()
    return dict(changed=True, incident_id=request.incident_id, state=request.state)
