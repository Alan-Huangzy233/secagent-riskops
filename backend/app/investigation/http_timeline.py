"""Authorized HTTP observations and revision-bound redacted case export.

This reader never opens an ingestion store or invokes analysis. Cases retain
their own evidence even after a normalized observation has expired.
"""

from __future__ import annotations

from contextlib import contextmanager
import hashlib
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, SecretStr

from ..telemetry import http_incident_search as web
from ..telemetry import http_incidents, http_provenance
from . import network, search
from .access import Rejected, catalog, digest

NOTE = (
    "时间按请求发生时刻排序。采集时间来自首次批次，接收时间来自该批持久回执。"
    "连接对端可能是代理，未使用转发头，无法据此识别原始访问者。仅限保留的规范化记录。"
)
_STREAM = r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$"
_VERSION = r"^[0-9a-f]{64}$"
_GROUP = "http-observations-v1"
_METHODS = frozenset(
    {"GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "CONNECT", "TRACE"}
)


class _Input(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)


class Timeline(_Input):
    start: str = Field(max_length=40)
    end: str = Field(max_length=40)
    ip: str | None = Field(None, min_length=1, max_length=45)
    node: str | None = Field(None, min_length=1, max_length=253)
    source: str | None = Field(None, pattern=r"^http/[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
    service: str | None = Field(None, pattern=_STREAM)
    limit: int = Field(12, ge=1, le=50)
    cursor: str | None = Field(None, min_length=1, max_length=2048)


class Observation(_Input):
    source_id: str = Field(pattern=_STREAM)
    service_id: str = Field(pattern=_STREAM)
    event_id: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
    version: str = Field(pattern=_VERSION)


class Export(_Input):
    incident_id: str = Field(min_length=1, max_length=256)
    version: str = Field(pattern=_VERSION)
    passphrase: SecretStr = Field(min_length=1, max_length=256)


def _sources(state, viewer):
    sources = {
        s["id"]: s for s in catalog(state.config, viewer) if s["channel"] == "http"
    }
    if not sources or state.http_store is None:
        raise Rejected()
    return sources


def _node(sources, source, service):
    if source not in sources or service not in sources[source]["services"]:
        raise Rejected()
    return sources[source]["node"]


def _file(path):
    info = Path(path).stat()
    return info.st_dev, info.st_ino


@contextmanager
def _snapshot(state):
    path = state.http_store.path
    before = _file(path)
    with search.reader(path) as db:
        producer = http_incidents.meta(db, "producer_id")
        if not producer:
            raise ValueError("Missing HTTP store identity")
        yield db, digest([before, producer, getattr(state, "evidence_epoch", None)])
    if before != _file(path):
        raise Rejected("expired", 409)


class _Projection:
    """One byte budget for the selected records and their distinct ACKs."""

    def __init__(self, db, generation, limit=None):
        self.remaining = web.MAX_SELECTED_BYTES if limit is None else limit
        self.generation = generation
        self.origins = http_provenance.Origins(db, self.account)

    def account(self, raw):
        size = len(raw.encode("utf-8"))
        self.remaining -= size
        if size > web.MAX_RECORD_BYTES or self.remaining < 0:
            raise search.Limited()

    def observation(self, row, node, peer=None):
        self.account(row["record_json"])
        event = http_provenance.normalized(
            row["record_json"],
            row["source_id"],
            row["service_id"],
            row["event_id"],
            row["event_ts"],
        )
        if peer is not None and peer != event.client_ip:
            raise Rejected("evidence_changed", 409)
        receipt = self.origins.resolve(event, row["record_hash"], row["origin"])
        method = event.method if event.method in _METHODS else "OTHER"
        return dict(
            kind="http",
            source_id=event.source_id,
            service_id=event.service_id,
            node=node,
            event_id=event.event_id,
            src_ip=event.client_ip,
            peer_role="connection_peer",
            method=method,
            status=event.status,
            event_type=f"{method} {event.status}",
            occurred=event.timestamp,
            **receipt,
            version=digest(
                [_GROUP, self.generation, node, row["record_hash"], row["origin"]]
            ),
        )


_KEYS = """SELECT e.seq,e.source_id,e.service_id,e.event_id,e.event_ts,
                   r.record_hash,o.value AS origin"""
_LINKS = f"""LEFT JOIN http_receipts r ON r.source_id=e.source_id AND r.service_id=e.service_id
                 AND r.event_id=e.event_id
              LEFT JOIN http_analysis_meta o ON o.name='{http_provenance.PREFIX}'||r.record_hash"""


def _page(db, selected, first, last, peer, limit, position):
    """Use the same authorized key digest and insertion fence as case search."""
    scope, args = http_incidents.enrollment(selected, "e.")
    sql = _KEYS + " FROM http_events e " + _LINKS + " WHERE " + scope
    if peer is not None:
        sql += " AND json_extract(e.record_json,'$.client_ip')=?"
        args.append(peer)
    sql += """ AND e.event_ts BETWEEN ? AND ? AND e.seq<=?
               ORDER BY e.event_ts DESC,e.source_id,e.service_id,e.event_id LIMIT ?"""
    try:
        return search._page(
            db, "http_events", sql, [*args, first, last], limit, position
        )
    except network.Expired:
        raise Rejected("expired", 409) from None


def timeline(state, viewer, command):
    q, first, last = search.Query(channel="http", **command.model_dump()).normalized()
    peer = web.canonical_ip(q.ip) if q.ip else None
    sources = _sources(state, viewer)
    selected = {
        s["id"]: [q.service] if q.service else s["services"]
        for s in sources.values()
        if (not q.node or q.node == s["node"])
        and (not q.source or q.source == s["key"])
        and (not q.service or q.service in s["services"])
    }
    if not selected:
        raise Rejected()
    navigation = state.soc_navigation
    with _snapshot(state) as (db, generation):
        binding = digest(
            [
                _GROUP,
                generation,
                viewer.binding,
                sources,
                q.model_dump(exclude={"cursor"}),
            ]
        )
        position = expires = None
        if q.cursor:
            position, expires = navigation.read_private(q.cursor, binding)
        page, more = _page(
            db, selected, first / 1e6, last / 1e6, peer, q.limit, position
        )
        projection = _Projection(db, generation)
        items = []
        for row in page:
            node = _node(sources, row["source_id"], row["service_id"])
            raw = db.execute(
                "SELECT record_json FROM http_events WHERE seq=?", (row["seq"],)
            ).fetchone()
            items.append(
                projection.observation({**row, "record_json": raw[0]}, node, peer)
            )
    return dict(
        status="ok" if items else "no_match",
        coverage="retained_only",
        items=items,
        note=NOTE,
        next=navigation.save_private(binding, more, expires) if more else None,
    )


def observation(state, viewer, command):
    sources = _sources(state, viewer)
    node = _node(sources, command.source_id, command.service_id)
    with _snapshot(state) as (db, generation):
        row = db.execute(
            _KEYS
            + ",e.record_json FROM http_events e "
            + _LINKS
            + " WHERE e.source_id=? AND e.service_id=? AND e.event_id=?",
            (command.source_id, command.service_id, command.event_id),
        ).fetchone()
        if row is None:
            raise Rejected()
        data = _Projection(db, generation).observation(row, node)
        if data["version"] != command.version:
            raise Rejected("evidence_changed", 409)
        return data


_EVIDENCE = (
    """
    WITH observations AS (
        SELECT i.source_id,i.service_id,f.event_id,f.event_ts,f.record_json
        FROM http_incidents i
        JOIN http_evidence_membership m ON m.incident_id=i.incident_id
        JOIN http_evidence f ON f.incident_id=m.incident_id AND f.event_id=m.event_id
        WHERE i.incident_id=? AND m.from_revision<=i.revision
          AND (m.to_revision IS NULL OR m.to_revision>=i.revision)
    )
    SELECT e.*,r.record_hash,o.value AS origin FROM observations e
    """
    + _LINKS
    + " ORDER BY e.event_ts,e.event_id LIMIT ?"
)


def _case(state, viewer, identity, page):
    """Verify the current revision and complete ordered evidence once.

    page=None is reserved for the audited export, never a caller's page limit.
    """
    sources = _sources(state, viewer)
    with _snapshot(state) as (db, generation):
        row = db.execute(
            "SELECT * FROM http_incidents WHERE incident_id=?", (identity,)
        ).fetchone()
        if not row:
            raise Rejected()
        node = _node(sources, row["source_id"], row["service_id"])
        projection = _Projection(db, generation, 8 * 1024 * 1024)
        projection.account(row["payload_json"])
        payload = web._decode(row)
        if http_incidents.get_case(db, identity, row["revision"]) != payload:
            raise Rejected("evidence_changed", 409)
        summary = web.public_case(payload)
        evidence = hashlib.sha256(b"[")
        origins = hashlib.sha256()
        events, count = [], 0
        for observation in db.execute(_EVIDENCE, (identity, search.MAX_ROWS + 1)):
            if count >= search.MAX_ROWS:
                raise search.Limited()
            event = projection.observation(observation, node, summary["client_ip"])
            if count:
                evidence.update(b",")
            evidence.update(observation["record_json"].encode("utf-8"))
            origins.update(event["version"].encode("ascii"))
            if page is None or count // 40 + 1 == page:
                events.append(event)
            count += 1
        evidence.update(b"]")
        if (
            count != summary["evidence_count"]
            or evidence.hexdigest() != summary["evidence_sha256"]
        ):
            raise Rejected("evidence_changed", 409)
        facts = {
            k: summary[k]
            for k in (
                "incident_id",
                "evidence_count",
                "evidence_sha256",
                "rules",
                "assessment",
                "first_seen",
                "last_seen",
                "title",
                "service_id",
                "coverage",
                "active",
                "stale",
            )
        }
        facts.update(
            src_ip=summary["client_ip"],
            source_ids=[row["source_id"]],
            node=node,
            version=str(row["revision"]),
            peer_role="connection_peer",
            export_version=digest(
                ["http-case-v1", generation, node, summary, origins.hexdigest()]
            ),
            gaps=[summary["coverage"]] if summary["coverage"] != "complete" else [],
            log=[],
            triage=None,
        )
        return facts, events


def case_page(state, viewer, request):
    facts, events = _case(state, viewer, request.incident_id, request.page)
    version = getattr(request, "http_snapshot", None)
    if version is not None and version != facts["export_version"]:
        raise Rejected("evidence_changed", 409)
    return facts, events


def _redacted(site, event):
    stream = [event["source_id"], event["service_id"]]
    return dict(
        source_id=site.mac("http-source", stream[0]),
        service_id=site.mac("http-service", stream),
        event_id=site.mac("http-event", [*stream, event["event_id"]]),
        batch_id=site.mac("http-batch", [*stream, event["batch_id"]])
        if event["batch_id"]
        else None,
        occurred=event["occurred"],
        collected=event["collected"],
        received=event["received"],
        method=event["method"],
        status=event["status"],
    )


def export_case(db, site, state, person, viewer, command):
    """Call only from Directory.sensitive, under the same audited write lock."""
    from ..team import audit

    person.need("read")
    person.need("cases.export")
    if (
        person.name != viewer.actor
        or person.session != viewer.session
        or person.sources != viewer.sources
    ):
        raise Rejected("forbidden", 403)
    try:
        facts, events = _case(state, viewer, command.incident_id, None)
    except web.HttpIncidentSearchUnavailable:
        raise Rejected("unavailable", 503) from None
    if command.version != facts["export_version"]:
        raise Rejected("evidence_changed", 409)
    data = {
        k: facts[k]
        for k in (
            "version",
            "export_version",
            "evidence_count",
            "evidence_sha256",
            "first_seen",
            "last_seen",
            "coverage",
            "active",
            "stale",
        )
    }
    data.update(
        channel="http",
        case=site.mac("http-case", facts["incident_id"]),
        events=[_redacted(site, item) for item in events],
    )
    audit.record(
        db,
        site,
        person,
        "case.exported",
        case=data["case"],
        kind="http",
        revision=data["version"],
        count=data["evidence_count"],
        evidence=data["export_version"],
        result=digest(data),
        reason="redacted",
    )
    return data
