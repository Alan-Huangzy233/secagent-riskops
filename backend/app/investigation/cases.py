"""One authorized SSH case revision, plus explicitly linked saved projections."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import sqlite3
import time
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from ..telemetry import http_incident_search as web
from ..telemetry import http_incidents
from ..telemetry import network_search as ns
from ..telemetry.evidence_review import joint_review
from ..telemetry.joint_case_contract import CaseStoreError
from ..telemetry.joint_case_query import open_query
from ..telemetry.joint_config import compile_joint_config
from ..telemetry.store import TRIAGE_TRANSITIONS, _bounded_text, _iso
from .access import catalog, digest, encode, Rejected
from . import model
from .search import Limited, reader


class Case(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    incident_id: str = Field(min_length=1, max_length=256)
    channel: Literal["ssh", "http"] = "ssh"
    page: int = Field(1, ge=1, le=10000)
    version: str | None = Field(None, max_length=64)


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
    sources = {row[0]}
    for table in ("incident_sources", "incident_evidence"):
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


def _identity(db, state, viewer, iid):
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
    content, count, total = hashlib.sha256(), 0, 0
    for item in db.execute(
        "SELECT source_id,event_id,snapshot_json FROM incident_evidence "
        "WHERE incident_id=? ORDER BY event_ts,source_id,event_id LIMIT 10001",
        (iid,),
    ):
        payload = item["snapshot_json"].encode()
        count += 1
        total += len(payload)
        if count > 10000 or total > 8 * 1024 * 1024:
            raise Limited()
        raw = json.loads(payload)
        if (
            raw.get("source_id") != item["source_id"]
            or raw.get("event_id") != item["event_id"]
        ):
            raise Rejected("evidence_changed", 409)
        content.update(
            encode(
                [
                    item["source_id"],
                    item["event_id"],
                    hashlib.sha256(payload).hexdigest(),
                ]
            )
        )
    if count != snapshot["evidence_count"]:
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
        evidence_count=count,
        rules=case["rules"],
        assessment=case["assessment"],
        evidence_sha256=content.hexdigest(),
        gaps=snapshot["completeness_reasons"],
        triage=case["triage_status"],
        last_review=log[0]["seq"] if log else 0,
    )
    return dict(
        **facts, version=digest(facts), log=log[:50], more_reviews=len(log) > 50
    ), snapshot


def _observations(db, iid, sources, page):
    items = []
    for row in db.execute(
        """SELECT source_id,event_id,snapshot_json FROM incident_evidence WHERE incident_id=?
                             ORDER BY event_ts,source_id,event_id LIMIT 40 OFFSET ?""",
        (iid, (page - 1) * 40),
    ):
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


def _receipt_times(state, linked):
    """Receipts are separate annotations. Do not mutate the saved projection."""
    store = getattr(state, "network_store", None)
    if store is None or not linked:
        return
    budget = ns._Budget()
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


def _joint(state, viewer, facts, family):
    """A peer match is a candidate. Require a saved, mapped case reference too."""
    linked = []
    if not getattr(state.config, "joint_cases", None):
        return dict(status="unavailable", items=[])
    try:
        spec = compile_joint_config(state.config)
        assets = {
            m.asset_id
            for m in spec.scope.mappings
            if set(m.ssh_source_ids).intersection(facts["source_ids"])
            and all(viewer.allows("ssh", s) for s in m.ssh_source_ids)
            and all(viewer.allows("network", n.source_id) for n in m.network_bindings)
        }
        if not assets:
            return dict(status="outside_scope", items=[])
        query = open_query(
            spec.database_path,
            spec.scope,
            spec.limits,
            catalog_min_seq=spec.catalog_min_seq,
        )
        page = query.list_cases(
            dict(ip=facts["src_ip"], start=facts["first_seen"], end=facts["last_seen"]),
            limit=6,
        )
        partial = page["total_pages"] > 1
        deadline = time.monotonic() + 2
        for row in page["items"]:
            if time.monotonic() > deadline:
                partial = True
                break
            if row["asset_id"] not in assets:
                continue
            detail = query.case_detail(row["case_id"], row["revision"])
            projection = detail["projection"]
            observations = projection["timeline"]
            if projection["asset_id"] != row["asset_id"] or not all(
                viewer.allows(obs["kind"], obs["source_id"]) for obs in observations
            ):
                continue
            if not projection["timeline_complete"]:
                partial = True
            if not any(
                obs["kind"] == "ssh"
                and obs["source_id"] in facts["source_ids"]
                and any(
                    r["canonical_incident_id"] in family or r["incident_id"] in family
                    for r in obs["incident_refs"]
                )
                for obs in observations
            ):
                continue
            network = [
                dict(
                    kind="network",
                    event_id=obs["event_id"],
                    source_id=obs["source_id"],
                    occurred_us=obs["event_ts_us"],
                    received=None,
                    case_id=row["case_id"],
                    revision=row["revision"],
                )
                for obs in observations
                if obs["kind"] == "network"
            ]
            linked.append(
                dict(
                    case_id=row["case_id"],
                    asset=row["asset_id"],
                    revision=row["revision"],
                    state=projection["state"],
                    evidence=joint_review(detail),
                    network=network[:20],
                    limited=len(network) > 20,
                )
            )
        _receipt_times(state, linked)
        return dict(
            status="incomplete" if partial else "ok" if linked else "no_match",
            items=linked,
        )
    except (CaseStoreError, ValueError, KeyError, TypeError, OSError, sqlite3.Error):
        return dict(status="unavailable", items=[])


def _check(request, version, count):
    if (request.version is not None or request.page > 1) and request.version != version:
        raise Rejected("evidence_changed", 409)
    if request.page > max(1, (count + 39) // 40):
        raise Rejected("expired", 409)


def _http(state, viewer, request):
    sources = {
        s["id"]: s["services"]
        for s in catalog(state.config, viewer)
        if s["channel"] == "http"
    }
    if not sources or state.http_store is None:
        raise Rejected()
    with reader(state.http_store.path) as db:
        row = db.execute(
            "SELECT * FROM http_incidents WHERE incident_id=?", (request.incident_id,)
        ).fetchone()
        if not row or row["service_id"] not in sources.get(row["source_id"], ()):
            raise Rejected()
        payload = web._decode(row)
        version = str(payload["revision"])
        count = payload["evidence_count"]
        _check(request, version, count)
        data = http_incidents.evidence(
            db,
            request.incident_id,
            revision=payload["revision"],
            page=request.page,
            limit=40,
        )
        if data is None or data["total"] != count:
            raise Rejected("evidence_changed", 409)
        events = []
        for item in data["items"]:
            if (
                item["source_id"] != row["source_id"]
                or item["service_id"] != row["service_id"]
            ):
                raise Rejected("evidence_changed", 409)
            events.append(
                dict(
                    kind="http",
                    event_id=item["event_id"],
                    source_id=item["source_id"],
                    occurred=item["timestamp"],
                    received=None,
                    event_type=item["method"] + " " + str(item["status"]),
                )
            )
        facts = {
            k: payload[k]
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
            )
        }
        facts.update(
            src_ip=payload["client_ip"],
            source_ids=[row["source_id"]],
            version=version,
            gaps=[payload["coverage"]] if payload["coverage"] != "complete" else [],
            log=[],
            triage=None,
        )
        return dict(
            channel="http",
            requested_id=request.incident_id,
            case=facts,
            events=events,
            page=request.page,
            review_allowed=False,
            joint=dict(status="unsupported", items=[]),
            ai=None,
        )


def detail(state, viewer, request):
    if request.channel == "http":
        return _http(state, viewer, request)
    with reader(state.store.path, bytes_limit=524288) as db:
        facts, snapshot = _identity(db, state, viewer, request.incident_id)
        _check(request, facts["version"], facts["evidence_count"])
        events = _observations(
            db, facts["incident_id"], facts["source_ids"], request.page
        )
    linked = _joint(state, viewer, facts, snapshot["related_incident_ids"])
    return dict(
        channel="ssh",
        requested_id=request.incident_id,
        case=facts,
        events=events,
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
        facts, _ = _identity(db, state, viewer, request.incident_id)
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
