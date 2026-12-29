"""Bounded read-only cross-channel search. Each group has its own snapshot."""

from __future__ import annotations

from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
from pathlib import Path
import sqlite3
import time
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from ..telemetry import http_incident_search as web
from ..telemetry import network_search as ns
from ..telemetry.network_classify import (
    CLASSIFIER_VERSION,
    PROTOCOL_FILTERS,
    classify_event,
)
from ..telemetry.store import _INCIDENT_FROM, _TRIAGE_STATE
from . import network
from .access import Rejected, catalog, digest, encode

MAX_ROWS = 10_000
MAX_DIGEST_BYTES = 4_194_304
MAX_STEPS = 1_000_000
CHANNEL = {"ssh": "ssh", "events": "ssh", "http": "http", "network": "network"}
NOTES = {
    "ssh": "SSH 认证日志解析的连接对端。告警按证据时段重叠查询。",
    "events": "SSH 日志解析的连接对端。只含保留的观测字段。",
    "http": "HTTP 连接对端可能是代理。按案件所属小时重叠查询，不使用转发头。原始 HTTP 日志检索未支持。",
    "network": "网络记录观察到的来源地址。端口提示不能证明应用、访问成功或人员身份。",
}


class Query(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    ip: str | None = Field(None, min_length=1, max_length=45)
    start: str = Field(max_length=40)
    end: str = Field(max_length=40)
    channel: Literal["all", "ssh", "events", "http", "network"] = "all"
    node: str | None = Field(None, min_length=1, max_length=253)
    source: str | None = Field(
        None, pattern=r"^(ssh|http|network)/[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$"
    )
    service: str | None = Field(None, min_length=1, max_length=64)
    protocol: str | None = Field(None, min_length=1, max_length=24)
    triage: Literal["pending", "resolved", "acknowledged"] | None = None
    limit: int = Field(12, ge=1, le=50)
    cursor: str | None = Field(None, min_length=1, max_length=2048)

    def normalized(self):
        try:
            first, start = ns._endpoint(self.start)
            last, end = ns._endpoint(self.end)
            if (
                not 0 <= last - first <= ns.MAX_WINDOW_US
                or (self.ip and "%" in self.ip)
                or (self.protocol and self.protocol not in PROTOCOL_FILTERS)
                or sum(bool(k) for k in (self.service, self.protocol, self.triage)) > 1
            ):
                raise ValueError
            ip = str(ipaddress.ip_address(self.ip)) if self.ip else None
            return (
                self.model_copy(update=dict(ip=ip, start=start, end=end)),
                first,
                last,
            )
        except (ValueError, OverflowError):
            raise Rejected("invalid_query", 422) from None


class Limited(Exception):
    pass


@contextmanager
def reader(path, *, deadline=None, bytes_limit=131072, prepare=None):
    """Shared bound for the count-free selection and its projection."""
    steps = 0
    if deadline is None:
        deadline = time.monotonic() + 2

    def check():
        if steps >= MAX_STEPS or time.monotonic() >= deadline:
            raise Limited()

    def progress():
        nonlocal steps
        steps += 1000
        return int(steps >= MAX_STEPS or time.monotonic() >= deadline)

    check()
    uri = Path(path).resolve(strict=True).as_uri() + "?mode=ro"
    with closing(
        sqlite3.connect(uri, uri=True, isolation_level=None, timeout=0.25)
    ) as db:
        db.row_factory = sqlite3.Row
        db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, bytes_limit)
        db.set_progress_handler(progress, 1000)
        try:
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA query_only=ON")
            db.execute("BEGIN")
            if prepare is not None:
                prepare(db)
            yield db
            check()
        except sqlite3.Error as exc:
            check()
            if (getattr(exc, "sqlite_errorcode", 0) & 255) in (
                sqlite3.SQLITE_BUSY,
                sqlite3.SQLITE_LOCKED,
            ):
                raise Limited() from None
            raise


def _page(db, table, sql, params, limit, position):
    """Digest only small projected keys, never raw records or all JSON.

    Retained mutable cases lack an immutable sequence for revisions. Re-check
    the authorized matching set below a fixed high-water rowid. A deletion,
    merge, reparse or revision change invalidates navigation explicitly.
    """
    high = db.execute("SELECT coalesce(max(rowid),0) FROM " + table).fetchone()[0]
    if position is not None:
        high = position["high"]
    offset = position["offset"] if position else 0
    rows = db.execute(sql, (*params, high, MAX_ROWS + 1))
    guard = hashlib.sha256()
    selected = []
    count = size = 0
    for row in rows:
        block = encode(list(row))
        size += len(block)
        if size > MAX_DIGEST_BYTES or count >= MAX_ROWS:
            raise Limited()
        guard.update(block)
        if offset <= count < offset + limit:
            selected.append(dict(row))
        count += 1
    signature = guard.hexdigest()
    if position is not None and signature != position["digest"]:
        raise network.Expired()
    next_position = None
    if count > offset + limit:
        next_position = dict(high=high, digest=signature, offset=offset + limit)
    return selected, next_position


def _ssh(db, q, ids, allowed, start, end, position):
    from . import large_cases

    service = q.channel
    args = []
    if service == "events":
        sql = """SELECT source_id,event_id,event_type,timestamp AS occurred,received_at AS received,src_ip
                 FROM events WHERE """
        if q.ip:
            sql += "src_ip=? AND "
            args.append(q.ip)
        sql += """event_ts BETWEEN ? AND ? AND source_id IN (SELECT value FROM json_each(?))
                  AND rowid<=? ORDER BY event_ts DESC,source_id,event_id LIMIT ?"""
        return _page(
            db, "events", sql, [*args, start, end, json.dumps(ids)], q.limit, position
        )
    sql = f"""SELECT incidents.incident_id,incidents.source_id,incidents.title,incidents.src_ip,
        incidents.first_seen,incidents.last_seen AS occurred,incidents.created_at AS registered,
        incidents.failure_count,{_TRIAGE_STATE} AS triage,incident_scores.score
        {_INCIDENT_FROM} WHERE incidents.status!='merged' """
    if q.ip:
        sql += " AND incidents.src_ip=?"
        args.append(q.ip)
    if q.triage:
        sql += f" AND {_TRIAGE_STATE}=?"
        args.append(q.triage)
    sql += """ AND incidents.last_ts>=? AND incidents.first_ts<=?
        AND (incidents.source_id IN (SELECT value FROM json_each(?)) OR EXISTS (
            SELECT 1 FROM incident_sources m WHERE m.incident_id=incidents.incident_id
            AND m.source_id IN (SELECT value FROM json_each(?))))
        AND incidents.source_id IN (SELECT value FROM json_each(?))
        AND NOT EXISTS (SELECT 1 FROM incident_sources a WHERE a.incident_id=incidents.incident_id
            AND a.source_id NOT IN (SELECT value FROM json_each(?)))
        AND (EXISTS (SELECT 1 FROM incident_details d WHERE d.incident_id=incidents.incident_id AND d.evidence_count>?)
            OR NOT EXISTS (SELECT 1 FROM incident_evidence b WHERE b.incident_id=incidents.incident_id
            AND b.source_id NOT IN (SELECT value FROM json_each(?))))
        AND incidents.rowid<=? ORDER BY incidents.last_ts DESC,incidents.incident_id LIMIT ?"""
    members = json.dumps(ids)
    scope = json.dumps(allowed)
    rows, more = _page(
        db,
        "incidents",
        sql,
        [*args, start, end, members, members, scope, scope, large_cases.MANY, scope],
        q.limit,
        position,
    )
    for row in rows:
        contributors = {
            r[0]
            for r in db.execute(
                "SELECT source_id FROM incident_sources WHERE incident_id=?",
                (row["incident_id"],),
            )
        }
        row["source_ids"] = sorted(contributors | {row["source_id"]})
    return rows, more


def _http(db, q, sources, start, end, position):
    from ..telemetry import http_incidents

    # Bind services to *their own* source, even if the same name occurs at two nodes.
    selected = {s["id"]: [q.service] if q.service else s["services"] for s in sources}
    enrollment, enrolled_args = http_incidents.enrollment(selected)
    table = "http_incidents INDEXED BY http_incidents_stream"
    if q.ip:
        table, total = web.peer_candidates(
            db, web.canonical_ip(q.ip), selected,
            high=position["high"] if position else None,
        )
        if total > web.MAX_PEER_CASES:
            raise Limited()
    sql = f"""SELECT seq,source_id,service_id,incident_id,revision,client_ip,active,coverage,score,hour
             FROM {table} WHERE """
    args = []
    if q.ip:
        sql += "client_ip=? AND "
        args.append(web.canonical_ip(q.ip))
    sql += f"""hour>? AND hour<=? AND {enrollment}
        AND seq<=? ORDER BY hour DESC,seq DESC LIMIT ?"""
    rows, more = _page(
        db,
        "http_incidents",
        sql,
        [*args, start - 3600, end, *enrolled_args],
        q.limit,
        position,
    )
    total_bytes = 0
    for item in rows:
        full = db.execute(
            "SELECT * FROM http_incidents WHERE seq=?", (item.pop("seq"),)
        ).fetchone()
        size = len(full["payload_json"].encode())
        total_bytes += size
        if size > web.MAX_RECORD_BYTES or total_bytes > web.MAX_SELECTED_BYTES:
            raise Limited()
        payload = web.public_case(web._decode(full))
        item.update(
            title=payload["title"],
            node=next(s["node"] for s in sources if s["id"] == item["source_id"]),
            peer_role="connection_peer",
            version=str(payload["revision"]),
            stale=payload["stale"],
            occurred=payload["last_seen"],
            first_seen=payload["first_seen"],
            evidence_count=payload["evidence_count"],
            src_ip=payload["client_ip"],
            rules=[r["rule_id"] for r in payload["rules"]],
            updated=payload["updated_at"],
        )
    return rows, more


def _plans(q, visible, cfg):
    kinds = list(CHANNEL) if q.channel == "all" else [q.channel]
    if q.service:
        kinds = [k for k in kinds if k == "http"]
    if q.protocol:
        kinds = [k for k in kinds if k == "network"]
    if q.triage:
        kinds = [k for k in kinds if k == "ssh"]
    if q.source:
        kinds = [k for k in kinds if q.source.startswith(CHANNEL[k] + "/")]
    if not kinds:
        raise Rejected("incompatible_filters", 422)
    for kind in kinds:
        channel = CHANNEL[kind]
        enrolled = channel == "ssh" or getattr(cfg, channel + "_ingest") is not None
        permitted = [s for s in visible if s["channel"] == channel]
        sources = [
            s
            for s in permitted
            if (not q.node or q.node == s["node"])
            and (not q.source or q.source == s["key"])
            and (not q.service or q.service in s["services"])
        ]
        state = None
        if not enrolled:
            state = "unavailable"
        elif not permitted or (
            q.source and not any(s["key"] == q.source for s in permitted)
        ):
            state = "forbidden"
        elif not sources:
            state = "outside_filter"
        elif kind in ("network", "events") and not q.ip:
            state = "ip_required"
        if kind != "network" or state:
            yield kind, kind, sources, state
        else:
            for s in sources:
                yield s["key"], kind, [s], None


def _network_view(item):
    return dict(
        source_id=item["source_id"],
        event_id=item["event_id"],
        src_ip=item["src_ip"],
        occurred_us=item["journal_realtime_us"],
        received_us=item["received_at_us"],
        protocol=classify_event(item)["transport"],
        dst_port=item.get("dst_port"),
        coverage=item["coverage"],
        seq=item["seq"],
    )


def _coverage(db, item, ids, q, store):
    scoped = json.dumps(ids)
    last = db.execute(
        "SELECT min(last_seen),count(*) FROM sources WHERE source_id IN "
        "(SELECT value FROM json_each(?))",
        (scoped,),
    ).fetchone()
    item["oldest_last_receipt"] = last[0] if last[1] == len(ids) else None
    item["known_gap"] = bool(
        db.execute(
            """SELECT 1 FROM collection_issues WHERE category='gap'
        AND source_id IN (SELECT value FROM json_each(?))
        AND (started_at IS NULL OR started_at<=?) AND (ended_at IS NULL OR ended_at>?) LIMIT 1""",
            (scoped, q.end, q.start),
        ).fetchone()
    )
    if q.channel == "events":
        cleanup = db.execute(
            "SELECT value FROM maintenance WHERE name='last_cleanup'"
        ).fetchone()
        if cleanup:
            floor = datetime.fromisoformat(cleanup[0]).replace(
                tzinfo=timezone.utc
            ) - timedelta(days=store.retention_days)
            item["expired_window"] = datetime.fromisoformat(q.end) < floor


def search(state, viewer, query):
    q, first, last = query.normalized()
    cfg = state.config
    visible = catalog(cfg, viewer)
    ssh = [s["id"] for s in visible if s["channel"] == "ssh"]
    params = q.model_dump(exclude={"cursor"})
    binding = digest(
        [
            "soc-search",
            viewer.binding,
            visible,
            params,
            CLASSIFIER_VERSION,
            getattr(state, "evidence_epoch", None),
        ]
    )
    group = position = expires = None
    if q.cursor:
        (group, position), expires = state.soc_navigation.read_private(q.cursor, binding)
    groups = []
    budget = None
    deadline = time.monotonic() + 4
    for key, kind, sources, reason in _plans(q, visible, cfg):
        if group and key != group:
            continue
        ids = [s["id"] for s in sources]
        item = dict(
            key=key,
            kind=kind,
            sources=ids,
            items=[],
            next=None,
            status=reason,
            note=NOTES[kind],
            coverage="incomplete",
            scope="retained_only",
            observed_ip=None,
        )
        groups.append(item)
        if reason:
            continue
        try:
            local = q.model_copy(update=dict(channel=kind))
            item["observed_ip"] = (
                web.canonical_ip(q.ip) if kind == "http" and q.ip else q.ip
            )
            if kind == "network":
                if budget is None:
                    budget = ns._Budget()
                    budget.deadline = min(deadline, budget.deadline)
                result = network.search(
                    state.network_store,
                    state.soc_index,
                    source_id=ids[0],
                    ip=q.ip,
                    start=q.start,
                    end=q.end,
                    protocol=q.protocol,
                    limit=q.limit,
                    position=position,
                    budget=budget,
                )
                rows, more = (
                    [_network_view(row) for row in result["items"]],
                    result["position"],
                )
                item["indexed"] = result["indexed"]
                if result["projection"] is not None:
                    item["projection"] = result["projection"]
                item["expired_window"] = result["history_expired"]
                item["last_receipt_us"] = result["observed_through_us"]
            else:
                store = state.http_store if kind == "http" else state.store
                with reader(
                    store.path, deadline=min(deadline, time.monotonic() + 2),
                    prepare=getattr(store, "prepare", None),
                ) as db:
                    if kind == "http":
                        rows, more = _http(
                            db, local, sources, first / 1e6, last / 1e6, position
                        )
                    else:
                        rows, more = _ssh(
                            db, local, ids, ssh, first / 1e6, last / 1e6, position
                        )
                        _coverage(db, item, ids, local, store)
            item.update(
                items=rows,
                status="ok"
                if rows
                else "expired"
                if item.get("expired_window")
                else "no_match",
            )
            if more is not None:
                item["next"] = state.soc_navigation.save_private(
                    binding, (key, more), expires
                )
        except network.Expired as exc:
            item["status"] = "expired"
            if kind == "network" and state.soc_index is not None:
                item["projection"] = exc.projection
        except Limited:
            item["status"] = "timeout"
        except ns.NetworkSearchUnavailable:
            item["status"] = (
                "timeout"
                if budget.steps >= ns.MAX_VM_STEPS
                or time.monotonic() >= budget.deadline
                or budget.bytes_read > ns.MAX_JSON_BYTES
                else "unavailable"
            )
            if kind == "network" and state.soc_index is not None:
                item["projection"] = network.index.status(
                    "budget" if item["status"] == "timeout" else "index_unavailable"
                )
        except (
            ValueError,
            TypeError,
            KeyError,
            AttributeError,
            OSError,
            sqlite3.Error,
            OverflowError,
            RecursionError,
            web.HttpIncidentSearchUnavailable,
        ):
            item["status"] = "unavailable"
    if not groups:
        raise Rejected("expired", 409)
    return dict(
        query=params,
        groups=groups,
        raw_http="unsupported",
        coverage_complete=False,
        model_calls=0,
        actions=0,
    )
