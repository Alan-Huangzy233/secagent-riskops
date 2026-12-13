"""Evidence for manual pointers. Peer equality never establishes identity or authority."""

from __future__ import annotations

from datetime import datetime

from ..investigation import cases, http_timeline, links, search
from ..investigation.access import catalog, digest, Rejected
from ..telemetry import network_search as ns
from ..telemetry.joint_config import compile_joint_config
from ..telemetry.joint_case_query import open_query
from .base import intact, require


def project(facts):
    """Drop operational state, local comments and archive timestamps from the evidence hash."""
    fields = (
        "incident_id",
        "source_ids",
        "src_ip",
        "first_seen",
        "last_seen",
        "title",
        "failure_count",
        "success_count",
        "evidence_count",
        "rules",
        "assessment",
        "evidence_sha256",
        "gaps",
    )
    return dict(
        id=facts["incident_id"],
        sources=sorted("ssh/" + s for s in facts["source_ids"]),
        first=facts["first_seen"],
        last=facts["last_seen"],
        count=facts["evidence_count"],
        score=facts["assessment"]["score"],
        priority=facts["assessment"].get("priority") or "unranked",
        gaps=facts["gaps"],
        evidence=facts["evidence_sha256"],
        assessment=digest([facts["rules"], facts["assessment"]]),
        material=digest({key: facts[key] for key in fields}),
    )


def _assets(state, viewer, facts):
    if not state.config.joint_cases:
        return {}
    spec = compile_joint_config(state.config)
    return {
        m.asset_id: m
        for m in spec.scope.mappings
        if set(m.ssh_source_ids).intersection(facts["source_ids"])
        and all(viewer.allows("ssh", s) for s in m.ssh_source_ids)
        and all(viewer.allows("network", n.source_id) for n in m.network_bindings)
    }


def _network(db, budget, obs):
    r = db.execute(
        """SELECT e.* FROM network_events e JOIN network_receipts r USING(source_id,event_id)
           WHERE e.source_id=? AND e.event_id=? AND e.journal_realtime_us=?
           AND r.kind='event' AND r.journal_realtime_us=e.journal_realtime_us
           AND e.received_at_us=r.received_at_us AND e.collected_at_us=r.collected_at_us""",
        (obs["source_id"], obs["event_id"], obs["event_ts_us"]),
    ).fetchone()
    if not r:
        return None
    event = ns._event(r, obs["source_id"], budget)
    if any(
        event[k] != obs[k]
        for k in ("boot_id", "src_ip", "dst_ip", "protocol", "dst_port", "direction")
    ) or (
        event["source_profile_revision"] != obs["profile_revision"]
        or event["journal_monotonic_us"] != obs["monotonic_us"]
    ):
        return None
    return digest([r["source_id"], r["event_id"], r["event_json"], r["received_at_us"]])


def _point(kind, identity, version, asset, sources, first, last, material, **details):
    item = dict(
        kind=kind,
        id=identity,
        version=str(version),
        asset=asset,
        sources=sorted(set(sources)),
        window=[first, last],
        material=material,
        **details,
    )
    return dict(item, reference=digest(item))


def _joint(state, viewer, facts, family, refs, case_id, revision, budget, *, only=None):
    assets = _assets(state, viewer, facts)
    if not assets:
        return []
    spec = compile_joint_config(state.config)
    query = open_query(
        spec.database_path,
        spec.scope,
        spec.limits,
        catalog_min_seq=spec.catalog_min_seq,
    )
    detail = query.case_detail(case_id, revision)
    if not detail or detail["current"]["revision"] != revision:
        return []
    p = detail["projection"]
    asset = p["asset_id"]
    if (
        asset not in assets
        or p["anchor"]["src_ip"] != facts["src_ip"]
        or not p["temporal_association_available"]
    ):
        return []
    row = dict(
        case_id=case_id, revision=revision, asset_id=asset, peer_ip=facts["src_ip"]
    )
    proof, missing = links._link(viewer, row, detail, facts, set(family), refs)
    if not proof or missing:
        return []
    mapping = assets[asset]
    sources = ["ssh/" + s for s in mapping.ssh_source_ids] + [
        "network/" + n.source_id for n in mapping.network_bindings
    ]
    bounds = p["window"]
    common = [asset, sources, bounds["start_us"], bounds["end_us"]]
    result = []
    network = [o for o in p["timeline"] if o["kind"] == "network"]
    if not network:
        return []
    with ns._snapshot(state.network_store, budget) as db:
        ns._validate_schema(db, budget)
        for obs in network:
            budget.check()
            if only and only["kind"] == "network" and only["id"] != obs["event_id"]:
                continue
            snapshot = _network(db, budget, obs)
            if not snapshot:
                return []
            if (not only and len(result) < 20) or (only and only["kind"] == "network"):
                result.append(
                    _point(
                        "network",
                        obs["event_id"],
                        revision,
                        *common,
                        snapshot,
                        joint=case_id,
                        occurred_us=obs["event_ts_us"],
                        source_id=obs["source_id"],
                        protocol=obs["protocol"],
                        port=obs["dst_port"],
                    )
                )
    if not only or only["kind"] == "joint":
        result.insert(
            0,
            _point(
                "joint",
                case_id,
                revision,
                *common,
                digest(p),
                observations=len(p["timeline"]),
                complete=p["timeline_complete"],
                state=p["state"],
            ),
        )
    return result


def _time(stamp):
    dt = datetime.fromisoformat(stamp)
    intact(dt.tzinfo is not None)
    return round(dt.timestamp() * 1_000_000)


def _http(state, viewer, facts, *, only=None):
    if not state.http_store:
        return [], False
    assets = _assets(state, viewer, facts)
    services = {
        (s["id"], service)
        for s in catalog(state.config, viewer)
        if s["channel"] == "http"
        for service in s["services"]
    }
    mapped = {
        (m["source_id"], m["service_id"]): m["asset_id"]
        for m in state.shift_policy["services"]
        if m["asset_id"] in assets and (m["source_id"], m["service_id"]) in services
    }
    if not mapped:
        return [], False
    start, end = _time(facts["first_seen"]), _time(facts["last_seen"])
    if only:
        ids = [only["id"]]
    else:
        with search.reader(state.http_store.path) as db:
            ids = [
                r[0]
                for r in db.execute(
                    """SELECT incident_id FROM http_incidents WHERE client_ip=? AND hour>? AND hour<=?
                   AND (source_id,service_id) IN (SELECT json_extract(value,'$[0]'),
                     json_extract(value,'$[1]') FROM json_each(?))
                   ORDER BY hour DESC,seq DESC LIMIT 9""",
                    (
                        facts["src_ip"],
                        start / 1_000_000 - 3600,
                        end / 1_000_000,
                        _pairs(mapped),
                    ),
                )
            ]
    result = []
    for iid in ids[:8]:
        try:
            h, _ = http_timeline._case(state, viewer, iid, 1)
        except Rejected as e:
            if e.status == 404 and only:
                continue
            raise
        stream = (h["source_ids"][0], h["service_id"])
        asset = mapped.get(stream)
        first, last = _time(h["first_seen"]), _time(h["last_seen"])
        if (
            not asset
            or h["src_ip"] != facts["src_ip"]
            or end < first
            or start > last
            or not h["active"]
            or h["stale"]
            or not h["evidence_count"]
        ):
            continue
        mapping = assets[asset]
        sources = ["http/" + stream[0], *("ssh/" + s for s in mapping.ssh_source_ids)]
        values = [
            h[k]
            for k in (
                "evidence_sha256",
                "rules",
                "assessment",
                "coverage",
                "active",
                "stale",
            )
        ]
        result.append(
            _point(
                "http",
                iid,
                h["version"],
                asset,
                sources,
                first,
                last,
                digest(values),
                service=stream[1],
                source_id=stream[0],
                observations=h["evidence_count"],
            )
        )
    return result, len(ids) > 8


def _pairs(mapped):
    import json

    return json.dumps(list(mapped))


def inputs(db, state, viewer, iid):
    refs = set()
    facts, snapshot = cases._identity(db, state, viewer, iid, references=refs)
    require(facts["incident_id"] == iid, "not_found", 404)
    return facts, snapshot["related_incident_ids"], refs


def available(db, state, viewer, doc, cursor=None):
    data = inputs(db, state, viewer, doc["id"])
    facts, family, refs = data
    intact(project(facts) == doc["facts"])
    joint = cases._joint(state, viewer, facts, family, refs, cursor)
    options = []
    budget = ns._Budget()
    missing = False
    try:
        for item in joint["items"]:
            items = _joint(
                state, viewer, *data, item["case_id"], item["revision"], budget
            )
            missing |= not items or item["limited"]
            options.extend(items)
    except ns.NetworkSearchUnavailable:
        raise Rejected("refresh_required", 503) from None
    http, limit = _http(state, viewer, facts) if not cursor else ([], False)
    linked = {link["reference"] for link in doc["links"]}
    return dict(
        incident_id=doc["id"],
        version=doc["version"],
        items=[v for v in http + options if v["reference"] not in linked],
        joint_status=joint["status"],
        next=joint.get("next"),
        incomplete=(
            missing or limit or joint["status"] in ("incomplete", "unavailable")
        ),
        evidence_only=True,
    )


def observe(state, viewer, data, link):
    """Refresh a pinned reference by identity, independently of the first discovery page."""
    if link["kind"] == "http":
        items, _ = _http(state, viewer, data[0], only=link)
    else:
        try:
            items = _joint(
                state,
                viewer,
                *data,
                link.get("joint", link["id"]),
                int(link["version"]),
                ns._Budget(),
                only=link,
            )
        except ns.NetworkSearchUnavailable:
            raise ValueError("network_refresh_required") from None
    return next((v["reference"] for v in items if v["id"] == link["id"]), None)
