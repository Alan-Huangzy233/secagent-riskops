"""A label-free pipeline using the real readers and the shared grouping projection."""

from __future__ import annotations

from collections import Counter

from ..investigation import cases, review_queue
from ..telemetry import review_signals, network_protocol
from .mixed_corpus import digest
from .mixed_intake import require, SOURCES, Replay


def _primary_ssh_http(replay, channel):
    state = replay.state
    store = state.store if channel == "ssh" else state.http_store
    if channel == "ssh":
        with store._connection() as db:
            identities = [
                r[0]
                for r in db.execute(
                    "SELECT incident_id FROM incidents WHERE merged_into IS NULL"
                )
            ]
    else:
        with store.connection() as db:
            identities = [
                r[0]
                for r in db.execute(
                    "SELECT incident_id FROM http_incidents WHERE active=1"
                )
            ]
    for iid in identities:
        request = cases.Case(channel=channel, incident_id=iid)
        result = cases.detail(state, state.viewer, request)
        facts = result["case"]
        observations = result["events"]
        for page in range(2, (facts["evidence_count"] + 39) // 40 + 1):
            req = request.model_copy(
                update=dict(
                    page=page,
                    version=facts["version"],
                    http_snapshot=facts.get("export_version"),
                )
            )
            other = cases.detail(state, state.viewer, req)
            require(other["case"] == facts, "case_revision_changed")
            observations.extend(other["events"])
        require(facts["evidence_count"] == len(observations) > 0, "partial_case")
        require(not facts.get("stale") and facts.get("active", True), "stale_case")
        keys = [(r["source_id"], r["event_id"]) for r in observations]
        require(set(facts["source_ids"]) == {k[0] for k in keys})
        if channel == "http":
            require(
                all(
                    o["received"] and o["collected"] and o["batch_id"]
                    for o in observations
                )
            )
        # The SSH writer assigns opaque random IDs. They never enter a metric.
        yield facts, keys, None if channel == "ssh" else iid


def _primary_network(replay):
    state = replay.state
    store = state.network_store
    page = 1
    while True:
        packet = store.incidents(page=page, limit=100)
        for row in packet["items"]:
            if not row["active"]:
                continue
            require(
                not row["stale"] and state.viewer.allows("network", row["source_id"])
            )
            iid = row["incident_id"]
            require(store.incident(iid, row["revision"]) == row)
            observations = []
            for idx in range(1, (row["evidence_count"] + 39) // 40 + 1):
                reply = store.evidence(
                    iid, revision=row["revision"], page=idx, limit=40
                )
                require(
                    reply["revision"] == row["revision"]
                    and reply["total"] == row["evidence_count"]
                )
                observations.extend(reply["items"])
            require(len(observations) == row["evidence_count"] > 0)
            keys = []
            for entry in observations:
                event = network_protocol.event_from_dict(entry)
                require(event.source_id == row["source_id"])
                require(
                    replay.rows["network"][replay.keys[("network", *event.key)]]
                    == event
                )
                keys.append(event.key)
            yield row, keys, iid
        if page == packet["total_pages"]:
            return
        page += 1


def _signals(replay):
    ctx = replay.registry
    enabled = review_signals.RULES
    # Resolve realm membership on event time, never backfill from a later
    # configuration. The local persistence rule is independent of mapping.
    accounts = frozenset(ctx["service_accounts"])
    for channel, by_ref in replay.rows.items():
        rows = [e for e in by_ref.values() if e is not None]
        if channel == "ssh":
            policy = review_signals.ReviewPolicy(
                enabled - {"ssh_realm"}, service_accounts=accounts
            )
            for interval in ctx["realms"]:
                scoped = review_signals.ReviewPolicy(
                    frozenset({"ssh_realm"}), (tuple(interval["nodes"]),), accounts
                )
                eligible = [
                    r
                    for r in rows
                    if interval["start"] <= r["event_ts"] < interval["end"]
                ]
                yield from review_signals.detect("ssh", eligible, policy=scoped)
        else:
            policy = review_signals.ReviewPolicy(enabled)
        yield from review_signals.detect(
            channel,
            rows,
            policy=policy,
            approvals=ctx["approvals"] if channel == "linux" else (),
        )


def _candidate(replay, origin, channel, rules, score, keys, *, window=None, issues=()):
    unique = sorted(set(tuple(k) for k in keys))
    require(
        len(keys) == len(unique) > 0 and type(score) is int and rules,
        "invalid_candidate",
    )
    refs = sorted(replay.keys[channel, *key] for key in unique)
    require(
        all(replay.rows[channel][ref] is not None for ref in refs),
        "unsupported_evidence",
    )
    sources = sorted({channel + "/" + node for node, _ in unique})
    require(set(sources) <= replay.state.viewer.sources)
    gaps = sorted(set(issues).union(*(replay.gaps.get(ref, ()) for ref in refs)))
    rid = digest(["v2-review", origin, channel, sorted(rules), refs, window])
    return dict(
        id=rid,
        origin=origin,
        channel=channel,
        sources=sources,
        at=max(replay.arrived[ref] for ref in refs),
        first=min(replay.occurred[ref] for ref in refs),
        last=max(replay.occurred[ref] for ref in refs),
        score=score,
        rules=sorted(rules),
        refs=refs,
        gaps=gaps,
    )


def _task(replay, row):
    context = None
    if row["channel"] == "ssh":
        context = review_queue.ssh_context(
            [replay.rows["ssh"][ref] for ref in row["refs"]],
            proof=digest,
            total=len(row["refs"]),
        )
    return review_queue.Task(
        row["id"], tuple(row["sources"]), len(row["refs"]), context
    )


def _queues(replay, items):
    tasks = [_task(replay, r) for r in items]
    viewer = replay.state.viewer
    grouped = review_queue.groups(tasks, viewer)
    separate = review_queue.groups(tasks, viewer, separated=True)
    for result in (grouped, separate):
        require(
            Counter(x for g in result for x in g["ids"])
            == Counter(t.id for t in tasks),
            "queue_identity_loss",
        )
        require(
            sum(g["observations"] for g in result) == sum(t.count for t in tasks),
            "queue_reference_loss",
        )
    require(len(separate) == len(items), "queue_omission")
    return [g["ids"] for g in grouped]


def investigate(replay):
    """Do not import the matching layer or read any truth file here."""
    items = []
    flows = {k: Counter() for k in SOURCES}
    examined = set()
    for channel in ("ssh", "http", "network"):
        iterator = (
            _primary_network(replay)
            if channel == "network"
            else _primary_ssh_http(replay, channel)
        )
        for facts, keys, window in iterator:
            assessment = facts["assessment"]
            require(type(assessment["score"]) is int, "unscored")
            flows[channel]["aggregated"] += 1
            flows[channel]["scored"] += 1
            flows[channel]["reviewed_evidence"] += len(keys)
            examined.update(replay.keys[channel, *k] for k in keys)
            if assessment["surfaced"]:
                flows[channel]["primary"] += 1
                items.append(
                    _candidate(
                        replay,
                        "primary",
                        channel,
                        [r["rule_id"] for r in facts["rules"]],
                        assessment["score"],
                        keys,
                        window=window,
                        issues=facts.get("gaps", ()),
                    )
                )
    for signal in _signals(replay):
        flows[signal.channel]["signals"] += 1
        items.append(
            _candidate(
                replay,
                "signal",
                signal.channel,
                [signal.rule_id],
                signal.points,
                signal.references,
            )
        )
    items.sort(key=lambda t: (t["at"], t["id"]))
    primary = [r for r in items if r["origin"] == "primary"]
    groups = dict(primary=_queues(replay, primary), expanded=_queues(replay, items))
    require({t["id"] for t in primary} <= {i for g in groups["expanded"] for i in g})
    return dict(
        items=items,
        groups=groups,
        counts=replay.counts,
        reference_gaps={r: sorted(v) for r, v in sorted(replay.gaps.items())},
        primary_aggregated=sorted(examined),
        flow=flows,
        gates=dict(
            primary=len(primary),
            expanded=len(items),
            unchanged_primary=True,
            complete_evidence=True,
            scope="all_synthetic_sources",
            automatic_actions=0,
            models=0,
        ),
    )


def predict(observations, path):
    require(set(observations) == {"registry", "deliveries"}, "unexpected_label")
    stream = Replay(path, observations["registry"]).deliver(observations["deliveries"])
    return investigate(stream)
