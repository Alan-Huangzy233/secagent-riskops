"""Post-scoring adapter. Select from candidate digests, then attach private commitments."""

from __future__ import annotations

from ..telemetry.http_parse import normalize_http
from ..telemetry.network_parse import SourceProfile, parse_ufw
from ..telemetry.sshd_parse import parse_sshd
from .mixed_corpus import digest, reference
from .mixed_intake import require
from .mixed_metrics import match, partition


def select(items, number):
    eligible = [
        row
        for row in items
        if row["channel"] in ("ssh", "network", "http")
        and 1 <= len(row["refs"]) <= 32
        and len(set(row["refs"])) == len(row["refs"])
    ]
    require(
        type(number) is int and 0 < number <= len(eligible), "not_enough_blind_samples"
    )
    eligible.sort(key=lambda r: digest(["blind-order-v2", r["id"]]))
    return eligible[:number]


def _point(ref, event):
    channel, node = event["source"].split("/")
    raw = event["raw"]
    common = dict(source=event["source"], ref=ref, at=event["at"])
    if channel == "ssh":
        observation = parse_sshd(raw["message"])
        kind = {
            "auth_success": "success",
            "auth_failure": "failure",
            "invalid_user": "failure",
        }.get(observation["event_kind"], "other")
        return dict(
            **common,
            kind=kind if observation["username"] else "missing",
            account=observation["username"],
            peer=observation["peer_ip"],
        )
    if channel == "http":
        web = normalize_http(
            raw, source_id=node, service_id=event["service"], event_id=event["event"]
        )
        return dict(
            **common,
            kind="http",
            peer=web.client_ip,
            status=web.status,
            service=web.service_id,
        )
    require(channel == "network", "blind_channel")
    profile = SourceProfile(
        source_id=node,
        ruleset_sha256=digest(["demo", node]),
        log_labels=("[UFW BLOCK]",),
        rejection_labels=("[UFW BLOCK]",),
        local_input_labels=("[UFW BLOCK]",),
        local_input_interfaces=("eth0",),
        logging_limit="rate_limited",
        retention="bounded",
    )
    net = parse_ufw(raw, profile=profile)
    require(net.event_id == event["event"], "blind_network_identity")
    return dict(**common, kind="network", peer=net.src_ip, port=net.dst_port)


def create(obs, results, truth, *, number):
    chosen = select(results["items"], number)
    events = {}
    for event in obs["deliveries"]:
        ref = reference(event["source"], event["event"], event["service"])
        events.setdefault(ref, event)
    units, owner = partition(truth)
    rows, _, _ = match(chosen, units, owner)
    attribution = {r["item"]["id"]: r["strict"] for r in rows}
    output = []
    for row in chosen:
        ident = attribution[row["id"]]
        tag = "unknown"
        if ident is not None:
            tag = "positive" if units[ident]["positive"] else "negative"
        evidence = [_point(k, events[k]) for k in row["refs"]]
        require(
            sorted({e["source"] for e in evidence}) == row["sources"], "blind_scope"
        )
        proposal = "escalate" if row["score"] >= 60 and not row["gaps"] else "review"
        # No provider, model or recorded case supplies this advice.
        index = int(digest(["exercise-v2", row["id"]])[:8], 16) % 3
        output.append(
            dict(
                key=row["id"],
                evidence=evidence,
                rule=proposal,
                advice=("dismiss", "review", "escalate")[index],
                truth=tag,
            )
        )
    return output


def verify_links(records, study, links):
    """Check post-study provenance without persisting a copy of the study secret."""
    public = {(s["sample_id"], s["version"]): s for s in study["samples"]}
    reviewed = {(s["sample_id"], s["version"]): s for s in study["records"]}
    require(
        len(public) == len(reviewed) == len(records) == len(links)
        and public.keys() == reviewed.keys(),
        "study_count",
    )
    seen = set()
    for source, link in zip(records, links, strict=True):
        key = (link["sample_id"], link["version"])
        require(
            source["key"] == link["candidate"] and key in public and key not in seen,
            "study_selector",
        )
        seen.add(key)
        require(
            all(reviewed[key][name] == source[name] for name in ("rule", "advice")),
            "study_reveal",
        )
        # Only compare the partition induced by the aliases. The signing key
        # and source identities are intentionally absent from the packet.
        events = sorted(
            source["evidence"], key=lambda r: (r["at"], r["source"], r["ref"])
        )
        points = public[key]["evidence"]
        require(0 < len(events) == len(points), "study_count")
        forward, reverse = {}, {}
        for event, point in zip(events, points, strict=True):
            require(
                point["channel"] == event["source"].split("/")[0]
                and point["offset_s"] == event["at"] - events[0]["at"]
                and all(
                    point.get(k) == event.get(k) for k in ("kind", "port", "status")
                ),
                "study_event",
            )
            for name in ("source", "service", "account", "peer"):
                actual, alias = event.get(name), point.get(name)
                require(
                    (actual is None) == (alias is None)
                    and forward.setdefault((name, actual), alias) == alias
                    and reverse.setdefault((name, alias), actual) == actual,
                    "study_alias",
                )
    return len(seen)
