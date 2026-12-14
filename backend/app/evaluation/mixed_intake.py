"""Replay one frozen wire stream on new stores, without a label argument.

The only adapted boundaries are the synthetic collector, clocks and the
offline-only Linux audit adapter. Parsing, receipt handling, rolling rules,
aggregation, durable scores and evidence membership use the normal stores.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timezone
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from ..investigation.access import Navigation, Viewer
from ..telemetry import (
    host_behavior,
    http_incidents,
    http_provenance,
    network_incidents,
    network_protocol,
)
from ..telemetry.http_store import HttpBatch, HttpStore
from ..telemetry.network_parse import SourceProfile
from ..telemetry.network_store import NetworkStore
from ..telemetry.store import TelemetryStore
from .mixed_corpus import digest, iso, reference

# Explicit offline collection waves. Both systems see identical acceptance times.
PERIOD = 7200
RETENTION_DAYS = 45
LIMIT = 160
SOURCES = ("ssh", "http", "network", "linux")


def require(ok, code="mixed_intake_inconsistent"):
    if not ok:
        raise ValueError(code)


def _state(root, registry):
    def source(name, services=()):
        return SimpleNamespace(
            id=name, hostname=name + ".example.invalid", services=services
        )

    web = source(registry["http"], (registry["service"],))
    gateway = source(registry["network"])
    cfg = SimpleNamespace(
        sources=[source(node) for node in registry["ssh"]],
        http_ingest=SimpleNamespace(sources=[web]),
        network_ingest=SimpleNamespace(sources=[gateway]),
        joint_cases=None,
    )
    enrolled = frozenset(
        ["ssh/" + s.id for s in cfg.sources]
        + [name + "/" + registry[name] for name in SOURCES[1:]]
    )
    return SimpleNamespace(
        store=TelemetryStore(root / "ssh.sqlite", retention_days=RETENTION_DAYS),
        http_store=HttpStore(root / "http.sqlite", retention_days=RETENTION_DAYS),
        network_store=NetworkStore(
            root / "network.sqlite", retention_days=RETENTION_DAYS
        ),
        viewer=Viewer("offline", "", enrolled, False, False),
        config=cfg,
        ai=None,
        soc_navigation=Navigation(
            bytes.fromhex(digest(["synthetic", sorted(enrolled)]))
        ),
    )


def _decode(values):
    record = next(iter(values.values()))
    return record["journal_cursor"]


class Replay:
    """Own exactly one interleaved stream and one effective-time registry."""

    def __init__(self, root: Path, registry):
        root.mkdir(mode=0o700)
        self.registry = registry
        self.state = _state(root, registry)
        self.counts = {k: Counter() for k in SOURCES}
        self.keys = {}
        self.arrived = {}
        self.occurred = {}
        self.gaps = defaultdict(set)
        self.rows = {k: {} for k in SOURCES}
        self.profile = SourceProfile(
            source_id=registry["network"],
            ruleset_sha256=digest(["demo", registry["network"]]),
            log_labels=("[UFW BLOCK]",),
            rejection_labels=("[UFW BLOCK]",),
            local_input_labels=("[UFW BLOCK]",),
            local_input_interfaces=("eth0",),
            logging_limit="rate_limited",
            retention="bounded",
        )
        self.net_cursor = None

    def deliver(self, deliveries):
        waves = defaultdict(list)
        body = {}
        previous = 0
        for row in deliveries:
            require(
                set(row) == {"source", "event", "at", "arrival", "service", "raw"},
                "wire_envelope",
            )
            scope, at, arrival = row["source"], row["at"], row["arrival"]
            kind, node = scope.split("/")
            require(
                scope in self.state.viewer.sources
                and previous <= arrival
                and at <= arrival,
                "wire_order",
            )
            require(
                row["service"]
                == (self.registry["service"] if kind == "http" else None),
                "wrong_service",
            )
            previous = arrival
            key = (kind, node, row["event"])
            ref = reference(scope, row["event"], row["service"])
            require(self.keys.setdefault(key, ref) == ref)
            signature = digest([at, row["raw"]])
            require(
                body.setdefault(ref, signature) == signature, "conflicting_delivery"
            )
            boundary = ((arrival + PERIOD - 1) // PERIOD) * PERIOD
            self.arrived.setdefault(ref, boundary + 1)
            self.occurred.setdefault(ref, at)
            waves[(boundary, kind, node)].append(row)
            counter = self.counts[kind]
            counter["deliveries"] += 1
            counter["late_deliveries"] += int(arrival - at >= 3600)
        for (boundary, kind, node), items in sorted(waves.items()):
            for offset in range(0, len(items), LIMIT):
                selected = items[offset : offset + LIMIT]
                name = digest([node, boundary, offset])[:32]
                counter = self.counts[kind]
                replay = counter["batches"] % 29 == 0 and kind != "linux"
                counter["batches"] += 1
                if kind == "ssh":
                    added, dups = self._ssh(selected, node, name, boundary, replay)
                elif kind == "http":
                    added, dups = self._http(selected, node, name, boundary, replay)
                elif kind == "network":
                    added, dups = self._network(selected, node, name, boundary, replay)
                else:
                    added, dups = self._linux(selected, node)
                counter["accepted"] += added
                counter["duplicates"] += dups
                counter["replayed_batches"] += int(replay)
                counter["replayed_rows"] += len(selected) * int(replay)
                require(added + dups == len(selected))
        self._drain(max(self.arrived.values()) + 1)
        self._read()
        self._validate()
        return self

    def _ssh(self, items, node, bid, ts, replay):
        args = (
            node,
            node + ".example.invalid",
            bid,
            [dict(event_id=r["event"], **r["raw"]) for r in items],
        )
        with patch(
            "app.telemetry.store._now",
            return_value=datetime.fromtimestamp(ts + 1, timezone.utc),
        ):
            reply = self.state.store.ingest(*args, collected_at=iso(ts))
            require(reply["durable"] and not reply["replayed_batch"])
            if replay:
                retried = self.state.store.ingest(*args, collected_at=iso(ts))
                require(
                    retried["replayed_batch"]
                    and retried["accepted"] == 0
                    and retried["duplicates"] == len(items)
                )
        return reply["accepted"], reply["duplicates"]

    def _http(self, items, node, bid, ts, replay):
        class Clock(datetime):
            @classmethod
            def now(cls, tz=None):
                return datetime.fromtimestamp(ts + 1, timezone.utc).astimezone(tz)

        with patch("app.telemetry.http_store.datetime", Clock):
            batch = HttpBatch(
                source_id=node,
                service_id=self.registry["service"],
                batch_id=bid,
                collected_at=iso(ts),
                caught_up=True,
                records=[dict(event_id=r["event"], **r["raw"]) for r in items],
            )
            reply = self.state.http_store.ingest(batch)
            require(reply["durable"] and reply["rejected"] == 0)
            if replay:
                require(self.state.http_store.ingest(batch) == reply)
        return reply["accepted"], reply["duplicates"]

    def _network(self, items, node, bid, ts, replay):
        entries = [
            network_protocol.journal_entry(r["raw"], self.profile) for r in items
        ]
        batch = dict(
            version=1,
            source_id=node,
            batch_id=bid,
            collected_at_us=ts * 1_000_000,
            entries=entries,
            profile_revision=self.profile.revision,
            cursor_before=self.net_cursor,
            cursor_after=_decode(entries[-1]),
            reports=[],
            caught_up=True,
        )
        reply = self.state.network_store.ingest(
            batch, self.profile, now_us=(ts + 1) * 1_000_000
        )
        network_protocol.validate_ack(reply, batch)
        require(reply["rejected"] == 0, "unexpected_network_rejection")
        if replay:
            require(
                self.state.network_store.ingest(
                    batch, self.profile, now_us=(ts + 2) * 1_000_000
                )
                == reply
            )
        self.net_cursor = reply["cursor_after"]
        return reply["accepted"], reply["duplicates"]

    def _linux(self, items, node):
        # The v1 Linux path has no durable store. Count each accepted wire
        # identity separately from the success of parsing the audit record.
        new = 0
        for row in items:
            ref = self.keys["linux", node, row["event"]]
            if ref in self.rows["linux"]:
                continue
            new += 1
            try:
                current = host_behavior.parse_group_change(
                    row["raw"], source_id=node, event_id=row["event"]
                )
            except ValueError:
                current = None
                reason = (
                    "missing_actor_uid"
                    if "actor_uid" not in row["raw"]
                    else "invalid_audit_record"
                )
                self.gaps[ref].add(reason)
            self.rows["linux"][ref] = current
        return new, len(items) - new

    def _drain(self, at):
        for channel, handler, store in (
            ("http", http_incidents.process, self.state.http_store),
            ("network", network_incidents.process, self.state.network_store),
        ):
            for _ in range(2000):
                report = handler(store, at, intake_limit=500, window_limit=20)
                self.counts[channel]["windows"] += report["windows_processed"]
                if report["caught_up"]:
                    break
            else:
                raise ValueError("incomplete_analysis")
            self.counts[channel]["caught_up"] = True

    def _put(self, channel, source, event, ts, arrival, record):
        ref = self.keys[channel, source, event]
        require(
            ref not in self.rows[channel]
            and self.occurred[ref] == ts
            and self.arrived[ref] == arrival,
            "mismatched_stored_observation",
        )
        self.rows[channel][ref] = record
        return ref

    def _read(self):
        with self.state.store._connection() as db:
            for row in db.execute(
                "SELECT source_id,event_id,event_ts,received_at,event_type,ssh_user,src_ip FROM events"
            ):
                source = row["source_id"]
                stamp = row["event_ts"]
                ref = self._put(
                    "ssh",
                    source,
                    row["event_id"],
                    stamp,
                    datetime.fromisoformat(row["received_at"]).timestamp(),
                    dict(row),
                )
                if not row["ssh_user"] or not row["src_ip"]:
                    self.gaps[ref].add("missing_identity")
                if row["event_type"] not in (
                    "auth_success",
                    "auth_failure",
                    "invalid_user",
                ):
                    self.gaps[ref].add("unparsed")
                if row["event_type"] == "auth_failure" and not any(
                    interval["start"] <= stamp < interval["end"]
                    and source in interval["nodes"]
                    and len(interval["nodes"]) >= 2
                    for interval in self.registry["realms"]
                ):
                    self.gaps[ref].add("no_multi_node_mapping")
        with self.state.http_store.connection() as db:
            origins = http_provenance.Origins(db, lambda raw: None)
            for row in db.execute(
                """SELECT e.source_id,e.service_id,e.event_id,e.event_ts,e.record_json,
                    r.record_hash,o.value FROM http_events e
                    JOIN http_receipts r USING(source_id,service_id,event_id)
                    LEFT JOIN http_analysis_meta o ON o.name=?||r.record_hash""",
                (http_provenance.PREFIX,),
            ):
                event = http_provenance.normalized(row[4], *row[:4])
                receipt = origins.resolve(event, row[5], row[6])
                require(
                    receipt["received"]
                    and receipt["collected"]
                    and receipt["batch_id"],
                    "missing_http_origin",
                )
                self._put(
                    "http",
                    event.source_id,
                    event.event_id,
                    event.event_ts,
                    datetime.fromisoformat(receipt["received"]).timestamp(),
                    event,
                )
        with self.state.network_store.connection() as db:
            for raw, arrival in db.execute(
                "SELECT event_json,received_at_us FROM network_events"
            ):
                event = network_protocol.event_from_dict(json.loads(raw))
                ref = self._put(
                    "network",
                    event.source_id,
                    event.event_id,
                    event.journal_realtime_us / 1e6,
                    arrival / 1e6,
                    event,
                )
                if event.tcp_flags is None:
                    self.gaps[ref].add("tcp_flags_unavailable")

    def _validate(self):
        require(
            set(self.keys.values())
            == set(self.arrived)
            == set().union(*(set(m) for m in self.rows.values()))
        )
        for channel, events in self.rows.items():
            totals = self.counts[channel]
            require(
                totals["accepted"] == len(events)
                and totals["deliveries"] == len(events) + totals["duplicates"]
            )
            totals["parsed"] = sum(
                row is not None and "unparsed" not in self.gaps.get(k, ())
                for k, row in events.items()
            )
            totals["gap_records"] = sum(k in self.gaps for k in events)
            totals["storage"] = "offline_adapter" if channel == "linux" else "sqlite"
            totals["distinct_attribution"] = len(events)
