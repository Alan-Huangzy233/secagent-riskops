"""Local read-only projection of SSH peer and enrolled firewall input observations.

Map endpoints use explicitly configured server cities. No live connection,
packet volume, attacker identity or final firewall decision is inferred.
"""
from __future__ import annotations

from collections import Counter
from contextlib import closing
from datetime import datetime
import ipaddress
import json
from pathlib import Path
import sqlite3
from threading import BoundedSemaphore
import time

from fastapi import Depends, HTTPException, Query, Request

from . import notifications
from .collection import DELIVERY_DELAY_SECONDS
from .geoip import _address_type
from .network_coverage import window_gap
from .network_classify import PROTOCOL_FILTERS, classify_event
from .network_protocol import decode, event_from_dict

WINDOWS = (15, 60, 360, 1440)
CHANNEL_LIMITS = {"ssh": 4096, "network": 2048}
NOTICE_TOPICS = {"ssh": "source:", "network": "network-source:"}
MAX_EVENT_BYTES = 16 * 1024
MAX_NETWORK_BYTES = 4 * 1024 * 1024
MAX_LOCATIONS = 512
MAX_FLOWS = 240
READ_SECONDS = 0.8  # per database, including source heartbeats
GEO_SECONDS = 1.0
SQL_STEPS = 500_000
TRUNCATION = {"sample_limit", "group_limit", "geoip_limit", "query_timeout"}

# Do not filter on unindexed columns in SQL. Count every examined record toward
# the bound, including daemon messages, missing peers and unverified directions.
_SSH = """
SELECT event_ts, substr(src_ip, 1, 46), substr(event_type, 1, 64)
FROM events INDEXED BY events_source_paging
WHERE source_id=? AND event_ts BETWEEN ? AND ?
ORDER BY event_ts DESC,event_id LIMIT ?
"""
_NETWORK = """
SELECT journal_realtime_us, substr(event_id, 1, 65),
       CASE WHEN length(CAST(event_json AS BLOB)) BETWEEN 2 AND ? THEN event_json END
FROM network_events INDEXED BY network_events_source_time
WHERE source_id=? AND journal_realtime_us BETWEEN ? AND ?
ORDER BY journal_realtime_us DESC,seq DESC LIMIT ?
"""
_SSH_STATUS = """
SELECT s.last_seen,s.status,c.caught_up,c.last_delivery_lag_seconds,
       EXISTS(SELECT 1 FROM collection_issues WHERE source_id=s.source_id
              AND kind='source_error' AND ended_at IS NULL)
FROM sources s LEFT JOIN source_collection c ON s.source_id=c.source_id
WHERE s.source_id=?
"""
_NETWORK_STATUS = """
SELECT received_at_us,last_report_json FROM network_sources WHERE source_id=?
"""
_SSH_ISSUES = """
SELECT started_at,ended_at FROM collection_issues INDEXED BY idx_collection_issues_source
WHERE source_id=? AND category='gap'
"""


def _nodes(config, *, geography=True):
    """Pair only uniquely mapped observation sources. Never guess from names."""
    nodes = {}

    def add(channel, source, key):
        identifier = key if key != "all" else channel + ":all"
        if identifier not in nodes:
            nodes[identifier] = dict(id=identifier, ssh=None, network=None)
        nodes[identifier][channel] = dict(id=source, status="unavailable", last_us=None, reason=None, quiet_since_us=None)

    claimed = {"ssh": set(), "network": set()}
    for destination in getattr(config, "traffic_destinations", ()):
        for channel in claimed:
            source = getattr(destination, channel)
            if source is not None:
                add(channel, source, destination.id)
                claimed[channel].add(source)
        if geography:
            nodes[destination.id]["destination"] = destination.model_dump(include={"city", "country", "lat", "lon"})

    for source in config.sources:
        if source.id not in claimed["ssh"]:
            add("ssh", source.id, source.id)
    if config.network_ingest:
        pairs = {}
        if config.joint_cases:
            mappings = config.joint_cases.scope["mappings"]
            counts = Counter(b["source_id"] for m in mappings for b in m["network_bindings"])
            for mapping in mappings:
                auth = mapping["ssh_source_ids"]
                bindings = mapping["network_bindings"]
                if len(auth) == len(bindings) == 1 and counts[bindings[0]["source_id"]] == 1:
                    pairs[bindings[0]["source_id"]] = auth[0] if auth[0] != "all" else "ssh:all"
        for source in config.network_ingest.sources:
            if source.id in claimed["network"]:
                continue
            key = pairs.get(source.id)
            if key not in nodes or nodes[key]["network"]:
                key = "network:" + source.id if source.id in nodes else source.id
            add("network", source.id, key)
    return list(nodes.values())


def _micros(iso):
    return round(datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp() * 1_000_000)


def _heartbeat(db, channel, source, cutoff, start, end, *, verify):
    source["coverage"] = "unknown" if verify else "not_selected"
    row = db.execute(_SSH_STATUS if channel == "ssh" else _NETWORK_STATUS, (source["id"],)).fetchone()
    if row is None:
        source.update(status="never_seen")
        return
    reason = None
    status = "current"
    if channel == "ssh":
        seen, state, caught_up, delivery_lag, failed = row
        last = _micros(seen)
        if state != "ok" or failed:
            status, reason = "degraded", "collector_error"
        elif not caught_up:
            status, reason = "degraded", "catching_up" if caught_up == 0 else "missing_coverage"
        elif (delivery_lag or 0) > DELIVERY_DELAY_SECONDS:
            status, reason = "delayed", "delivery_delay"
        if verify:
            source["recent_gap"] = any(
                (began is None or _micros(began) <= end) and (ended is None or _micros(ended) >= start)
                for began, ended in db.execute(_SSH_ISSUES, (source["id"],)))
    else:
        last, raw = row
        report = json.loads(raw)
        codes = report["reports"]
        if codes or not report["caught_up"] or any(item["code"] for item in report["results"]):
            status = "degraded"
            reason = next((code for code in ("profile_drift", "journal_cursor_unavailable", "catching_up",
                                             "profile_boundary", "coverage_start") if code in codes),
                          "catching_up" if not report["caught_up"] else "collection_report")
        if report["collected_at_us"] < cutoff:
            status = "delayed"
        if verify:
            source["recent_gap"] = window_gap(db, source["id"], start, end)
    if verify and source.get("recent_gap") is not None:
        source["coverage"] = "gap" if source["recent_gap"] else "checked"
    source.update(status="stale" if last < cutoff else status, reason=reason, last_us=last)


def _silence(state, nodes, warnings):
    """A server that answers but sends nothing new has a current heartbeat. Only its notice tells."""
    sources = {topic + node[channel]["id"]: node[channel]
               for node in nodes for channel, topic in NOTICE_TOPICS.items() if node[channel]}
    try:
        for topic, since in notifications.quiet_since(state.store, state.config, sources).items():
            sources[topic]["quiet_since_us"] = round(since * 1_000_000)
    except sqlite3.Error:
        warnings.add("database_unavailable")


def _read(state, channel, nodes, selected, start, end, warnings, *, verify):
    """Read the newest bounded sample per channel, fair-shared among nodes.

    Keep readers off the ingestion connection. Release WAL snapshots before
    decoding event payloads, resolving GeoIP records or generating the response.
    """
    rows = []
    relevant = [node for node in nodes if node[channel]]
    wanted = [node for node in relevant if selected == "all" or selected == node["id"]]
    if not relevant:
        return rows
    limit = CHANNEL_LIMITS[channel] // max(len(wanted), 1)
    cutoff = end - state.config.heartbeat_timeout_seconds * 1_000_000
    deadline = time.monotonic() + READ_SECONDS
    steps = size = 0

    def interrupt():
        nonlocal steps
        steps += 1000
        return int(steps >= SQL_STEPS or time.monotonic() >= deadline)

    try:
        store = state.store if channel == "ssh" else state.network_store
        path = Path(store.path).resolve(strict=True)
        if not path.is_file():
            raise OSError
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, isolation_level=None,
                                     timeout=0.05)) as db:
            db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 128 * 1024)
            db.set_progress_handler(interrupt, 1000)
            db.execute("PRAGMA query_only=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA cache_size=-1024")
            db.execute("BEGIN")  # Read coverage and observations in the same WAL snapshot.
            for node in relevant:
                if time.monotonic() >= deadline:
                    raise TimeoutError
                checking = verify and selected in ("all", node["id"])
                try:
                    _heartbeat(db, channel, node[channel], cutoff, start, end, verify=checking)
                except (ValueError, TypeError, AttributeError, KeyError, RecursionError, OverflowError):
                    node[channel].update(status="unavailable", coverage="unknown")
                    if checking:
                        warnings.add("coverage_unknown")
            for node in wanted:
                identifier = node[channel]["id"]
                if channel == "ssh":
                    cursor = db.execute(_SSH, (identifier, start / 1e6, end / 1e6, limit + 1))
                else:
                    cursor = db.execute(_NETWORK, (MAX_EVENT_BYTES, identifier, start, end, limit + 1))
                for i, row in enumerate(cursor):
                    if time.monotonic() >= deadline:
                        raise TimeoutError
                    if i >= limit:
                        warnings.add("sample_limit")
                        break
                    if channel == "network":
                        # Normalized event JSON is ASCII. Check bytes even for damaged rows.
                        size += len((row[2] or "").encode())
                        if size > MAX_NETWORK_BYTES:
                            warnings.add("sample_limit")
                            return rows
                    rows.append((node["id"], identifier, row))
    except (sqlite3.Error, OSError, ValueError, TypeError, AttributeError, KeyError, RecursionError, OverflowError):
        if wanted and verify:
            limited = time.monotonic() >= deadline or steps >= SQL_STEPS
            warnings.add("query_timeout" if limited else "database_unavailable")
    return rows


def _observation(channel, identifier, row):
    if channel == "ssh":
        ts, ip, kind = row
        if ip is None or kind in ("non_sshd", "daemon", "other"):
            return None
        if not isinstance(ip, str) or len(ip) > 45 or "%" in ip:
            raise ValueError
        return str(ipaddress.ip_address(ip)), "SSH", round(ts * 1e6)
    stamp, event_id, raw = row
    if not isinstance(raw, str):
        raise ValueError
    item = decode(raw.encode())
    event = event_from_dict(item)
    if (event.source_id != identifier or event.event_id != event_id
            or event.journal_realtime_us != stamp):
        raise ValueError
    if event.direction != "local_input":
        return None
    return event.src_ip, classify_event(item)["transport"], stamp


def _locate(lookup, peers, warnings):
    """Resolve the highest-volume peers first and retain all omitted counts."""
    deadline = time.monotonic() + GEO_SECONDS
    locations = {}
    release = None
    attempts = 0
    missing = Counter(not_public=0, not_found=0, unavailable=0, limited=0)
    for ip, count in peers.most_common():
        address = ipaddress.ip_address(ip)
        if _address_type(getattr(address, "ipv4_mapped", None) or address)[0] != "public":
            missing["not_public"] += count
            continue
        if attempts >= MAX_LOCATIONS or time.monotonic() >= deadline:
            warnings.add("geoip_limit")
            missing["limited"] += count
            continue
        attempts += 1
        try:
            info = lookup.lookup(ip)
        except (ValueError, OSError, OverflowError):
            info = {"status": "unavailable"}
        if info["status"] == "unavailable":
            warnings.add("geoip_unavailable")
            missing["unavailable"] += count
            continue
        if info.get("database_stale"):
            warnings.add("geoip_stale")
        version = info.get("database_release")
        if release and version and release != version:
            # An atomic dataset switch between reads should not mix releases.
            warnings.add("geoip_unavailable")
            missing["unavailable"] += count
            continue
        release = release or version
        lat, lon = info.get("latitude"), info.get("longitude")
        if info["status"] == "ok" and lat is not None and lon is not None:
            locations[ip] = (info.get("country_code"), info.get("country"), info.get("city"),
                             round(lat, 1), round(lon, 1))
        else:
            missing["not_found"] += count
    return locations, release, dict(missing)


def build_map(state, *, minutes=60, source_id="all", protocol="all", now_us=None, geography=True):
    nodes = _nodes(state.config, geography=geography)
    if (minutes not in WINDOWS or protocol not in ("all", "SSH", *PROTOCOL_FILTERS)
            or (source_id != "all" and not any(node["id"] == source_id for node in nodes))):
        raise ValueError("invalid_traffic_map_filter")
    end = time.time_ns() // 1000 if now_us is None else now_us
    start = end - minutes * 60_000_000
    warnings, records = set(), []
    scanned = excluded = direction_unknown = 0
    protocols, peers = Counter(), Counter()
    channels = ("ssh", "network") if protocol == "all" else ("ssh",) if protocol == "SSH" else ("network",)
    for channel in ("ssh", "network"):
        flags = warnings if channel in channels else set()
        rows = _read(state, channel, nodes, source_id, start, end, flags, verify=channel in channels)
        for key, identifier, row in rows:
            scanned += 1
            try:
                observation = _observation(channel, identifier, row)
            except (ValueError, TypeError, KeyError, OverflowError, RecursionError):
                flags.add("malformed_event")
                excluded += 1
                continue
            if observation is None:
                # Only validated firewall records with unverified direction
                # take this branch. Keep them separate from malformed rows.
                if channel == "network":
                    direction_unknown += 1
                excluded += 1
                continue
            ip, name, stamp = observation
            protocols[name] += 1
            if protocol in ("all", name):
                peers[ip] += 1
                records.append((key, channel, name, ip, stamp))

    _silence(state, nodes, warnings)
    for node in nodes:
        if source_id in ("all", node["id"]):
            for source in (node[channel] for channel in channels):
                if source and source["status"] != "current":
                    warnings.add("collection_degraded")
                elif source and source["coverage"] == "unknown":
                    warnings.add("coverage_unknown")
                if source and source.get("recent_gap"):
                    warnings.add("coverage_gap")
                if source and source["quiet_since_us"] is not None:
                    warnings.add("source_quiet")
    if geography:
        locations, release, unknown_reasons = _locate(state.geoip, peers, warnings)
    else:
        # Protocol summaries need no location data. Do not drop groups or
        # mark an otherwise complete window partial due to a GeoIP cap.
        locations, release, unknown_reasons = {}, None, {}
    groups = {}
    located = 0
    for key, channel, name, ip, stamp in records:
        location = locations.get(ip, (None,) * 5)
        country, country_name, city, lat, lon = location
        located += lat is not None
        group = groups.setdefault((key, channel, name, location),
            dict(source_id=key, channel=channel, protocol=name, country=country, country_name=country_name,
                 city=city, lat=lat, lon=lon, count=0, last_us=0))
        group["count"] += 1
        group["last_us"] = max(group["last_us"], stamp)
    flows = sorted(groups.values(), key=lambda flow: (-flow["count"], -flow["last_us"]))[:MAX_FLOWS]
    omitted = len(records) - sum(flow["count"] for flow in flows)
    if omitted:
        warnings.add("group_limit")
    selectable = {"SSH", "TCP", "UDP", "ICMP", "ICMPv6", "unknown", protocol}
    return dict(minutes=minutes, source_id=source_id, protocol=protocol, from_us=start, to_us=end,
                total=len(records), located=located, unknown=len(records) - located,
                scanned=scanned, excluded=excluded, direction_unknown=direction_unknown,
                omitted=omitted, unknown_reasons=unknown_reasons,
                partial=bool(warnings), truncated=bool(warnings & TRUNCATION), warnings=sorted(warnings),
                sources=nodes, geoip_release=release, flows=flows,
                protocols=[dict(id=name, count=protocols[name]) for name in ("SSH", *PROTOCOL_FILTERS)
                           if name in selectable or protocols[name]])


def register_routes(application, operator):
    # One request per worker bounds SQLite readers and MMDB lookups independently
    # of the server's larger limit for regular console and ingestion requests.
    gate = application.state.traffic_gate = BoundedSemaphore(1)

    @application.get("/api/traffic-map", dependencies=[Depends(operator)])
    def traffic_map(request: Request, minutes: int = Query(default=60),
                    source_id: str = Query(default="all", max_length=72),
                    protocol: str = Query(default="all", max_length=24)):
        params = request.query_params
        if set(params) - {"source_id", "protocol", "minutes"} or len(params) != len(params.multi_items()):
            raise HTTPException(422, "invalid_traffic_map_filter")
        if not gate.acquire(blocking=False):
            raise HTTPException(503, "traffic_map_busy", headers={"Retry-After": "2"})
        try:
            return build_map(request.app.state, minutes=minutes, source_id=source_id, protocol=protocol)
        except ValueError:
            raise HTTPException(422, "invalid_traffic_map_filter") from None
        finally:
            gate.release()
