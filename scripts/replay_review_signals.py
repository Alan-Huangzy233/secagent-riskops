"""Offline, one-shot review of an authored JSON export. No service connections.

Pass an independent enrollment/policy file. No signal is enabled implicitly.
The only output contains bounded facts, counts and opaque evidence references.
"""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import stat

from app.telemetry.host_behavior import parse_group_change
from app.telemetry.http_parse import normalize_http
from app.telemetry.network_parse import parse_ufw
from app.telemetry.network_protocol import profile_from_dict
from app.telemetry.review_signals import VERSION, ReviewPolicy, detect
from app.telemetry.sshd_parse import parse_sshd

CHANNELS = ("ssh", "http", "network", "linux")


def _unique(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError
    return dict(pairs)


def _read(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError
        data = f.read(limit + 1)
        if len(data) > limit:
            raise ValueError
        return json.loads(data, object_pairs_hook=_unique, parse_constant=lambda _: _invalid())


def _invalid():
    raise ValueError("invalid_review_export")


def _fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, allow_nan=False,
                                     separators=(",", ":")).encode()).hexdigest()


def _parse(row, source):
    raw, sensor, identity = row["raw"], row["source_id"], row["event_id"]
    if (set(row) != {"source_id", "event_id", "raw"} or type(raw) is not dict
            or type(identity) is not str or not 1 <= len(identity) <= 512):
        _invalid()
    channel = source["channel"]
    if channel == "ssh":
        if set(raw) != {"timestamp", "message"} or not isinstance(raw["message"], str) or len(raw["message"]) > 8192:
            _invalid()
        ts = datetime.fromisoformat(raw["timestamp"])
        if ts.tzinfo is None:
            _invalid()
        fields = parse_sshd(raw["message"])
        return dict(source_id=sensor, event_id=identity, event_ts=ts.timestamp(), src_ip=fields["peer_ip"],
                    ssh_user=fields["username"], event_type=fields["event_kind"])
    if channel == "http":
        return normalize_http(raw, source_id=sensor, service_id=source["service_id"], event_id=identity)
    if channel == "network":
        profile = profile_from_dict(source["profile"])
        if profile.source_id != sensor or raw.get("__CURSOR") != identity:
            _invalid()
        return parse_ufw(raw, profile=profile)
    return parse_group_change(raw, source_id=sensor, event_id=identity)


def evaluate(policy, records):
    if (type(policy) is not dict or type(policy.get("version")) is not int or policy["version"] != 1
            or set(policy)-{"version", "enabled", "realms", "service_accounts", "sources", "approved_changes"}
            or type(policy["sources"]) is not dict or not 1 <= len(policy["sources"]) <= 64
            or any(type(policy.get(k, [])) is not list for k in
                   ("enabled", "realms", "service_accounts", "approved_changes"))
            or type(records) is not list or len(records) > 5000):
        _invalid()
    by_channel = {k: [] for k in CHANNELS}
    registered, incomplete, duplicates = Counter(), Counter(), Counter()
    for sid, ctx in policy["sources"].items():
        if (type(sid) is not str or not 1 <= len(sid) <= 128 or ctx["channel"] not in CHANNELS
                or set(ctx) != {"channel"} | {"network": {"profile"}, "http": {"service_id"}}.get(ctx["channel"], set())):
            _invalid()
        registered[ctx["channel"]] += 1
    rules = ReviewPolicy(frozenset(policy.get("enabled", [])), tuple(tuple(g) for g in policy.get("realms", [])),
                         frozenset(policy.get("service_accounts", [])))
    if not all(policy["sources"][sid]["channel"] == "ssh" for g in rules.realms for sid in g):
        _invalid()
    seen = {}
    for row in records:
        sensor = row["source_id"]
        ctx = policy["sources"][sensor]
        channel = ctx["channel"]
        parsed = _parse(row, ctx)
        key = sensor, row["event_id"]
        if key in seen:
            if seen[key] != parsed:
                _invalid()
            duplicates[channel] += 1
            continue
        seen[key] = parsed
        if ((channel == "ssh" and parsed["event_type"] == "other")
                or (channel == "network" and parsed.coverage)):
            incomplete[channel] += 1
        by_channel[channel].append(parsed)
    summary = {}
    for channel, group in by_channel.items():
        signals = detect(channel, group, policy=rules, approvals=policy.get("approved_changes", ()))
        enabled = any(r.startswith(channel+"_") for r in rules.enabled)
        summary[channel] = dict(state="uncovered" if not registered[channel] else "disabled" if not enabled
                                else "no_observations" if not group else "partial" if incomplete[channel] else "observed",
                                records=len(group), duplicate_rows=duplicates[channel], limited_rows=incomplete[channel],
                                signals=[dict(rule=s.rule_id, version=s.evidence_version, points=s.points,
                                    reason=s.reason, observations=len(s.references), first_ts=s.first_ts, last_ts=s.last_ts,
                                    preview_ref_sha256=[_fingerprint(ref) for ref in s.references[:10]],
                                    manual_review=True) for s in signals])
    return dict(version=VERSION, policy_sha256=_fingerprint(policy), export_sha256=_fingerprint(records),
                channels=summary, model_calls=0, actions=0, coverage_complete=None)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--records", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        data = evaluate(_read(args.policy, 256*1024), _read(args.records, 4*1024*1024))
    except (OSError, ValueError, TypeError, AttributeError, KeyError, OverflowError, RecursionError):
        print('{"state":"unavailable","code":"invalid_review_export"}')
        return 2
    print(json.dumps(data, sort_keys=True, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
