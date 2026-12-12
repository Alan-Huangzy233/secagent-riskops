"""Bounded network capacity history in the console, outside the quota it monitors."""
from __future__ import annotations

import json
import math
import statistics
import sqlite3

KEY = "network.capacity.samples.v1"
INTERVAL = 900
MAX_POINTS = 97
METRICS = ("receipts", "events", "batches", "empty_heartbeats", "pages", "database_bytes",
           "wal_bytes", "storage_bytes", "disk_free_bytes")
DURABLE = ("receipts", "batches", "empty_heartbeats")


def point(status, now):
    return {"at": int(now), **{k: status["counts"][k] for k in ("events", "receipts", "batches")},
            "empty_heartbeats": status.get("empty_heartbeat_batches"), "pages": status["page_count"],
            **{k: status.get(k) for k in ("database_bytes", "wal_bytes", "storage_bytes", "disk_free_bytes")}}


def _history(db):
    row = db.execute("SELECT value FROM maintenance WHERE name=? AND length(CAST(value AS BLOB))<=65536",
                     (KEY,)).fetchone()
    if not row:
        return []
    try:
        points = json.loads(row[0])
        if (isinstance(points, list) and len(points) <= MAX_POINTS
                and all(isinstance(p, dict) and type(p["at"]) is int and 0 <= p["at"] < 253402300800
                        and all(p[k] is None or type(p[k]) is int and 0 <= p[k] < 2**64
                                for k in METRICS) for p in points)):
            return points
    except (KeyError, TypeError, ValueError, RecursionError):
        pass
    return []


def sample(console, status, now):
    """Write at most one point per interval, with a bounded restart-safe ring."""
    current = point(status, now)
    with console._connection(write=True, operation="capacity_sample") as db:
        points = _history(db)
        if points and current["at"] < points[-1]["at"]:
            points = []
        if points and _reset(points[-1], current):
            current["reset"] = True
            points = []
        if points and current["at"] - points[-1]["at"] < INTERVAL:
            return
        if points and current["at"] - points[-1]["at"] > 2 * INTERVAL:
            points = []
        db.execute("INSERT OR REPLACE INTO maintenance(name,value) VALUES(?,?)",
                   (KEY, json.dumps((points + [current])[-MAX_POINTS:], separators=(",", ":"))))


def _reset(old, new):
    return any(new[k] is not None and old[k] is not None and new[k] < old[k] for k in DURABLE)


def _rate(key, points):
    if any(p[key] is None for p in points):
        return None, "missing"
    slopes = [(b[key] - a[key]) * 86400 / (b["at"] - a["at"])
              for a, b in zip(points, points[1:])]
    mean = statistics.mean(slopes)
    if any(slopes) and (not mean or statistics.pstdev(slopes) > .6 * abs(mean)):
        return None, "unstable"
    if mean < 0 and key in DURABLE:
        return None, "reset"
    return round(mean, 4), "stable" if mean else "flat"


def forecast(status, points, now):
    current = point(status, now)
    at = points[-1]["at"] if points else None
    limits = {k: status["limits"][k] for k in ("events", "receipts", "batches", "storage_bytes")}
    limits.update(pages=status["page_limit"], disk_free_bytes=0)
    reason = None
    if (points and _reset(points[-1], current)
            or any(_reset(a, b) for a, b in zip(points, points[1:]))):
        reason = "reset"
    elif len(points) < 5 or at - points[0]["at"] < 4 * INTERVAL:
        reason = "reset" if points and points[0].get("reset") is True else "insufficient"
    elif not 0 <= now - at <= 2 * INTERVAL or any(
            not 0 < b["at"] - a["at"] <= 2 * INTERVAL for a, b in zip(points, points[1:])):
        reason = "stale"
    metrics = {}
    candidates = []
    for key in METRICS:
        rate, state = (None, reason) if reason else _rate(key, points)
        value = current[key]
        # A spike since the last full interval invalidates even a long, flat history.
        if (rate is not None and value is not None and points and
                abs(value - points[-1][key]) > 2 * abs(rate) * max(INTERVAL, now - at) / 86400):
            rate, state = None, "unstable"
        if value is None:
            rate, state = None, "missing"
        days = None
        if key in limits and value is not None:
            available = value if key == "disk_free_bytes" else limits[key] - value
            growth = -rate if key == "disk_free_bytes" and rate is not None else rate
            if available <= 0:
                days = 0
            elif growth and growth > 0:
                days = available / growth
            if days is not None and math.isfinite(days):
                candidates.append((days, key))
                days = _round_days(days)
        metrics[key] = dict(per_day=rate, state=state, days=days)
    earliest, key = min(candidates, default=(None, None))
    if earliest != 0 and not reason:
        if any(metrics[k]["state"] == "unstable" for k in ("events", "receipts", "batches")):
            reason, earliest, key = "unstable", None, None
        elif not candidates:
            reason = "no_stable_growth"
    return dict(state="exhausted" if earliest == 0 else reason or "estimated",
                sampled_at=at, as_of=int(now), sample_count=len(points),
                earliest=key, days=_round_days(earliest) if earliest is not None else None,
                metrics=metrics, unestimated=[k for k in limits if metrics[k]["days"] is None])


def _round_days(value):
    return value if 0 < value < .001 else round(value, 3)


def overview(console, status, now):
    try:
        with console._connection(operation="capacity_forecast", search=True) as db:
            points = _history(db)
    except (sqlite3.Error, OSError, RuntimeError):
        points = []
    return forecast(status, points, now)
