"""Read-only, offline reconciliation of a private, quiescent analysis owner."""

from __future__ import annotations

import argparse
from contextlib import closing
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3
import stat
import time

from app.telemetry import ai_weekly as week


def _file(path):
    info = path.lstat()
    if (not path.is_absolute() or path.resolve(strict=True) != path or not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1 or info.st_mode & 0o077 or info.st_uid != os.geteuid()):
        raise ValueError("private_owner_required")
    # An immutable open must never discard a tail or create SQLite side files.
    for suffix in ("-wal", "-journal", "-shm"):
        side = Path(str(path) + suffix)
        if os.path.lexists(side) and (side.is_symlink() or not side.is_file() or side.stat().st_size):
            raise ValueError("owner_not_quiescent")
    return (info.st_dev, info.st_ino, info.st_size, info.st_ctime_ns, info.st_mtime_ns)


def _entries(db, policy, now):
    day = datetime.fromtimestamp(int(now), timezone.utc).date().isoformat()
    monthly = db.execute("SELECT value FROM ai_meta WHERE name='budget_period'").fetchone()
    period = monthly[0] if monthly else "lifetime"
    start = policy.window(now)[0] if policy else None
    totals = dict(daily=0, period_charged=0, period_reserved=0, weekly_charged=0, weekly_reserved=0,
                  all_charged=0, all_reserved=0, all_unsettled=0, uncertain=0, conflicts=0,
                  conflict_extra=0)
    extra = ",reserved_at_us,week_start,channel,policy_version,conflict_extra" if policy else ""
    entries = []
    for row in db.execute("SELECT id,day,reserved,charged,status" + extra + " FROM ai_calls ORDER BY day,id"):
        original = row["day"]
        when = row["reserved_at_us"] if policy else None
        channel = row["channel"] if policy else "legacy"
        if policy:
            if row["policy_version"] != policy.version:
                raise ValueError("unrecognized_version")
            if channel == "legacy":
                midnight = int(datetime.fromisoformat(original).replace(tzinfo=timezone.utc).timestamp())
                left, right = policy.window(midnight)
                expected = left if right >= midnight + 86400 else None
                if when is not None:
                    raise ValueError("invalid_legacy_time")
            else:
                if channel not in ("ssh", "traffic", "joint") or type(when) is not int:
                    raise ValueError("invalid_origin")
                instant = when // 1_000_000
                if datetime.fromtimestamp(instant, timezone.utc).date().isoformat() != original:
                    raise ValueError("wrong_day")
                expected = policy.window(instant)[0]
            if row["week_start"] != expected:
                raise ValueError("wrong_week")
        else:
            expected = None
        pending = row["charged"] is None
        amount = row["reserved"] if pending else row["charged"]
        key = "_reserved" if pending else "_charged"
        totals["all" + key] += amount
        totals["all_unsettled"] += pending
        totals["uncertain"] += row["status"] == "uncertain"
        totals["conflicts"] += row["status"] == "conflict"
        totals["conflict_extra"] += row["conflict_extra"] if policy else 0
        if original == day:
            totals["daily"] += amount
        if period == "lifetime" or original[:7] == day[:7]:
            totals["period" + key] += amount
        if start is not None and expected == start:
            totals["weekly" + key] += amount
        entries.append(dict(ref=week.digest(row["id"]), day=original, week_start=expected, channel=channel,
                            reserved_at_us=when, reserved=row["reserved"], charged=row["charged"],
                            status=row["status"], conflict_extra=row["conflict_extra"] if policy else 0))
    return entries, totals


def reconcile(path: Path, now, reserve=1):
    before = _file(path)
    week.micros(now)
    with closing(sqlite3.connect(path.as_uri() + "?immutable=1&mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if (tables != {"ai_meta", "ai_calls", "ai_jobs", "ai_attempts", "ai_audit"}
                or db.execute("PRAGMA integrity_check").fetchone()[0] != "ok"
                or db.execute("PRAGMA user_version").fetchone()[0]
                or db.execute("PRAGMA application_id").fetchone()[0]):
            raise ValueError("invalid_owner")
        meta = week.metadata(db)
        if (meta.get("queue_kind") not in ("ssh", week.OWNER_KIND)
                or db.execute("SELECT 1 FROM ai_meta WHERE name='shared_budget_owner'").fetchone()):
            raise ValueError("invalid_owner")
        week.validate_calls(db)
        policy = week.stored_policy(db, path=path)
        budget, margins, _ = week.snapshot(db, now, include_unknown=True)
        weekly = budget["weekly"]
        entries, totals = _entries(db, policy, now)
        if (totals["daily"] + margins[0] != int(meta.get("daily_limit", 0))
                or totals["period_charged"] + totals["period_reserved"] + margins[1] != int(meta.get("total_limit", 0))
                or any(totals[k] != weekly[k] for k in ("all_reserved", "all_unsettled", "uncertain", "conflicts"))
                or policy and totals["conflict_extra"] != db.execute(
                    "SELECT coalesce(sum(conflict_extra),0) FROM ai_calls").fetchone()[0]
                or weekly["known"] and (totals["weekly_charged"] != weekly["charged"]
                                        or totals["weekly_reserved"] != weekly["reserved"])):
            raise ValueError("accounting_mismatch")
        reasons = week.blockers(budget, reserve, margins=margins)
        result = dict(
            scope="local_owner", unit="micro_usd", read_only=True, as_of=now, checked_amount=reserve,
            blockers=reasons, owner_sha256=week.owner_sha256(db, path) if "total_limit" in meta else None,
            opening_sha256=week.opening_sha256(db), source=policy.source if policy else None,
            account=policy.account if policy else None, budget=budget, totals=totals,
            entries=entries, reconciled=True,
        )
    if _file(path) != before:
        raise ValueError("owner_changed")
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, required=True)
    parser.add_argument("--at", type=int, help="UTC epoch seconds (defaults to now)")
    parser.add_argument("--reserve-micro", type=int, default=1, help="hypothetical maximum cost, no reservation")
    args = parser.parse_args(argv)
    try:
        result = reconcile(args.database, time.time() if args.at is None else args.at, args.reserve_micro)
    except (sqlite3.Error, OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError):
        print(json.dumps(dict(read_only=True, reconciled=False, error="invalid_or_active_owner")))
        return 1
    print(json.dumps(result, sort_keys=True, allow_nan=False))
    return 2 if result["blockers"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
