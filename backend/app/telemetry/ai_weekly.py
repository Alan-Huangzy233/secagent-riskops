"""Immutable weekly policy on the existing SSH owner. All money is integer micro-USD.

A synthetic policy never authorizes a network request. Live approval is for one
existing local ledger, a reconciled opening balance, one price card, credential
and validity interval. The policy is provisioned privately, never by an endpoint.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import math
import os
from pathlib import Path
import re
import stat
from typing import Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .ai_summary import canonical

OWNER_KIND = "ssh-weekly-budget-v1"
_UTC = timezone.utc
_HASH = r"^[a-f0-9]{64}$"
_LABEL = r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$"
_POLICY = "weekly_policy"
_OWNER = "weekly_owner"
_WATERMARK = "weekly_seen_us"
_WEEK_KEYS = {_POLICY, _OWNER, _WATERMARK}
_LEGACY_COLUMNS = ("id", "day", "reserved", "charged", "status", "record", "error")
_COLUMNS = {
    "reserved_at_us": "INTEGER", "week_start": "INTEGER",
    "channel": "TEXT", "policy_version": "INTEGER",
    "conflict_extra": "INTEGER NOT NULL DEFAULT 0",
}


class Approval(BaseModel):
    """A time-bounded attestation supplied by the private budget authority."""
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)
    owner_sha256: str = Field(pattern=_HASH)
    opening_sha256: str = Field(pattern=_HASH)
    profile_sha256: str = Field(pattern=_HASH)
    credential_sha256: str = Field(pattern=_HASH)
    valid_from: int = Field(ge=0, lt=253402300800)
    valid_until: int = Field(gt=0, lt=253402300800)


class WeeklyPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)
    unit: Literal["micro_usd"]
    source: str = Field(pattern=_LABEL)
    account: str = Field(pattern=_LABEL)
    version: int = Field(ge=1, le=2**31 - 1)
    timezone: str = Field(max_length=128, pattern=r"^[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+)*$")
    reset_weekday: int = Field(ge=1, le=7)
    reset_time: str = Field(pattern=r"^(?:[01][0-9]|2[0-3]):[0-5][0-9]$")
    limit: int = Field(gt=0, le=2**53 - 1)
    scope: Literal["synthetic", "local_owner"]
    approval: Approval | None = None

    @model_validator(mode="after")
    def _valid(self):
        try:
            ZoneInfo(self.timezone)
        except (ZoneInfoNotFoundError, ValueError):
            raise ValueError("weekly_timezone_unknown") from None
        if ((self.scope == "synthetic") != (self.approval is None)
                or self.approval and self.approval.valid_until <= self.approval.valid_from):
            raise ValueError("weekly_approval_required")
        return self

    def window(self, now: float) -> tuple[int, int]:
        """Half-open UTC instants. Use local calendar dates, never 168-hour offsets."""
        zone = ZoneInfo(self.timezone)
        day = datetime.fromtimestamp(int(now), zone).date()
        day -= timedelta(days=(day.isoweekday() - self.reset_weekday) % 7)
        hour, minute = map(int, self.reset_time.split(":"))

        def reset(d):
            # First occurrence in a fold. A nonexistent time moves forward by
            # the transition gap (e.g. 02:30 -> 03:30 for a one-hour gap).
            return int(datetime(d.year, d.month, d.day, hour, minute,
                                tzinfo=zone, fold=0).timestamp())

        if now < reset(day):
            day -= timedelta(days=7)
        start, end = reset(day), reset(day + timedelta(days=7))
        if not start <= now < end:
            raise ValueError("weekly_clock_invalid")
        return start, end


def micros(now):
    if type(now) not in (int, float) or not math.isfinite(now) or not 0 <= now < 253402300800:
        raise ValueError("weekly_clock_invalid")
    numerator, denominator = now.as_integer_ratio()
    return numerator * 1_000_000 // denominator


def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def metadata(db):
    return dict(db.execute("""SELECT name,value FROM ai_meta WHERE name IN
              ('weekly_policy','weekly_owner','weekly_seen_us','queue_kind','halted',
               'budget_period','total_limit','daily_limit','payments_paused','credential_rejected')"""))


def owner_sha256(db, path: Path) -> str:
    """Pin a single pre-existing owner. A second path or restored inode cannot spend."""
    info = path.lstat()
    if (path.resolve(strict=True) != path or not stat.S_ISREG(info.st_mode)
            or info.st_mode & 0o077 or info.st_nlink != 1 or info.st_uid != os.geteuid()):
        raise ValueError("weekly_owner_unavailable")
    meta = metadata(db)
    alias_row = db.execute("SELECT value FROM ai_meta WHERE name='alias_secret'").fetchone()
    if not alias_row or type(alias_row[0]) is not str or len(bytes.fromhex(alias_row[0])) != 32:
        raise ValueError("weekly_owner_unavailable")
    total, daily = int(meta["total_limit"]), int(meta["daily_limit"])
    if (not 0 < daily <= total <= 2**63 - 1 or str(total) != meta["total_limit"]
            or str(daily) != meta["daily_limit"] or meta.get("budget_period", "lifetime") not in ("lifetime", "monthly")):
        raise ValueError("weekly_owner_unavailable")
    return digest([str(path), info.st_dev, info.st_ino, hashlib.sha256(bytes.fromhex(alias_row[0])).hexdigest(),
                   total, daily, meta.get("budget_period", "lifetime")])


def opening_sha256(db):
    """Bind approval to the balances seen in the same migration transaction."""
    sha = hashlib.sha256()
    for row in db.execute("SELECT id,day,reserved,charged,status FROM ai_calls ORDER BY id"):
        sha.update(canonical(list(row)).encode() + b"\n")
    return sha.hexdigest()


def _columns(db):
    return tuple(row[1] for row in db.execute("PRAGMA table_info(ai_calls)"))


def stored_policy(db, *, meta=None, path=None):
    meta = metadata(db) if meta is None else meta
    if meta.get("queue_kind") != OWNER_KIND:
        if _WEEK_KEYS.intersection(meta) or _columns(db) != _LEGACY_COLUMNS:
            raise ValueError("weekly_policy_inconsistent")
        return None
    if (not _WEEK_KEYS.issubset(meta) or _columns(db) != _LEGACY_COLUMNS + tuple(_COLUMNS)
            or any(type(meta[k]) is not str for k in _WEEK_KEYS) or meta.get("halted") not in ("0", "1")
            or not re.fullmatch(_HASH, meta[_OWNER]) or not meta[_WATERMARK].isascii()
            or not meta[_WATERMARK].isdigit() or not 0 <= int(meta[_WATERMARK]) < 253402300800_000000
            or str(int(meta[_WATERMARK])) != meta[_WATERMARK]):
        raise ValueError("weekly_policy_inconsistent")
    policy = WeeklyPolicy.model_validate_json(meta[_POLICY])
    if canonical(policy.model_dump(mode="json")) != meta[_POLICY]:
        raise ValueError("weekly_policy_inconsistent")
    if (policy.approval and policy.approval.owner_sha256 != meta[_OWNER]
            or path is not None and owner_sha256(db, path) != meta[_OWNER]):
        raise ValueError("weekly_owner_mismatch")
    return policy


def validate_archive(db):
    """The archive is a copy. Check its format without treating it as a live owner."""
    meta = metadata(db)
    policy = stored_policy(db, meta=meta)
    if policy is None:
        raise ValueError("weekly_policy_required")
    summary(db, int(meta[_WATERMARK]) // 1_000_000, meta=meta, policy=policy)
    for day, when, start, channel in db.execute(
            "SELECT DISTINCT day,reserved_at_us,week_start,channel FROM ai_calls"):
        expected = _legacy_week(policy, day)[1] if channel == "legacy" else policy.window(when // 1_000_000)[0]
        if start != expected:
            raise ValueError("weekly_invalid_origin")


def validate_calls(db):
    if db.execute("""SELECT 1 FROM ai_calls
            WHERE typeof(id)!='text' OR id='' OR typeof(status)!='text'
            OR typeof(reserved)!='integer' OR reserved<=0
            OR (charged IS NOT NULL AND (typeof(charged)!='integer' OR charged<0))
            OR (charged IS NULL AND status NOT IN ('reserved','uncertain'))
            OR (charged IS NOT NULL AND status NOT IN ('complete','settled','conflict'))
            OR typeof(day)!='text' OR length(day)!=10 OR date(day,'+0 days') IS NOT day
            LIMIT 1""").fetchone():
        raise ValueError("weekly_invalid_accounting")


def _legacy_week(policy, day):
    midnight = int(datetime.fromisoformat(day).replace(tzinfo=_UTC).timestamp())
    start, end = policy.window(midnight)
    return midnight, start if end >= midnight + 86400 else None


def install(db, path, policy, now):
    """Called only inside set_budget's owner write transaction, including DDL."""
    if type(policy) is not WeeklyPolicy:
        raise ValueError("weekly_invalid_policy")
    policy = WeeklyPolicy.model_validate(policy.model_dump())
    active = stored_policy(db, path=path)
    if active:
        if active != policy:
            raise ValueError("weekly_policy_changed")
        return
    if metadata(db).get("queue_kind") != "ssh":
        raise ValueError("weekly_owner_required")
    identity = owner_sha256(db, path)
    approval = policy.approval
    if approval and (approval.owner_sha256 != identity or opening_sha256(db) != approval.opening_sha256
                     or not approval.valid_from <= now < approval.valid_until):
        raise ValueError("weekly_approval_mismatch")
    validate_calls(db)
    for name, definition in _COLUMNS.items():
        db.execute(f"ALTER TABLE ai_calls ADD COLUMN {name} {definition}")
    db.execute("CREATE INDEX ai_calls_week ON ai_calls(week_start)")
    # Old receipts have only a UTC reservation date. Neither a claim timestamp
    # nor a late completion timestamp proves on which side of a reset they fell.
    watermark = micros(now)
    for (day,) in db.execute("SELECT DISTINCT day FROM ai_calls ORDER BY day").fetchall():
        midnight, start = _legacy_week(policy, day)
        watermark = max(watermark, micros(midnight))
        db.execute("""UPDATE ai_calls SET channel='legacy',policy_version=?,
                   week_start=? WHERE day=?""",
                   (policy.version, start, day))
    db.executemany("INSERT INTO ai_meta(name,value) VALUES(?,?)", [
        (_POLICY, canonical(policy.model_dump(mode="json"))),
        (_OWNER, identity), (_WATERMARK, str(watermark))])
    # Old workers reject the new marker before changing or claiming a job.
    db.execute("UPDATE ai_meta SET value=? WHERE name='queue_kind'", (OWNER_KIND,))


def observe(db, now):
    """Monotonic high water on financial writes only. Late settlements remain legal."""
    tick = micros(now)
    db.execute("UPDATE ai_meta SET value=? WHERE name=? AND CAST(value AS INTEGER)<?",
               (str(tick), _WATERMARK, tick))


def _day(now):
    return datetime.fromtimestamp(int(now), _UTC).date().isoformat()


def _global(db):
    pending, held, uncertain, conflicts = db.execute("""
        SELECT count(*) FILTER(WHERE charged IS NULL),
               coalesce(sum(reserved) FILTER(WHERE charged IS NULL),0),
               count(*) FILTER(WHERE status='uncertain'),
               count(*) FILTER(WHERE status='conflict') FROM ai_calls""").fetchone()
    return dict(all_unsettled=pending, all_reserved=held, uncertain=uncertain, conflicts=conflicts)


def summary(db, now, *, meta=None, policy=None):
    """Safe public amounts, including unresolved prior periods. Never read a key."""
    meta = metadata(db) if meta is None else meta
    policy = policy or stored_policy(db, meta=meta)
    info = dict(unit="micro_usd", scope="local_owner", known=False, simulation=False,
                limit=None, charged=None, reserved=None, left=None,
                start_at=None, reset_at=None, timezone=None, reason="weekly_unknown", **_global(db))
    if not policy:
        return info
    start, end = policy.window(now)
    info.update(timezone=policy.timezone, start_at=start, reset_at=end,
                version=policy.version, simulation=policy.scope == "synthetic",
                reset_weekday=policy.reset_weekday, reset_time=policy.reset_time)
    if meta.get("halted") != "1" and db.execute(
            "SELECT 1 FROM ai_calls WHERE charged>reserved OR status='conflict' LIMIT 1").fetchone():
        raise ValueError("weekly_invalid_accounting")
    validate_calls(db)
    # Validate the active cut against the immutable reservation instants. A
    # damaged index/period field must not create apparent capacity.
    if db.execute("""SELECT 1 FROM ai_calls WHERE policy_version IS NOT ?
                OR channel IS NULL OR channel NOT IN ('legacy','ssh','joint','traffic')
                OR typeof(conflict_extra)!='integer' OR conflict_extra<0
                OR (status!='conflict' AND conflict_extra!=0)
                OR (channel!='legacy' AND status='settled')
                OR (channel='legacy' AND (reserved_at_us IS NOT NULL OR
                    (day BETWEEN ? AND ? AND week_start IS NOT NULL AND week_start!=?)))
                OR (channel!='legacy' AND (typeof(reserved_at_us)!='integer'
                    OR reserved_at_us<0 OR reserved_at_us>?
                    OR typeof(week_start)!='integer'
                    OR day IS NOT date(reserved_at_us/1000000,'unixepoch')
                    OR (week_start=?) != (reserved_at_us>=? AND reserved_at_us<?))) LIMIT 1""",
            (policy.version, _day(start), _day(end - 1), start, int(meta[_WATERMARK]), start,
             start * 1_000_000, end * 1_000_000)).fetchone():
        raise ValueError("weekly_invalid_origin")
    for day, origin in db.execute("""SELECT DISTINCT day,week_start FROM ai_calls WHERE channel='legacy'
                                  AND (day BETWEEN ? AND ? OR week_start=?)""",
                                  (_day(start), _day(end - 1), start)):
        if _legacy_week(policy, day)[1] != origin:
            raise ValueError("weekly_invalid_origin")
    ambiguous = db.execute("""SELECT count(*) FROM ai_calls
            WHERE week_start IS NULL AND day BETWEEN ? AND ?""",
            (_day(start), _day(end - 1))).fetchone()[0]
    info["ambiguous"] = ambiguous
    if ambiguous or info["conflicts"]:
        info.update(reason="reconciliation_required")
        return info
    if micros(now) < int(meta[_WATERMARK]):
        info.update(reason="clock_rollback")
        return info
    if policy.approval and not policy.approval.valid_from <= now < policy.approval.valid_until:
        info.update(reason="weekly_approval_expired")
        return info
    charged, held = db.execute("""SELECT coalesce(sum(charged),0),
        coalesce(sum(reserved) FILTER(WHERE charged IS NULL),0) FROM ai_calls WHERE week_start=?""",
        (start,)).fetchone()
    info.update(known=True, limit=policy.limit, charged=charged, reserved=held,
                left=max(0, policy.limit - charged - held), reason=None)
    return info


def snapshot(db, now, *, include_unknown=False):
    """Read all constraints under the same transaction for preview and reservation."""
    micros(now)
    meta = metadata(db)
    day = _day(now)
    period = meta.get("budget_period", "lifetime")
    if period not in ("monthly", "lifetime"):
        raise ValueError("invalid_budget_period")
    monthly = period == "monthly"
    where = " WHERE day BETWEEN ? AND ?" if monthly else ""
    args = (day[:7] + "-01", day[:7] + "-31") if monthly else ()
    charged, held, pending = db.execute("""SELECT coalesce(sum(charged),0),
          coalesce(sum(reserved) FILTER(WHERE charged IS NULL),0),count(*)-count(charged)
          FROM ai_calls""" + where, args).fetchone()
    today = db.execute("""SELECT coalesce(sum(coalesce(charged,reserved)),0)
                          FROM ai_calls WHERE day=?""", (day,)).fetchone()[0]
    total = int(meta.get("total_limit", 0))
    daily = int(meta.get("daily_limit", 0))
    result = dict(total_usd=total / 1e6, daily_usd=daily / 1e6,
                  charged_usd=charged / 1e6, reserved_usd=held / 1e6, today_committed_usd=today / 1e6,
                  unresolved_calls=pending, halted=meta.get("halted") == "1")
    if monthly:
        result.update(period="monthly", month=day[:7])
    policy = stored_policy(db, meta=meta)
    if policy or include_unknown:
        result["weekly"] = summary(db, now, meta=meta, policy=policy)
        result.update(paused="payments_paused" in meta, credential_rejected="credential_rejected" in meta)
    return result, (daily - today, total - charged - held), policy


def blockers(budget, reservation, *, margins=None, required=True):
    """One decision for all channels. Compare independent ceilings, never add them."""
    if type(reservation) is not int or reservation < 1:
        raise ValueError("invalid analysis reservation")
    reasons = []
    if budget.get("paused"):
        reasons.append("paused")
    if budget.get("credential_rejected"):
        reasons.append("credentials_unavailable")
    if budget["halted"]:
        reasons.append("ledger_halted")
    if margins is None:
        # The service exposes USD only to old clients. Gates in the owner
        # transaction use the original integers, including for legacy ledgers.
        margins = (round(budget["daily_usd"] * 1e6) - round(budget["today_committed_usd"] * 1e6),
                   round(budget["total_usd"] * 1e6) - round(budget["charged_usd"] * 1e6)
                   - round(budget["reserved_usd"] * 1e6))
    if min(margins) < reservation:
        reasons.append("insufficient_budget")
    weekly = budget.get("weekly")
    if weekly or required:
        if not weekly or not weekly["known"]:
            reasons.append((weekly or {}).get("reason") or "weekly_unknown")
        elif weekly["left"] < reservation:
            reasons.append("weekly_exhausted")
    return reasons
