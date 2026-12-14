"""Durable analysis queue and one SSH-owned multi-period ledger."""
from __future__ import annotations

from contextlib import closing, contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
import re
from pathlib import Path
import secrets
import sqlite3
import stat
import time

from ..agents.model_triage import BudgetExceeded
from ..agents.triage_budget import CallUncertain
from . import ai_weekly
from .ai_summary import canonical


SHARED_QUEUE_KIND = "joint-shared-budget-v1"


class InvalidAnalysisReceipt(ValueError):
    """A paid row exists but its saved JSON cannot represent a receipt."""

    def __init__(self):
        super().__init__("invalid_analysis_receipt")


class Jobs:
    def __init__(self, path: Path, *, clock=time.time, queue_kind="ssh", budget_owner: Jobs | None = None):
        if queue_kind not in ("ssh", "joint"):
            raise ValueError("invalid_analysis_queue_kind")
        self.queue_kind = queue_kind
        self.path = path.resolve()
        self.clock = clock
        self.budget_owner = budget_owner
        self.weekly = None  # A stored policy alone cannot reauthorize a worker.
        self._owner_binding = None
        if budget_owner is not None:
            if (queue_kind != "joint" or not isinstance(budget_owner, Jobs)
                    or budget_owner.queue_kind != "ssh" or budget_owner.budget_owner is not None
                    or self.path == budget_owner.path):
                raise ValueError("shared_budget_owner_mismatch")
            self._separate_storage()
            with self._owner_connection() as db:
                self._owner_binding = self._owner_identity(db)
            if path.exists() and path.samefile(budget_owner.path):
                raise ValueError("shared_budget_owner_mismatch")
        # Reject a foreign queue before mkdir/open/WAL/DDL can alter it.
        if path.exists():
            if not stat.S_ISREG(path.stat().st_mode) or path.stat().st_mode & 0o077:
                raise ValueError("analysis database must be private")
            if path.stat().st_size:
                # SQLite may create WAL/SHM read bookkeeping, but no queue
                # schema, data or budgets are modified by this preflight.
                with closing(sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True)) as db:
                    self._kind_guard(db, initialize=True)
                    self._shared_guard(db, initializing=True)
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(path, os.O_CREAT | os.O_WRONLY, 0o600)
        os.close(fd)
        if path.stat().st_mode & 0o077:
            raise ValueError("analysis database must be private")
        with self.connection(write=True, initializing=True) as db:
            self._kind_guard(db, initialize=True)
            schema = """
                CREATE TABLE IF NOT EXISTS ai_meta (name TEXT PRIMARY KEY,value TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS ai_jobs (
                    id TEXT PRIMARY KEY,incident_id TEXT NOT NULL,cache_key TEXT UNIQUE NOT NULL,
                    request_sha TEXT NOT NULL,config_sha TEXT NOT NULL,dossier_json TEXT NOT NULL,
                    local_json TEXT NOT NULL,actor TEXT NOT NULL,created REAL NOT NULL,updated REAL NOT NULL,
                    state TEXT NOT NULL,attempt_count INTEGER NOT NULL DEFAULT 0,
                    lease_token TEXT,lease_until REAL,call_id TEXT,run_id TEXT,result_json TEXT,error_code TEXT
                );
                CREATE INDEX IF NOT EXISTS ai_jobs_pending ON ai_jobs(state,created);
                CREATE INDEX IF NOT EXISTS ai_jobs_incident ON ai_jobs(incident_id,created);
                CREATE TABLE IF NOT EXISTS ai_attempts (
                    call_id TEXT PRIMARY KEY,job_id TEXT NOT NULL,number INTEGER NOT NULL,
                    started REAL NOT NULL,ended REAL,state TEXT NOT NULL,error_code TEXT
                );
                CREATE TABLE IF NOT EXISTS ai_calls (
                    id TEXT PRIMARY KEY,day TEXT NOT NULL,reserved INTEGER NOT NULL,
                    charged INTEGER,status TEXT NOT NULL,record TEXT,error TEXT
                );
                CREATE INDEX IF NOT EXISTS ai_calls_day ON ai_calls(day);
                CREATE TABLE IF NOT EXISTS ai_audit (
                    seq INTEGER PRIMARY KEY,job_id TEXT NOT NULL,at REAL NOT NULL,
                    actor TEXT NOT NULL,event TEXT NOT NULL,details TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS ai_audit_job ON ai_audit(job_id,seq);
            """
            for statement in schema.split(";"):
                if statement.strip():
                    db.execute(statement)
            db.execute("INSERT OR IGNORE INTO ai_meta VALUES('alias_secret',?)", (secrets.token_hex(32),))
            db.execute("INSERT OR IGNORE INTO ai_meta VALUES('halted','0')")
            db.execute("INSERT OR IGNORE INTO ai_meta VALUES('queue_kind',?)", (queue_kind,))
            if self._owner_binding is not None:
                # The marker and owner binding commit together. Older workers
                # reject this marker instead of looking for local paid calls.
                db.execute("UPDATE ai_meta SET value=? WHERE name='queue_kind'", (SHARED_QUEUE_KIND,))
                db.execute("INSERT OR IGNORE INTO ai_meta VALUES('shared_budget_owner',?)",
                           (canonical(self._owner_binding),))
        with self.connection() as db:
            db.execute("PRAGMA journal_mode=WAL")

    def _kind_guard(self, db, *, initialize=False):
        tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")
                  if not row[0].startswith("sqlite_")}
        if not tables and initialize:
            # A foreign view-only or branded empty database is not a new queue.
            objects = [row[0] for row in db.execute("SELECT name FROM sqlite_master")
                       if not row[0].startswith("sqlite_")]
            if (objects or db.execute("PRAGMA application_id").fetchone()[0] != 0
                    or db.execute("PRAGMA user_version").fetchone()[0] != 0):
                raise ValueError("analysis_queue_kind_mismatch")
            return
        required = {"ai_meta", "ai_jobs", "ai_attempts", "ai_calls", "ai_audit"}
        if tables != required:
            raise ValueError("analysis_queue_kind_mismatch")
        row = db.execute("SELECT value FROM ai_meta WHERE name='queue_kind'").fetchone()
        if row is not None:
            if self.queue_kind == "ssh" and row[0] == ai_weekly.OWNER_KIND:
                ai_weekly.stored_policy(db, path=self.path)
                return
            if self.queue_kind == "ssh" and self.weekly is not None:
                raise ValueError("weekly_owner_mismatch")
            if row[0] == "ssh":
                ai_weekly.stored_policy(db)  # Refuse a missing upgrade marker.
            if self.queue_kind == "joint" and row[0] == SHARED_QUEUE_KIND:
                if self.budget_owner is None:
                    raise ValueError("shared_budget_owner_required")
                if db.execute("SELECT 1 FROM ai_meta WHERE name='shared_budget_owner'").fetchone() is None:
                    raise ValueError("shared_budget_owner_mismatch")
                return
            if row[0] != self.queue_kind:
                raise ValueError("analysis_queue_kind_mismatch")
            if self.budget_owner is not None:
                # Only a never-bound offline queue can be upgraded. A binding
                # with the old marker is inconsistent and must not be repaired.
                if (not initialize or db.execute("SELECT 1 FROM ai_meta WHERE name='shared_budget_owner'").fetchone()):
                    raise ValueError("shared_budget_owner_mismatch")
            return
        if not initialize or self.queue_kind != "ssh":
            raise ValueError("analysis_queue_kind_mismatch")
        ai_weekly.stored_policy(db)  # A lost weekly marker is not a legacy queue.
        # Only the existing manual SSH format may acquire its missing marker.
        # Preserve its alias key, calls, uncertain reservations and audit rows.
        alias_row = db.execute("SELECT value FROM ai_meta WHERE name='alias_secret'").fetchone()
        if alias_row is None or not isinstance(alias_row[0], str) or len(alias_row[0]) != 64:
            raise ValueError("analysis_queue_kind_mismatch")
        try:
            bytes.fromhex(alias_row[0])
            for (raw,) in db.execute("SELECT dossier_json FROM ai_jobs"):
                case = json.loads(raw)
                if (not isinstance(case, dict) or case.get("dossier_version") not in (None, 3)
                        or not isinstance(case.get("incident_id"), str)
                        or not isinstance(case.get("revision"), str)):
                    raise ValueError
        except (ValueError, TypeError):
            raise ValueError("analysis_queue_kind_mismatch") from None

    def _separate_storage(self):
        # SQLite may remove or overwrite side files during an open. Reject
        # overlaps before opening either database, including existing aliases.
        suffixes = ("", "-wal", "-shm", "-journal")
        local = [Path(str(self.path) + suffix) for suffix in suffixes]
        shared = [Path(str(self.budget_owner.path) + suffix) for suffix in suffixes]
        if {p.resolve() for p in local} & {p.resolve() for p in shared}:
            raise ValueError("shared_budget_owner_mismatch")
        def identities(paths):
            found = set()
            for path in paths:
                try:
                    info = path.stat()
                except FileNotFoundError:
                    # Idle SQLite connections may remove their side files.
                    continue
                except OSError:
                    raise ValueError("shared_budget_owner_unavailable") from None
                found.add((info.st_dev, info.st_ino))
            return found
        if identities(local) & identities(shared):
            raise ValueError("shared_budget_owner_mismatch")

    def _owner_identity(self, db):
        owner = self.budget_owner
        info = owner.path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077
                or owner.path.resolve() != owner.path):
            raise ValueError("shared_budget_owner_unavailable")
        meta = dict(db.execute("SELECT name,value FROM ai_meta WHERE name IN "
                               "('alias_secret','total_limit','daily_limit','halted','budget_period')"))
        try:
            total, daily = int(meta["total_limit"]), int(meta["daily_limit"])
            if (str(total) != meta["total_limit"] or str(daily) != meta["daily_limit"]
                    or not 0 < daily <= total <= 2**63 - 1 or meta["halted"] not in ("0", "1")):
                raise ValueError
            alias = bytes.fromhex(meta["alias_secret"])
            if len(alias) != 32:
                raise ValueError
        except (KeyError, TypeError, ValueError):
            raise ValueError("shared_budget_not_configured") from None
        if meta.get("budget_period", "lifetime") not in ("lifetime", "monthly"):
            raise ValueError("shared_budget_not_configured")
        return {"version": 2 if meta.get("budget_period") == "monthly" else 1, "path": str(owner.path), "device": info.st_dev,
                "inode": info.st_ino, "alias_sha256": hashlib.sha256(alias).hexdigest(),
                "total_limit": total, "daily_limit": daily}

    @contextmanager
    def _owner_connection(self, *, write=False):
        # The owner must exist. Never initialize a replacement or a second pool.
        owner = self.budget_owner
        db = None
        try:
            before = owner.path.lstat()
            if not stat.S_ISREG(before.st_mode) or before.st_mode & 0o077:
                raise ValueError("shared_budget_owner_unavailable")
            db = sqlite3.connect(owner.path.as_uri() + "?mode=rw", uri=True,
                                 timeout=30, isolation_level=None)
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA synchronous=FULL")
            if write:
                db.execute("BEGIN IMMEDIATE")
            owner._kind_guard(db)
            owner._shared_guard(db)
            identity = self._owner_identity(db)
            if (identity["device"], identity["inode"]) != (before.st_dev, before.st_ino):
                raise ValueError("shared_budget_owner_mismatch")
            if self._owner_binding is not None and identity != self._owner_binding:
                raise ValueError("shared_budget_owner_mismatch")
            yield db
            if write:
                db.commit()
        except (OSError, sqlite3.Error):
            if db is not None and write:
                db.rollback()
            raise ValueError("shared_budget_owner_unavailable") from None
        except BaseException:
            if db is not None and write:
                db.rollback()
            raise
        finally:
            if db is not None:
                db.close()

    def _shared_guard(self, db, *, initializing=False):
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='ai_meta'").fetchone():
            return  # Only a new queue can reach this branch after the kind guard.
        row = db.execute("SELECT value FROM ai_meta WHERE name='shared_budget_owner'").fetchone()
        if self.budget_owner is None:
            if row is not None:
                raise ValueError("shared_budget_owner_required")
            return
        if row is None and not initializing:
            raise ValueError("shared_budget_owner_mismatch")
        if row is not None and row[0] != canonical(self._owner_binding):
            raise ValueError("shared_budget_owner_mismatch")
        if (db.execute("SELECT 1 FROM ai_calls LIMIT 1").fetchone()
                or db.execute("SELECT 1 FROM ai_meta WHERE name IN ('total_limit','daily_limit','budget_period')").fetchone()):
            raise ValueError("shared_budget_local_accounting")
        with self._owner_connection():
            pass

    @contextmanager
    def connection(self, *, write=False, initializing=False):
        if self.budget_owner is not None:
            self._separate_storage()
        db = sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True, timeout=30, isolation_level=None)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA synchronous=FULL")
            if write:
                db.execute("BEGIN IMMEDIATE")
            self._kind_guard(db, initialize=initializing)
            self._shared_guard(db, initializing=initializing)
            yield db
            if write:
                db.commit()
        except BaseException:
            if write:
                db.rollback()
            raise
        finally:
            db.close()

    @contextmanager
    def accounting(self, db, *, write=False):
        """Call only with the local queue connection held: joint then owner."""
        if self.budget_owner is None:
            yield db
        else:
            with self._owner_connection(write=write) as owner_db:
                yield owner_db

    def secret(self) -> bytes:
        with self.connection() as db:
            return bytes.fromhex(db.execute("SELECT value FROM ai_meta WHERE name='alias_secret'").fetchone()[0])

    def _audit(self, db, job_id, event, *, actor="worker", **details):
        db.execute("INSERT INTO ai_audit(job_id,at,actor,event,details) VALUES(?,?,?,?,?)",
                   (job_id, self.clock(), actor, event, canonical(details)))

    def enqueue(self, incident_id, bundle, config_sha, request_sha, actor, *, queue_limit=100):
        key = hashlib.sha256(canonical([bundle["case"], config_sha]).encode()).hexdigest()
        with self.connection(write=True) as db:
            prior = db.execute("SELECT id FROM ai_jobs WHERE cache_key=?", (key,)).fetchone()
            if prior:
                return prior[0]
            if bundle["meta"].get("execution_mode") == "api":
                # A policy upgrade changes the preview binding. It never
                # authorizes retry of unresolved or previously paid legacy calls.
                pending = db.execute("""SELECT id,call_id FROM ai_jobs WHERE incident_id=?
                    AND request_sha=? AND call_id IS NOT NULL ORDER BY created DESC,id DESC""",
                                     (incident_id, request_sha))
                with self.accounting(db) as account:
                    upgraded = ai_weekly.stored_policy(account) is not None
                    fields = "charged,status,channel" if upgraded else "charged,status"
                    for row in pending:
                        result = account.execute(f"SELECT {fields} FROM ai_calls WHERE id=?",
                                                 (row["call_id"],)).fetchone()
                        if result and (result["charged"] is None or result["status"] == "conflict"
                                       or upgraded and result["channel"] == "legacy"):
                            return row["id"]
            if db.execute("SELECT count(*) FROM ai_jobs WHERE state IN ('queued','running','recoverable')").fetchone()[0] >= queue_limit:
                raise ValueError("analysis queue is full")
            job_id, now = secrets.token_hex(16), self.clock()
            db.execute("""INSERT INTO ai_jobs(id,incident_id,cache_key,request_sha,config_sha,dossier_json,
                local_json,actor,created,updated,state) VALUES(?,?,?,?,?,?,?,?,?,?,'queued')""",
                (job_id, incident_id, key, request_sha, config_sha, canonical(bundle["case"]),
                 canonical({"meta": bundle["meta"], "local_refs": bundle["local_refs"]}), actor, now, now))
            self._audit(db, job_id, "queued", actor=actor, revision=bundle["case"]["revision"])
            return job_id

    def _recover(self, db, max_attempts):
        rows = list(db.execute("SELECT * FROM ai_jobs WHERE state='running' AND lease_until<=? "
                               "ORDER BY created,id LIMIT 100", (self.clock(),)))
        if self.budget_owner is None:
            # A local receipt join skips unresolved calls without scanning them.
            rows.extend(db.execute("SELECT j.* FROM ai_jobs j JOIN ai_calls c ON c.id=j.call_id "
                                   "WHERE j.state='uncertain' AND c.charged IS NOT NULL "
                                   "ORDER BY j.created,j.id LIMIT 100"))
        else:
            # Owner receipts live elsewhere. Persist a bounded rotating scan so
            # old unresolved calls cannot starve later late-arriving receipts.
            cursor = db.execute("SELECT value FROM ai_meta WHERE name='receipt_recovery_cursor'").fetchone()
            position = cursor[0] if cursor else ""
            pending = list(db.execute("SELECT * FROM ai_jobs WHERE state='uncertain' AND id>? "
                                      "ORDER BY id LIMIT 100", (position,)))
            if not pending and position:
                pending = list(db.execute("SELECT * FROM ai_jobs WHERE state='uncertain' ORDER BY id LIMIT 100"))
            if pending:
                db.execute("INSERT INTO ai_meta VALUES('receipt_recovery_cursor',?) "
                           "ON CONFLICT(name) DO UPDATE SET value=excluded.value", (pending[-1]["id"],))
            rows.extend(pending)
        if not rows:
            return
        with self.accounting(db, write=any(j["state"] == "running" for j in rows)) as account:
            for job in rows:
                # Receipt text may itself be damaged. Only decode it inside
                # cached_call so a single malformed row cannot abort all claims.
                call = account.execute("SELECT charged FROM ai_calls WHERE id=?", (job["call_id"],)).fetchone()
                if call and call["charged"] is not None:
                    state = "recoverable"
                elif job["state"] == "uncertain":
                    continue  # Only a durable receipt can reopen an uncertain job.
                elif call:
                    state = "uncertain"
                    self._unconfirmed(account, job["call_id"], "lease_expired")
                else:
                    state = "queued" if job["attempt_count"] < max_attempts else "failed"
                db.execute("UPDATE ai_jobs SET state=?,error_code='lease_expired',updated=? WHERE id=?",
                           (state, self.clock(), job["id"]))
                db.execute("UPDATE ai_attempts SET state=?,ended=?,error_code='lease_expired' WHERE call_id=?",
                           (state, self.clock(), job["call_id"]))
                self._audit(db, job["id"], "lease_recovered", state=state)

    def claim(self, *, lease_seconds=300, max_attempts=2, recover_only=False):
        if type(recover_only) is not bool:
            raise ValueError("invalid analysis recovery selector")
        with self.connection(write=True) as db:
            self._recover(db, max_attempts)
            # Do not let an interrupted slot block scheduled backups or spend
            # money on old observations after a key rotation. Never touch a
            # running job, a submitted attempt or an operator's pending work.
            if self.queue_kind == "ssh":
                now = self.clock()
                expired = db.execute("""SELECT id FROM ai_jobs WHERE state='queued'
                    AND actor IN ('scheduler:ssh','scheduler:traffic') AND created<?
                    AND NOT EXISTS (SELECT 1 FROM ai_attempts a JOIN ai_calls c ON a.call_id=c.id
                                    WHERE a.job_id=ai_jobs.id) LIMIT 100""", (now - 900,)).fetchall()
                for item in expired:
                    db.execute("UPDATE ai_jobs SET state='stale',error_code='expired_slot',updated=? WHERE id=?",
                               (now, item["id"]))
                    self._audit(db, item["id"], "stale", error_code="expired_slot")
            # A paused caller may settle/display existing paid work without
            # claiming an unpaid queue item or spending another attempt.
            states = "state='recoverable'" if recover_only else "state IN ('queued','recoverable')"
            row = db.execute("SELECT * FROM ai_jobs WHERE " + states +
                             " ORDER BY created,id LIMIT 1").fetchone()
            if not row:
                return None
            job = dict(row)
            token, now = secrets.token_hex(16), self.clock()
            if row["state"] != "recoverable":
                number = row["attempt_count"] + 1
                run_id = str((self.path.parent / (self.path.name + ".attempts") / row["id"] / str(number)).resolve())
                call_id = hashlib.sha256(json.dumps([run_id, row["request_sha"]]).encode()).hexdigest()
                job.update(attempt_count=number, run_id=run_id, call_id=call_id)
                db.execute("INSERT INTO ai_attempts VALUES(?,?,?,?,NULL,'running',NULL)",
                           (call_id, row["id"], number, now))
            db.execute("""UPDATE ai_jobs SET state='running',lease_token=?,lease_until=?,updated=?,
                attempt_count=?,run_id=?,call_id=?,error_code=NULL WHERE id=?""",
                (token, now + lease_seconds, now, job["attempt_count"], job["run_id"], job["call_id"], job["id"]))
            self._audit(db, job["id"], "claimed", attempt=job["attempt_count"])
            job.update(state="running", lease_token=token, lease_until=now+lease_seconds,
                       recovering=row["state"] == "recoverable")
            return job

    def cached_call(self, job):
        with self.connection() as db:
            Ledger(self, job)._attempt(db)
            with self.accounting(db) as account:
                row = account.execute("SELECT CAST(record AS BLOB),status FROM ai_calls WHERE id=? AND charged IS NOT NULL",
                                      (job["call_id"],)).fetchone()
                if row is None:
                    if job.get("recovering"):
                        raise InvalidAnalysisReceipt()
                    return None
                try:
                    if row[1] != "complete":
                        raise InvalidAnalysisReceipt()
                    record = json.loads(row[0].decode("utf-8") if row[0] is not None else None)
                    if type(record) is not dict:
                        raise ValueError
                except (ValueError, TypeError, RecursionError):
                    raise InvalidAnalysisReceipt() from None
                return record

    def _finish(self, db, job, state, *, record=None, error=None):
        changed = db.execute("""UPDATE ai_jobs SET state=?,result_json=?,error_code=?,updated=?
            WHERE id=? AND lease_token=? AND call_id=? AND request_sha=?
            AND state IN ('running','uncertain')""",
            (state, canonical(record) if record is not None else None, error, self.clock(),
             job["id"], job["lease_token"], job["call_id"], job["request_sha"])).rowcount
        if changed:
            db.execute("UPDATE ai_attempts SET state=?,ended=?,error_code=? WHERE call_id=?",
                       (state, self.clock(), error, job["call_id"]))
            self._audit(db, job["id"], state, error_code=error)

    def finish(self, job, state, *, record=None, error=None):
        with self.connection(write=True) as db:
            self._finish(db, job, state, record=record, error=error)

    def _unconfirmed(self, account, call_id, reason):
        if ai_weekly.stored_policy(account):
            changed = account.execute("""UPDATE ai_calls SET status='uncertain',error=?
                                       WHERE id=? AND charged IS NULL AND status='reserved'""",
                                      (reason, call_id)).rowcount
            if changed:
                ai_weekly.observe(account, (self.budget_owner or self).clock())

    def retry_unsubmitted(self, job, *, max_attempts=2):
        with self.connection(write=True) as db:
            Ledger(self, job)._attempt(db)
            with self.accounting(db, write=True) as account:
                submitted = account.execute("SELECT 1 FROM ai_calls WHERE id=?", (job["call_id"],)).fetchone()
                if submitted:
                    self._unconfirmed(account, job["call_id"], "provider_unavailable")
            state = "uncertain" if submitted else ("queued" if job["attempt_count"] < max_attempts else "failed")
            self._finish(db, job, state, error="provider_unavailable")

    def get(self, job_id):
        with self.connection() as db:
            row = db.execute("SELECT * FROM ai_jobs WHERE id=?", (job_id,)).fetchone()
            if not row:
                return None
            job = dict(row)
            job["case"] = json.loads(job.pop("dossier_json"))
            job["local"] = json.loads(job.pop("local_json"))
            result = job.pop("result_json")
            job["result"] = json.loads(result) if result else None
            job["audit"] = [{**dict(r), "details": json.loads(r["details"])} for r in db.execute(
                "SELECT seq,at,actor,event,details FROM ai_audit WHERE job_id=? ORDER BY seq DESC LIMIT 50", (job_id,))]
            for key in ("lease_token", "lease_until", "run_id", "call_id"):
                job.pop(key, None)
            return job

    def history(self, incident_ids):
        with self.connection() as db:
            return [r[0] for r in db.execute("SELECT id FROM ai_jobs WHERE incident_id IN (SELECT value FROM json_each(?)) "
                                           "ORDER BY created DESC,id DESC LIMIT 20", (canonical(incident_ids),))]

    def feedback(self, job_id, verdict, note, actor):
        if verdict not in ("agree", "disagree", "needs_more") or not isinstance(note, str) or len(note) > 1000:
            raise ValueError("invalid review")
        with self.connection(write=True) as db:
            row = db.execute("SELECT state FROM ai_jobs WHERE id=?", (job_id,)).fetchone()
            if row is None:
                raise KeyError("analysis job not found")
            if row[0] in ("queued", "running", "recoverable"):
                raise ValueError("analysis is still running")
            self._audit(db, job_id, "reviewed", actor=actor, verdict=verdict, note=note)

    def set_budget(self, total: int, daily: int, *, monthly=False, weekly=None):
        if self.budget_owner is not None:
            raise ValueError("shared_budget_owner_controls_limits")
        if type(monthly) is not bool or type(total) is not int or type(daily) is not int or not 0 < daily <= total <= 2**63 - 1:
            raise ValueError("positive daily budget must not exceed total budget")
        with self.connection(write=True) as db:
            period = "monthly" if monthly else "lifetime"
            existing = db.execute("SELECT value FROM ai_meta WHERE name='budget_period'").fetchone()
            if ((existing and existing[0] != period) or (monthly and not existing and (
                    db.execute("SELECT 1 FROM ai_meta WHERE name IN ('total_limit','daily_limit')").fetchone()
                    or db.execute("SELECT 1 FROM ai_calls LIMIT 1").fetchone()))):
                raise ValueError("existing analysis budget period changed")
            if monthly:
                db.execute("INSERT OR IGNORE INTO ai_meta VALUES('budget_period','monthly')")
            for name, value in (("total_limit", total), ("daily_limit", daily)):
                db.execute("INSERT OR IGNORE INTO ai_meta VALUES(?,?)", (name, str(value)))
                if db.execute("SELECT value FROM ai_meta WHERE name=?", (name,)).fetchone()[0] != str(value):
                    raise ValueError("existing analysis budget limits changed; keep the original limits")

            if weekly is not None:
                ai_weekly.install(db, self.path, weekly, self.clock())
        self.weekly = weekly

    def budget(self):
        return self._snapshot()[0]

    def admission(self, amount):
        """Preview on one owner snapshot. reserve() always repeats it under BEGIN IMMEDIATE."""
        money, margins, policy = self._snapshot(include_unknown=True)
        owner = self.budget_owner or self
        reasons = ai_weekly.blockers(money, amount, margins=margins)
        if policy != owner.weekly:
            reasons.append("weekly_mismatch")
        return money, reasons

    def _snapshot(self, *, include_unknown=False):
        with self.connection() as db, self.accounting(db) as account:
            account.execute("BEGIN")
            owner = self.budget_owner or self
            owner._kind_guard(account)
            return ai_weekly.snapshot(account, owner.clock(), include_unknown=include_unknown)

    def _budget(self, db, now):
        # Also used on frozen team copies. No file/credential access or rebinding.
        return ai_weekly.snapshot(db, now)[0]


class Ledger:
    """Ledger bound to one attempt; shared charges commit before local audit.

    A shared reservation is committed while the joint queue write lock remains
    held. Recovery takes that same lock and consults the owner before retrying.
    No cross-database commit is needed: only the owner stores financial state.
    """
    def __init__(self, jobs: Jobs, job: dict, *, before_reserve=None, service=None):
        self.jobs, self.job = jobs, dict(job)
        self.before_reserve = before_reserve
        self.service = service
        self._permit = None

    def _attempt(self, db, *, active=False):
        job = self.job
        row = db.execute("""SELECT j.*
            FROM ai_jobs j JOIN ai_attempts a ON a.job_id=j.id
            WHERE j.id=? AND j.request_sha=? AND a.call_id=? AND a.number=?""",
            (job["id"], job["request_sha"], job["call_id"], job["attempt_count"])).fetchone()
        if row is None:
            raise ValueError("invalid analysis attempt")
        if active and (row["state"] != "running" or row["lease_token"] != job["lease_token"]
                       or row["call_id"] != job["call_id"] or row["lease_until"] <= self.jobs.clock()):
            raise CallUncertain("analysis lease is no longer active")
        if active and any(row[k] != job[k] for k in ("incident_id", "config_sha", "cache_key", "dossier_json",
                                                     "local_json", "actor", "run_id", "created")):
            raise ValueError("analysis attempt changed")

    def _call(self, call_id):
        if not isinstance(call_id, str) or call_id != self.job["call_id"]:
            raise ValueError("wrong analysis call")

    def reserve_api(self, call_id, profile, key, body, transport):
        """Bind the maximum cost, approved request and transport before any POST."""
        from httpx import MockTransport
        owner = self.jobs.budget_owner or self.jobs
        policy = owner.weekly
        if policy is None:
            raise BudgetExceeded("weekly_unknown")
        simulated = type(transport) is MockTransport
        if (policy.scope == "synthetic") != simulated or not simulated and transport is not None:
            raise BudgetExceeded("weekly_transport_mismatch")
        if self.service is not None and profile != self.service.profile:
            raise BudgetExceeded("weekly_mismatch")
        binding = None
        if not simulated:
            if self.service is None:
                raise BudgetExceeded("weekly_authorization_required")
            binding = self._binding(profile, key, body)
            approval = policy.approval
            if (binding[0] != approval.profile_sha256 or binding[1] != approval.credential_sha256):
                raise BudgetExceeded("weekly_mismatch")
        previous = self.reserve(call_id, profile.reservation(), _binding=binding)
        if previous is None:
            self._permit = binding
        return previous

    @staticmethod
    def _binding(profile, key, body):
        return (ai_weekly.digest(profile.model_dump(mode="json")),
                hashlib.sha256(key.encode()).hexdigest(), ai_weekly.digest(body))

    def consume_permit(self, profile, key, body):
        """Recheck a still-held reservation. Commit one durable permit per attempt.

        A local flag by itself can be duplicated by a process fork. Use the
        queue's existing audit log while holding the same queue -> owner locks as
        reserve(). Never hold either lock during provider I/O. A crash after
        authorization leaves the original reservation available for review only.
        """
        permit, self._permit = self._permit, None
        if not permit or permit != self._binding(profile, key, body) or self.service is None:
            raise BudgetExceeded("weekly_authorization_required")
        owner = self.jobs.budget_owner or self.jobs
        attempt = self.job["attempt_count"]
        with self.jobs.connection(write=True) as db, self.jobs.accounting(db, write=True) as account:
            self._attempt(db, active=True)
            if db.execute("""SELECT 1 FROM ai_audit WHERE job_id=? AND event='dispatch_authorized'
                         AND json_extract(details,'$.attempt')=? LIMIT 1""",
                          (self.job["id"], attempt)).fetchone():
                raise BudgetExceeded("weekly_authorization_required")
            amount = profile.reservation()
            self._authorize(amount, permit)
            now = owner.clock()
            budget, margins, policy = ai_weekly.snapshot(account, now, include_unknown=True)
            if policy is None or not policy.approval or owner.weekly != policy:
                raise BudgetExceeded("weekly_mismatch")
            row = account.execute("""SELECT day,week_start FROM ai_calls WHERE id=? AND reserved=?
                                  AND status='reserved' AND charged IS NULL AND policy_version=?""",
                                  (self.job["call_id"], amount, policy.version)).fetchone()
            if not row:
                raise BudgetExceeded("weekly_authorization_required")
            # The amount is already included. Do not require twice the funds.
            week = budget["weekly"]
            if budget["paused"] or budget["halted"] or budget["credential_rejected"] or not week["known"]:
                raise BudgetExceeded(week["reason"] or "weekly_authorization_required")
            if min(margins) < 0 or week["charged"] + week["reserved"] > week["limit"]:
                raise BudgetExceeded("insufficient_budget")
            self._attempt(db, active=True)
            owner._kind_guard(account)
            final = owner.clock()
            if ai_weekly.micros(final) < ai_weekly.micros(now):
                raise BudgetExceeded("clock_rollback")
            if (row["day"] != datetime.fromtimestamp(int(final), timezone.utc).date().isoformat()
                    or row["week_start"] != policy.window(final)[0] or final >= policy.approval.valid_until):
                raise BudgetExceeded("budget_period_changed")
            # The durable permission may be newer than its reservation. A
            # rollback into that gap must block fresh spending after restart.
            ai_weekly.observe(account, final)
            self.jobs._audit(db, self.job["id"], "dispatch_authorized", attempt=attempt)

    def _authorize(self, amount, binding):
        from . import ai_policy
        from .ai_triage import Service
        from .joint_ai_service import Service as Joint
        worker = self.service
        if (type(worker) is not (Joint if self.jobs.queue_kind == "joint" else Service)
                or worker.jobs is not self.jobs):
            raise BudgetExceeded("weekly_authorization_required")
        joint = worker if self.jobs.queue_kind == "joint" else None
        ai_policy.authorize(joint.ssh_service if joint else worker, self.job,
                            amount, binding, joint=joint)

    def reserve(self, call_id, amount, *, _binding=None):
        self._call(call_id)
        if type(amount) is not int or not 0 < amount <= 2**63 - 1:
            raise ValueError("invalid analysis reservation")
        if self.before_reserve is not None:
            self.before_reserve()  # Precompute/check slow evidence outside the write lock.
        with self.jobs.connection(write=True) as db:
            self._attempt(db)
            with self.jobs.accounting(db, write=True) as account:
                # Legacy synthetic callbacks may declare a smaller local cost.
                # Always hold at least the configured maximum for their attempt.
                # This raw reservation cannot issue a network permit.
                if (self.jobs.weekly and self.jobs.weekly.scope == "synthetic"
                        and getattr(self.service, "provider", None) is not None):
                    amount = max(amount, self.service.profile.reservation())
                previous = account.execute("SELECT * FROM ai_calls WHERE id=?", (call_id,)).fetchone()
                if previous:
                    if previous["reserved"] != amount:
                        raise ValueError("reservation changed")
                    if previous["charged"] is not None and previous["status"] == "complete":
                        return json.loads(previous["record"])
                    raise CallUncertain("previous analysis outcome is unresolved")
                self._attempt(db, active=True)
                owner = self.jobs.budget_owner or self.jobs
                local = json.loads(self.job["local_json"])["meta"]
                api = local.get("execution_mode") == "api"
                if self.service is not None:
                    self._authorize(amount, _binding)
                now = owner.clock()
                budget, margins, policy = ai_weekly.snapshot(account, now, include_unknown=True)
                if owner.weekly != policy:
                    raise BudgetExceeded("weekly_mismatch")
                # Legacy offline accounting fixtures have no permission to use
                # an adapter. Every API job and every upgraded owner needs a week.
                require_week = api or policy is not None or _binding is not None
                if not require_week:
                    budget.pop("weekly")
                reasons = ai_weekly.blockers(budget, amount, margins=margins, required=require_week)
                if reasons:
                    raise BudgetExceeded(reasons[0])
                day = datetime.fromtimestamp(int(now), timezone.utc).date().isoformat()
                if policy:
                    if policy.approval and (not api or _binding is None or self.service is None):
                        raise BudgetExceeded("weekly_authorization_required")
                    kind = json.loads(self.job["dossier_json"]).get("kind")
                    channel = ("joint" if self.jobs.queue_kind == "joint" else
                               "traffic" if kind == "traffic_review" else "ssh")
                    self._attempt(db, active=True)
                    # Recheck file identity after potentially slow evidence and
                    # accounting reads. A boundary crossed while holding the
                    # lock needs a fresh decision for the new period.
                    owner._kind_guard(account)
                    final = owner.clock()
                    if ai_weekly.micros(final) < ai_weekly.micros(now):
                        raise BudgetExceeded("clock_rollback")
                    if int(final) // 86400 != int(now) // 86400 or final >= budget["weekly"]["reset_at"]:
                        raise BudgetExceeded("budget_period_changed")
                    if policy.approval and final >= policy.approval.valid_until:
                        raise BudgetExceeded("weekly_approval_expired")
                    account.execute("""INSERT INTO ai_calls
                        (id,day,reserved,status,reserved_at_us,week_start,channel,policy_version)
                        VALUES(?,?,?,'reserved',?,?,?,?)""",
                        (call_id, day, amount, ai_weekly.micros(final), budget["weekly"]["start_at"],
                         channel, policy.version))
                    ai_weekly.observe(account, final)
                else:
                    account.execute("INSERT INTO ai_calls VALUES(?,?,?,NULL,'reserved',NULL,NULL)", (call_id, day, amount))
            self.jobs._audit(db, self.job["id"], "budget_reserved", micro_usd=amount)
        return None

    def complete(self, call_id, charged, record):
        self._call(call_id)
        if type(charged) is not int or not 0 <= charged <= 2**63 - 1 or type(record) is not dict:
            raise ValueError("invalid analysis settlement")
        try:
            encoded = json.dumps(record, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
            encoded.encode()  # Reject invalid text without dropping large paid receipts.
        except (ValueError, TypeError, UnicodeError, RecursionError):
            raise ValueError("invalid analysis settlement") from None
        with self.jobs.connection(write=True) as db:
            self._attempt(db)
            with self.jobs.accounting(db, write=True) as account:
                row = account.execute("SELECT * FROM ai_calls WHERE id=?", (call_id,)).fetchone()
                if row is None:
                    raise ValueError("missing reservation")
                upgraded = "week_start" in row.keys()
                conflict = row["charged"] is not None
                if conflict:
                    if row["charged"] == charged and row["record"] == encoded:
                        return
                    signature = hashlib.sha256(encoded.encode()).hexdigest()
                    if db.execute("""SELECT 1 FROM ai_audit WHERE job_id=? AND event='receipt_conflict'
                                  AND json_extract(details,'$.micro_usd')=?
                                  AND json_extract(details,'$.receipt_sha256')=? LIMIT 1""",
                                  (self.job["id"], charged, signature)).fetchone():
                        raise ValueError("settlement changed")
                    # Keep the first durable receipt and charge. A conflicting
                    # receipt freezes the owner even if the week has since ended.
                    if upgraded:
                        extra = max(0, max(row["reserved"], charged) - row["charged"])
                        account.execute("""UPDATE ai_calls SET status='conflict',error='receipt_conflict',
                                        conflict_extra=max(conflict_extra,?) WHERE id=?""", (extra, call_id))
                else:
                    account.execute("UPDATE ai_calls SET charged=?,status='complete',record=? WHERE id=?",
                                    (charged, encoded, call_id))
                if conflict or charged > row["reserved"]:
                    account.execute("UPDATE ai_meta SET value='1' WHERE name='halted'")
                if upgraded:
                    ai_weekly.observe(account, (self.jobs.budget_owner or self.jobs).clock())
            if conflict:
                self.jobs._audit(db, self.job["id"], "receipt_conflict",
                                 micro_usd=charged, receipt_sha256=signature)
            else:
                self.jobs._audit(db, self.job["id"], "budget_settled", micro_usd=charged)
        if conflict:
            raise ValueError("settlement changed")

    def fail(self, call_id, code):
        self._call(call_id)
        if not isinstance(code, str) or re.fullmatch(r"[a-z][a-z0-9_]{0,63}", code) is None:
            raise ValueError("invalid analysis failure")
        with self.jobs.connection(write=True) as db:
            self._attempt(db)
            with self.jobs.accounting(db, write=True) as account:
                row = account.execute("SELECT * FROM ai_calls WHERE id=?", (call_id,)).fetchone()
                if row is None:
                    raise ValueError("missing reservation")
                if row["charged"] is not None:
                    return
                if row["status"] == "uncertain":
                    if row["error"] != code:
                        raise ValueError("failure changed")
                    return
                account.execute("UPDATE ai_calls SET status='uncertain',error=? WHERE id=?", (code, call_id))
                if "week_start" in row.keys():
                    ai_weekly.observe(account, (self.jobs.budget_owner or self.jobs).clock())
            self.jobs._audit(db, self.job["id"], "call_uncertain", code=code)
