"""Persistent model lists with a daily worker independent of paid analysis."""
from __future__ import annotations

import sqlite3
import threading
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from ..agents.triage_api import read_key
from . import ai_connections, ai_policy, model_discovery as discovery, provider_catalog

DAY = 24 * 3600
RETRY = 3600
AUTO = "model_auto_update"
PREFIX = "model_catalog:"


class RefreshBusy(Exception):
    pass


class RefreshLimit(Exception):
    pass


class Snapshot(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)
    models: tuple[str, ...] = Field(default=(), max_length=discovery.MAX_MODELS)
    source: Literal["builtin", "official", "account"] = "builtin"
    updated_at: int | None = Field(default=None, ge=0)
    attempted: int = Field(default=0, ge=0)
    error: Literal["unavailable", "permission", "invalid", "rate_limit"] | None = None

    def public(self, now):
        return dict(source=self.source, updated_at=self.updated_at, error=self.error,
                    stale=bool(self.error or self.updated_at is None or now - self.updated_at >= DAY))

    def due(self, now):
        delay = RETRY if self.error in ("unavailable", "invalid") else DAY
        return not self.attempted or now < self.attempted or now - self.attempted >= delay


class ModelUpdates:
    def __init__(self, service):
        self.service = service
        self.enabled = True
        self.wake = threading.Event()
        self.thread = None
        self.clock = service.jobs.clock
        self.locks = {pid: threading.Lock() for pid in ai_connections.KEY_FIELDS}
        self.generation = dict.fromkeys(self.locks, 0)
        self.snapshots = dict.fromkeys(self.locks, Snapshot())
        self.manual_at = {}
        with service.jobs.connection() as db:
            row = db.execute("SELECT value FROM ai_meta WHERE name=?", (AUTO,)).fetchone()
            self.enabled = not row or row[0] == "1"
            for pid in self.locks:
                row = db.execute("SELECT value FROM ai_meta WHERE name=?", (PREFIX + pid,)).fetchone()
                if row:
                    try:
                        self.snapshots[pid] = Snapshot.model_validate_json(row[0])
                    except ValueError:
                        # A broken cache must never prevent the console starting.
                        self.snapshots[pid] = Snapshot(error="invalid")

    def choices(self, pid, presets):
        snap = self.snapshots[pid]
        known = {m["model"]: m for m in presets}
        visible = []
        for name in dict.fromkeys(snap.models):
            if not provider_catalog.discoverable(pid, name):
                continue
            if name in known:
                visible.append(known.pop(name))
            else:
                visible.append(provider_catalog.discovered_model(pid, name))
        info = dict(snap.public(self.clock()), listed_count=len(visible))
        if visible:
            # Retain provenance without letting it split versions into separate lists.
            group = "账号列表" if snap.source == "account" else "官方目录"
            visible = [dict(m, group=group if not m["estimated"] else group + " · 估算价格") for m in visible]
            visible += [dict(m, group="其他预设") for m in known.values()]
        return sorted(visible or presets, key=provider_catalog.model_order), info

    def set_auto(self, enabled, actor):
        with self.service.profile_gate.lock:
            with self.service.jobs.connection(write=True) as db:
                db.execute("INSERT OR REPLACE INTO ai_meta VALUES(?,?)", (AUTO, "1" if enabled else "0"))
                self.service.jobs._audit(db, "settings", "model_auto_update", actor=actor, enabled=enabled)
            self.enabled = enabled
        self.wake.set()

    def forget(self, db, provider):
        # Part of the same transaction as key rotation. Account-specific IDs
        # must not be offered as verified choices for a different credential.
        db.execute("DELETE FROM ai_meta WHERE name=?", (PREFIX + provider,))

    def rotated(self, provider):
        self.generation[provider] += 1
        self.snapshots[provider] = Snapshot()
        self.manual_at.pop(provider, None)
        self.wake.set()

    def _fetch(self, provider, previous, key):
        error = None
        try:
            names = discovery.fetch(provider, key)
            source = "account" if key else "official"
        except discovery.DiscoveryError as exc:
            error = str(exc)
            if not key or previous.source == "account" or error != "permission":
                return previous.model_copy(update={"attempted": int(self.clock()), "error": error})
            # Some otherwise usable keys lack the list permission. A distinct
            # unauthenticated client is used for the official public catalog.
            try:
                names = discovery.fetch(provider)
            except discovery.DiscoveryError:
                return previous.model_copy(update={"attempted": int(self.clock()), "error": error})
            source = "official"
        now = int(self.clock())
        return Snapshot(models=tuple(names), source=source, updated_at=now, attempted=now, error=error)

    def refresh(self, provider, *, automatic=False):
        ai_connections.provider_info(provider)
        lock = self.locks[provider]
        if not lock.acquire(blocking=False):
            raise RefreshBusy
        try:
            with self.service.profile_gate.lock:
                previous = self.snapshots[provider]
                now = self.clock()
                if automatic and (not self.enabled or not previous.due(now)):
                    return
                if not automatic:
                    if 0 <= now - self.manual_at.get(provider, -60) < 10:
                        raise RefreshLimit
                    self.manual_at[provider] = now
                version = self.generation[provider]
                key = None
                if (provider in discovery.ACCOUNT_LISTS and provider in self.service.configured_keys
                        and provider not in self.service.rejected_providers):
                    key = read_key(ai_policy.managed_path(self.service), ai_connections.KEY_FIELDS[provider])
            # Holding the profile gate here would delay alert handling and key rotation.
            snapshot = self._fetch(provider, previous, key)
            with self.service.profile_gate.lock:
                if self.generation[provider] != version:
                    raise RefreshBusy
                if automatic and not self.enabled:
                    return
                with self.service.jobs.connection(write=True) as db:
                    db.execute("INSERT OR REPLACE INTO ai_meta VALUES(?,?)",
                               (PREFIX + provider, snapshot.model_dump_json()))
                self.snapshots[provider] = snapshot
        finally:
            lock.release()

    def run_due(self):
        for provider in self.locks:
            if not self.enabled or self.service.stop.is_set():
                return
            if self.snapshots[provider].due(self.clock()):
                try:
                    self.refresh(provider, automatic=True)
                except (RefreshBusy, ValueError, OSError, sqlite3.Error):
                    continue

    def start(self):
        def work():
            while not self.service.stop.is_set():
                self.wake.clear()
                self.run_due()
                if not self.service.stop.is_set():
                    self.wake.wait(60)
        self.thread = threading.Thread(target=work, name="model-catalog", daemon=True)
        self.thread.start()

    def close(self):
        self.wake.set()
        if self.thread:
            self.thread.join(timeout=8)
