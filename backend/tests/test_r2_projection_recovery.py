"""Offline interruption, migration, version rollover and concurrent publication."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from threading import Event

import pytest

from app.investigation import network as nx
from app.investigation import network_projection as index
from app.investigation import network_refresh as builder
from app.telemetry import network_search as ns
from app.telemetry.network_classify import CLASSIFIER_VERSION
from app.telemetry.network_store import NetworkStore
from test_network_search import DAY, NOW, PEER, START, event, ingest, profile
from test_r2_projection import append, lookup


@pytest.fixture
def seed(tmp_path):
    store = NetworkStore(tmp_path / "net")
    cursor = ingest(store, [event(n, at=START) for n in (1, 2, 3)])
    path = tmp_path / "index"
    nx.build(store, path)
    return store, path, cursor


def _run(store, path, *args):
    response = subprocess.run(
        [
            sys.executable,
            "scripts/build_soc_projection.py",
            "--source-copy",
            str(store.path),
            "--output",
            str(path),
            *args,
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert str(path.parent) not in response.stdout + response.stderr
    return response.returncode, json.loads(response.stdout)


def test_cli_pauses_and_resumes_fixed_high_water_across_processes(seed, monkeypatch):
    store, path, cursor = seed
    position = lookup(store, path, profile(), limit=1)["position"]
    before = append(store, profile(), 200, 100, 259, cursor)
    original = path.read_bytes(), nx._marker(path).read_bytes()
    code, first = _run(store, path, "--refresh", "--max-batches", "1")
    assert code == 0 and not first["ready"]
    assert first["count"] == 259 and first["target_remaining"] == 3
    assert first["kind"] == "incremental" and first["added"] == 256
    assert first["sources"] == [
        dict(
            source="synthetic-a",
            high=259,
            retained=259,
            first_received_us=NOW,
            backlog=3,
            backlog_at_least=False,
        )
    ]
    assert original == (path.read_bytes(), nx._marker(path).read_bytes())
    assert index.stage(path).stat().st_mode & 0o777 == 0o600
    assert lookup(store, path, profile(), limit=1, position=position)["items"]
    ingest(store, [event(1000, at=START)], before=before, number=555)
    code, done = _run(store, path, "--refresh", "--max-batches", "1")
    assert code == 0 and done["ready"] and done["resumed"]
    assert done["generation"] == first["generation"]
    assert done["added"] == 3 and done["sources"][0]["backlog"] == 1
    assert not index.stage(path).exists()
    with pytest.raises(nx.Expired):
        lookup(store, path, profile(), limit=1, position=position)
    assert (
        lookup(store, path, profile())["items"]
        == lookup(store, None, profile())["items"]
    )
    calls, original_event = [], ns._event

    def count(row, *args):
        calls.append(row["seq"])
        return original_event(row, *args)

    monkeypatch.setattr(ns, "_event", count)
    repaired = nx.refresh(store, path)
    assert calls == [263] and repaired["added"] == 1
    repeat = nx.refresh(store, path)
    assert repeat["kind"] == "unchanged" and repeat["added"] == 0
    assert repeat["generation"] == repaired["generation"] and calls == [263]


@pytest.mark.parametrize("after", [False, True])
def test_interrupted_publish_always_has_one_coherent_generation(
    seed, monkeypatch, after
):
    store, path, cursor = seed
    old = lookup(store, path, profile(), limit=1)
    ingest(store, [event(4, at=START)], before=cursor, number=2)
    replace = os.replace
    hit = Event()

    def interrupt(src, dst):
        if src == index.stage(path) and dst == path:
            hit.set()
            if after:
                replace(src, dst)
            raise InterruptedError()
        return replace(src, dst)

    with monkeypatch.context() as m:
        m.setattr(os, "replace", interrupt)
        # The bounded source snapshot maps OS errors to its safe error.
        with pytest.raises(ns.NetworkSearchUnavailable):
            nx.refresh(store, path)
    assert hit.is_set()
    page = lookup(store, path, profile())
    assert len(page["items"]) == 4
    assert page["projection"]["backlog"] == (0 if after else 1)
    assert (
        old["projection"]["generation"] != page["projection"]["generation"]
    ) is after
    status = nx.refresh(store, path)
    assert status["ready"] and not index.stage(path).exists()
    assert "pending" not in json.loads(index.marker(path).read_text())
    with pytest.raises(nx.Expired):
        lookup(store, path, profile(), limit=1, position=old["position"])


def test_rollback_uncommitted_batch_and_resume_without_double_count(seed, monkeypatch):
    store, path, cursor = seed
    ingest(store, [event(4, at=START)], before=cursor, number=2)
    original = builder._save

    def crash(db, state):
        if state["count"] == 4:
            raise InterruptedError()
        original(db, state)

    with monkeypatch.context() as m:
        m.setattr(builder, "_save", crash)
        with pytest.raises(InterruptedError):
            nx.refresh(store, path)
    with closing(index.read_db(index.stage(path))) as db:
        assert db.execute("SELECT count(*) FROM observations").fetchone()[0] == 3
    assert lookup(store, path, profile())["projection"]["backlog"] == 1
    outcome = nx.refresh(store, path)
    assert outcome["resumed"] and outcome["count"] == 4 and outcome["added"] == 1


def test_concurrent_reader_is_not_blocked_and_other_publisher_cannot_win(
    seed, monkeypatch
):
    store, path, cursor = seed
    ingest(store, [event(4, at=START)], before=cursor, number=2)
    started, release = Event(), Event()
    original = builder._verify

    def hold(db, state):
        started.set()
        assert release.wait(10)
        original(db, state)

    monkeypatch.setattr(builder, "_verify", hold)
    with ThreadPoolExecutor(1) as pool:
        future = pool.submit(nx.refresh, store, path)
        try:
            assert started.wait(10)
            page = lookup(store, path, profile())
            assert len(page["items"]) == 4 and page["projection"]["backlog"] == 1
            with pytest.raises(BlockingIOError):
                nx.refresh(store, path)
        finally:
            release.set()
        assert future.result(timeout=10)["added"] == 1
    assert lookup(store, path, profile())["projection"]["backlog"] == 0


def test_source_replacement_same_high_and_stale_checkpoint_force_rebuild(seed):
    store, path, cursor = seed
    append(store, profile(), 500, 20, 257, cursor)
    staged = nx.refresh(store, path, max_batches=1)
    assert not staged["ready"]
    replacement = NetworkStore(path.with_name("other"))
    ingest(replacement, [event(n, at=START) for n in (90, 91, 92)])
    os.replace(replacement.path, store.path)
    with pytest.raises(nx.Expired) as exc:
        lookup(store, path, profile())
    assert exc.value.projection["reason"] == "source_changed"
    fresh = nx.refresh(store, path)
    assert fresh["kind"] == "rebuild" and fresh["reason"] == "source_changed"
    assert fresh["count"] == 3 and not fresh["resumed"]
    assert (
        lookup(store, path, profile())["items"]
        == lookup(store, None, profile())["items"]
    )


def test_expiry_inside_paused_stage_restarts_cleanly(seed):
    store, path, cursor = seed
    before = append(store, profile(), 500, 20, 257, cursor)
    stage = nx.refresh(store, path, max_batches=1)
    assert not stage["ready"]
    ingest(store, [], before=before, number=2, received=NOW + 14 * DAY + 1)
    fresh = nx.refresh(store, path)
    assert fresh["kind"] == "rebuild" and fresh["count"] == 0
    assert fresh["high"] == 260 and not fresh["resumed"]
    assert fresh["sources"][0]["retained"] == 0
    assert lookup(store, path, profile())["history_expired"]


def test_legacy_seal_stays_readable_until_explicit_offline_upgrade(tmp_path):
    store = NetworkStore(tmp_path / "net")
    row = event(1, at=START)
    ingest(store, [row])
    path = tmp_path / "legacy"
    path.touch(mode=0o600)
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            CREATE TABLE observations (
              source TEXT NOT NULL, peer TEXT NOT NULL, stamp INTEGER NOT NULL,
              seq INTEGER NOT NULL, transport TEXT NOT NULL, event TEXT NOT NULL,
              PRIMARY KEY(source,peer,stamp,seq)
            ) WITHOUT ROWID;
            CREATE INDEX by_transport ON observations(source,peer,transport,stamp,seq);
        """)
        with db:
            db.execute(
                "INSERT INTO observations VALUES(?,?,?,?,?,?)",
                ("synthetic-a", PEER, START, 1, "TCP", row["event"]["event_id"]),
            )
    marker = index.marker(path)
    marker.touch(mode=0o600)
    event_id = row["event"]["event_id"]
    marker.write_bytes(
        ns._json(
            dict(
                format=1,
                classifier=CLASSIFIER_VERSION,
                file=index.identity(path),
                source=index.identity(store.path)[:2],
                first=[1, event_id, NOW],
                last=[1, event_id],
                high=1,
                count=1,
            )
        )
    )
    prior = lookup(store, path, profile())
    assert len(prior["items"]) == 1
    updated = nx.refresh(store, path)
    assert updated["format"] == 2 and updated["kind"] == "rebuild"
    assert updated["reason"] == "version_changed"
    assert lookup(store, path, profile())["items"] == prior["items"]


@pytest.mark.parametrize("key,value", [("format", 99), ("classifier", "retired")])
def test_incompatible_generation_requires_rebuild(seed, key, value):
    store, path, _ = seed
    marker = index.marker(path)
    obj = json.loads(marker.read_bytes())
    obj[key] = value
    marker.write_bytes(ns._json(obj))
    with pytest.raises(nx.Expired) as exc:
        lookup(store, path, profile())
    assert exc.value.projection["reason"] == "version_changed"
    assert nx.refresh(store, path)["reason"] == "version_changed"
    assert len(lookup(store, path, profile())["items"]) == 3


def test_stage_corruption_cannot_replace_active_generation(seed):
    store, path, cursor = seed
    append(store, profile(), 500, 20, 257, cursor)
    active = path.read_bytes(), index.marker(path).read_bytes()
    assert not nx.refresh(store, path, max_batches=1)["ready"]
    with closing(sqlite3.connect(index.stage(path))) as db, db:
        db.execute("UPDATE observations SET transport='UDP' WHERE seq=1")
    with pytest.raises(ValueError, match="inconsistent_projection"):
        nx.refresh(store, path)
    assert active == (path.read_bytes(), index.marker(path).read_bytes())


@pytest.mark.parametrize("suffix", ["", ".seal", ".building", "-wal"])
def test_private_paths_refuse_aliases_and_foreign_files(seed, suffix):
    store, path, _ = seed
    original = Path(store.path).read_bytes()
    target = path.with_name("unexpected")
    Path(str(target) + suffix).symlink_to(store.path)
    code, response = _run(store, target, "--refresh")
    assert code == 2 and response["code"] == "index_build_unavailable"
    assert original == Path(store.path).read_bytes()
    assert Path(str(target) + suffix).is_symlink()


def test_limits_apply_before_and_during_refresh(seed):
    store, path, cursor = seed
    append(store, profile(), 200, 10, 300, cursor)
    original = path.read_bytes()
    with pytest.raises(ValueError):
        nx.refresh(store, path, max_rows=302)
    with pytest.raises(ValueError):
        nx.refresh(store, path, max_batches=0)
    with pytest.raises((ValueError, sqlite3.Error)):
        nx.refresh(store, path, max_bytes=65536)
    assert original == path.read_bytes()
    assert nx.refresh(store, path)["count"] == 303


@pytest.mark.parametrize("paging", [True, False])
def test_rename_between_seal_and_open_retries_within_one_budget(
    seed, monkeypatch, paging
):
    store, path, cursor = seed
    old = lookup(store, path, profile(), limit=1)
    ingest(store, [event(4, at=START)], before=cursor, number=2)
    original = index.load
    attempts, budgets = [], []
    read = nx._read

    def switch(*args):
        manifest = original(*args)
        attempts.append(manifest[1])
        if len(attempts) == 1:
            nx.refresh(store, path)
        return manifest

    def observe(*args):
        budgets.append(args[-1])
        return read(*args)

    monkeypatch.setattr(index, "load", switch)
    monkeypatch.setattr(nx, "_read", observe)
    if paging:
        with pytest.raises(nx.Expired) as error:
            lookup(store, path, profile(), limit=1, position=old["position"])
        assert error.value.projection["action"] == "restart"
    else:
        result = lookup(store, path, profile())
        assert len(result["items"]) == 4 and result["projection"]["backlog"] == 0
    assert len(attempts) == len(set(attempts)) == 2
    assert len(budgets) == 2 and budgets[0] is budgets[1]


def test_seal_cannot_authorize_overwriting_an_unrelated_sqlite_database(seed):
    store, projection, _ = seed
    path = projection.with_name("foreign")
    path.touch(mode=0o600)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("CREATE TABLE unrelated(id INTEGER PRIMARY KEY)")
    marker = index.marker(path)
    marker.touch(mode=0o600)
    marker.write_bytes(ns._json(dict(file=index.identity(path), format=99)))
    before = path.read_bytes()
    with pytest.raises(ValueError, match="unrecognized_index"):
        nx.refresh(store, path)
    assert path.read_bytes() == before


def test_initial_resumable_build_and_immutable_pending_source(tmp_path):
    store = NetworkStore(tmp_path / "net")
    path = tmp_path / "index"
    before = append(store, profile(), 100, 10, 257)
    pause = nx.refresh(store, path, max_batches=1)
    assert pause["kind"] == "initial" and not pause["ready"]
    assert not path.exists() and not index.marker(path).exists()
    with pytest.raises(ns.NetworkSearchUnavailable):
        lookup(store, path, profile())
    ingest(store, [event(500, at=START)], number=1000, before=before)
    assert not nx.refresh(store, path)["caught_up"]
    assert (
        lookup(store, path, profile())["items"]
        == lookup(store, None, profile())["items"]
    )
    assert nx.refresh(store, path)["caught_up"]


def test_snapshot_binding_and_source_seal_tampering_are_fail_closed(seed):
    store, path, cursor = seed
    ingest(store, [event(4, at=START)], number=2, before=cursor)
    marker = index.marker(path)
    obj = json.loads(marker.read_bytes())
    obj["high"] = 4
    marker.write_bytes(ns._json(obj))
    with pytest.raises(nx.Expired):
        lookup(store, path, profile())
    with pytest.raises(nx.Expired):
        nx.refresh(store, path)


def test_empty_source_initial_generation_accepts_first_tail_after_restart(tmp_path):
    store = NetworkStore(tmp_path / "empty")
    path = tmp_path / "projection"
    first = nx.build(store, path)
    assert first["ready"] and first["caught_up"] and first["count"] == 0
    assert first["high"] == 0 and not first["sources"]
    assert lookup(store, path, profile())["items"] == []
    store = NetworkStore(store.path)
    ingest(store, [event(1), event(2)])
    page = lookup(store, path, profile())
    assert page["projection"]["backlog"] == len(page["items"]) == 2
    complete = nx.refresh(store, path)
    assert complete["kind"] == "incremental" and complete["added"] == 2
    assert lookup(store, path, profile())["items"] == page["items"]


def test_never_publish_if_stage_input_disappears_during_validation(seed, monkeypatch):
    store, path, cursor = seed
    before = ingest(store, [event(4)], before=cursor, number=2)
    previous = path.read_bytes(), index.marker(path).read_bytes()
    original = builder._verify

    def purge(db, state):
        original(db, state)
        ingest(store, [], number=3, before=before, received=NOW + 14 * DAY + 1)

    with monkeypatch.context() as patch:
        patch.setattr(builder, "_verify", purge)
        with pytest.raises(nx.Expired):
            nx.refresh(store, path)
    assert (path.read_bytes(), index.marker(path).read_bytes()) == previous
    assert nx.refresh(store, path)["kind"] == "rebuild"
    assert lookup(store, path, profile())["history_expired"]
