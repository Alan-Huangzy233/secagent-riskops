"""Offline window integrity, including legacy v2 receipts and writer changes."""
from datetime import datetime, timezone
import json
import time

import pytest

from app.telemetry import network_coverage, traffic_map, traffic_review
from app.telemetry.network_store import NetworkStore
from test_manual_ai_triage import world as world
from test_network_detection import profile
from test_network_store import batch
from test_traffic_map import ssh, state as state
from test_traffic_review import aliases

MINUTE = 60_000_000


def poll(state, i, stamp, *, gap=False, received=None):
    source = profile()
    body = batch(i, entries=[], source_profile=source, collected=stamp,
                 reports=["journal_cursor_unavailable"] if gap else [], caught_up=not gap)
    return state.network_store.ingest(body, source, now_us=stamp if received is None else received)


def view(state, end, **filters):
    projection = traffic_map.build_map(state, now_us=end, geography=False, **filters)
    return projection, traffic_review.build_summary(projection, aliases)


@pytest.mark.parametrize("offset,expected", [(-1, False), (0, True), (1, True)])
def test_more_than_sixteen_polls_and_exact_left_boundary(state, offset, expected):
    end = time.time_ns() // 1000
    ssh(state, end, ["192.0.2.17"])
    poll(state, 0, end - 60 * MINUTE + offset, gap=True)
    for i in range(1, 20):
        poll(state, i, end - (19 - i) * 1_000_000)
        if i in (15, 16, 17, 19):
            data, case = view(state, end, minutes=60)
            assert data["sources"][0]["network"]["status"] == "current"
            assert data["sources"][0]["network"]["recent_gap"] is expected
            assert (case["evidence_status"] == "partial") is expected
            assert view(state, end, minutes=15)[1]["evidence_status"] == "complete"
    assert view(state, end, protocol="SSH")[1]["evidence_status"] == "complete"


def test_late_and_future_gap_are_bounded_and_isolated(state):
    end = time.time_ns() // 1000
    ssh(state, end, ["192.0.2.17"])
    poll(state, 1, end + 1, gap=True)
    poll(state, 2, end + 2)
    assert view(state, end)[1]["evidence_status"] == "complete"
    assert view(state, end + 1)[1]["evidence_status"] == "partial"
    poll(state, 3, end, gap=True, received=end + MINUTE)
    poll(state, 4, end + MINUTE)
    assert view(state, end)[1]["evidence_status"] == "partial"
    state.config.joint_cases = None
    assert view(state, end, source_id="auth-a")[1]["evidence_status"] == "complete"
    assert "coverage_gap" in view(state, end, source_id="sensor-a")[0]["warnings"]


def test_sparse_index_does_not_read_thousands_of_clean_acks_and_legacy_catchup(state):
    end = time.time_ns() // 1000
    ssh(state, end, ["192.0.2.17"])
    receipt = poll(state, 0, end)
    store = state.network_store
    # Identical synthetic heartbeat shape, one transaction for a long poll history.
    with store.write_connection() as db:
        for n in range(1, 5001):
            receipt["batch_id"] = f"heartbeat-{n}"
            db.execute("INSERT INTO network_batches(source_id,batch_id,payload_hash,received_at_us,response_json) "
                       "VALUES(?,?,?,?,?)", (receipt["source_id"], receipt["batch_id"], receipt["payload_hash"],
                                              end, json.dumps(receipt)))
            network_coverage.append(db, receipt)
    assert view(state, end)[1]["evidence_status"] == "complete"
    with store.write_connection() as db:
        db.execute("DELETE FROM network_meta WHERE key LIKE 'coverage.v1:%'")  # old schema-compatible writer
    poll(state, 6000, end)
    data, case = view(state, end)
    assert data["sources"][0]["network"]["coverage"] == "unknown"
    assert case["evidence_status"] == "partial"
    assert not network_coverage.backfill(store, profile().source_id, limit=250)
    store = state.network_store = NetworkStore(store.path)
    for _ in range(12):
        if network_coverage.backfill(store, profile().source_id, limit=500):
            break
    else:
        pytest.fail("bounded backfill did not finish")
    assert view(state, end)[1]["evidence_status"] == "complete"
    poll(state, 6001, end - 1, gap=True)
    poll(state, 6002, end)
    assert view(state, end)[1]["evidence_status"] == "partial"


def test_ssh_gaps_use_both_ends_and_survive_newer_delays(state):
    end = time.time_ns() // 1000
    ssh(state, end, ["192.0.2.17"])
    poll(state, 0, end)

    def stamp(at):
        return datetime.fromtimestamp(at / 1e6, timezone.utc).isoformat()

    with state.store._connection(write=True) as db:
        for i in range(100):
            db.execute("INSERT INTO collection_issues(source_id,kind,category,started_at,ended_at,detail,"
                       "opened_at,updated_at) VALUES('auth-a','test',?,?,?,'',?,?)",
                       ("gap" if i == 0 else "delay", stamp(end - 30 * MINUTE),
                        stamp(end - 20 * MINUTE), stamp(end), stamp(end)))
    assert view(state, end, minutes=60)[1]["evidence_status"] == "partial"
    assert view(state, end, minutes=15)[1]["evidence_status"] == "complete"
    assert "coverage_gap" not in view(state, end, protocol="TCP")[0]["warnings"]
    assert "coverage_gap" not in view(state, end - 31 * MINUTE)[0]["warnings"]


def test_maintenance_page_does_not_create_or_upgrade_a_wrong_store(state, tmp_path, capsys):
    import runpy
    from pathlib import Path

    main = runpy.run_path(str(Path(__file__).resolve().parents[2] / "scripts/rebuild_network_coverage.py"))["main"]
    now = time.time_ns() // 1000
    store = state.network_store
    args = ["--source", profile().source_id, "--max-storage-bytes", str(store.max_storage_bytes), "--limit", "1"]
    missing = tmp_path / "missing.db"
    assert main([*args, "--database", str(missing)]) == 1 and not missing.exists()
    assert main([*args, "--database", str(state.store.path)]) == 1
    for n in range(3):
        poll(state, n, now - n, gap=n == 0)
    with store.write_connection() as db:
        db.execute("UPDATE network_meta SET value='{' WHERE key LIKE 'coverage.v1:%:position'")
    poll(state, 5, now)
    for _ in range(3):
        assert main([*args, "--database", store.path]) == 0
    assert capsys.readouterr().out.splitlines() == [
        "coverage_rebuild_failed", "coverage_rebuild_failed", "pending", "pending", "complete"]
    with store.connection() as db:
        assert network_coverage.window_gap(db, profile().source_id, now, now)
        assert db.execute("SELECT count(*) FROM network_batches").fetchone()[0] == 4


@pytest.mark.parametrize("gap_minutes,late", [(20, False), (10, False), (20, True)])
def test_real_busy_hour_shortens_then_revalidates_the_same_end(state, world, gap_minutes, late):
    from threading import BoundedSemaphore
    from app.telemetry import ai_monitor, ai_policy
    from test_ai_monitor import KEY, model

    end = int(world.tick.value * 1e6)
    state.traffic_gate = BoundedSemaphore(1)
    stamp = datetime.fromtimestamp((end - 30 * MINUTE) / 1e6, timezone.utc).isoformat()
    for n in range(9):
        records = [dict(event_id=f"daemon-{n}-{i}", timestamp=stamp, message="synthetic service")
                   for i in range(480)]
        state.store.ingest("auth-a", "fixture.invalid", f"page-{n}", records)
    ssh(state, end, ["192.0.2.17"])
    poll(state, 1, end - gap_minutes * MINUTE, gap=True)
    for n in range(2, 23):
        poll(state, n, end - (22 - n))
    called = []

    def handle(case, job, ledger):
        called.append(case["minutes"])
        return service._offline_call(case, job["request_sha"])

    service = model(world, handler=handle)
    service.map_state = state
    ai_policy.replace_key(service, KEY, "operator")
    world.store.set_triage([world.iid], "resolved", actor="operator")
    assert "sample_limit" in ai_monitor.traffic_bundle(service)["case"]["warnings"]
    ai_monitor.scheduled(service)
    rows = ai_monitor.recent(service)
    if gap_minutes <= 15:
        assert not rows and not service.run_once()
    else:
        row, = rows
        job = service.jobs.get(row["id"])
        assert job["local"]["meta"]["scope"]["end_us"] == end
        assert job["case"]["minutes"] == 15 and job["case"]["evidence_status"] == "complete"
        if late:
            state.store.ingest("auth-a", "fixture.invalid", "late", [dict(
                event_id="late", identifier="sshd", timestamp=datetime.fromtimestamp(
                    end / 1e6 - 120, timezone.utc).isoformat(),
                message="Accepted publickey for fixture from 192.0.2.7 port 40000 ssh2")])
        assert service.run_once()
        assert service.jobs.get(row["id"])["state"] == ("stale" if late else "review")
    assert called == ([15] if gap_minutes > 15 and not late else [])
    assert service.jobs.budget()["reserved_usd"] == 0
