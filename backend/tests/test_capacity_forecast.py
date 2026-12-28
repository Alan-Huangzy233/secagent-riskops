"""Pure forecast, durable samples, worker and shipped UI on authored inputs."""
import json

import pytest

from app.telemetry import capacity, network_store
from app.telemetry.dashboard import DASHBOARD_HTML
from app.telemetry.network_store import NetworkStore, NetworkStoreError
from app.telemetry.network_worker import NetworkWorker
from app.telemetry.store import TelemetryStore
from test_dashboard_control import run_dashboard
from test_network_dashboard import FIXTURE
from test_network_store import profile, batch, NOW, DAY


def usage(i=0, *, quiet=False):
    return {"counts": {"events": 0 if quiet else 10*i, "receipts": 0 if quiet else 15*i, "batches": i},
            "empty_heartbeat_batches": i if quiet else 0,
            "limits": {"events": 2000, "receipts": 1500, "batches": 1000, "storage_bytes": 99999999},
            "storage_bytes": 1000+50*i, "database_bytes": 1000+50*i, "wal_bytes": 0,
            "page_count": 10, "page_limit": 500, "disk_free_bytes": 100_000_000}


def history(**kwargs):
    return [capacity.point(usage(i, **kwargs), i*900) for i in range(5)]


def test_rates_bottleneck_per_day_disk_free_and_partial_unknowns():
    view = capacity.forecast(usage(4), history(), 3600)
    assert view["earliest"] == "receipts" and view["days"] == 1
    assert view["metrics"]["receipts"]["per_day"] == 1440
    assert view["metrics"]["wal_bytes"]["state"] == "flat"
    assert view["sampled_at"] == 3600 and view["sample_count"] == 5
    points = history()
    for i, p in enumerate(points):
        p["disk_free_bytes"] = 5000 - i * 1000
    view = capacity.forecast(dict(usage(4), disk_free_bytes=1000), points, 3600)
    assert view["earliest"] == "disk_free_bytes" and view["days"] == .01
    assert view["metrics"]["disk_free_bytes"]["per_day"] == -96000
    view = capacity.forecast(dict(usage(4), disk_free_bytes=None), points, 3600)
    assert view["metrics"]["disk_free_bytes"]["state"] == "missing"
    assert "disk_free_bytes" in view["unestimated"]


def test_continuous_quiet_polling_exhausts_batch_storage():
    view = capacity.forecast(usage(4, quiet=True), history(quiet=True), 3600)
    assert view["earliest"] == "batches" and view["days"] == 10.375
    assert view["metrics"]["empty_heartbeats"]["per_day"] == 96
    assert view["metrics"]["receipts"]["days"] is None


def test_forecast_does_not_extrapolate_spike_jump_stale_or_short_history():
    rows = history()
    for subset, now, reason in [(rows[:3], 1800, "insufficient"), (rows, 5410, "stale"), (rows, 3599, "stale")]:
        result = capacity.forecast(usage(4), subset, now)
        assert (result["state"], result["days"]) == (reason, None)
    rows[-1]["receipts"] = 400
    data = usage(4)
    data["counts"]["receipts"] = 400
    for samples in [history(), rows]:
        for limit, state in ((700, "unstable"), (1500, "estimated")):
            data["limits"]["receipts"] = limit
            view = capacity.forecast(data, samples, 3601)
            assert view["state"] == state and view["earliest"] != "receipts"
            assert view["metrics"]["receipts"]["state"] == "unstable"
        assert view["earliest"] == "events"
    empty = [capacity.point(usage(), i * 900) for i in range(5)]
    assert capacity.forecast(usage(), empty, 3600)["state"] == "no_stable_growth"


def test_arrivals_and_cleanup_in_balance_have_no_end_date():
    points = [capacity.point(dict(usage(10 + i % 2), storage_bytes=1, database_bytes=1), i * 900) for i in range(97)]
    view = capacity.forecast(dict(usage(10), storage_bytes=1, database_bytes=1), points, 96 * 900)
    assert view["state"] == "no_stable_growth" and view["days"] is None and view["sample_count"] == 97
    assert view["metrics"]["receipts"]["state"] == view["metrics"]["batches"]["state"] == "unstable"


@pytest.mark.parametrize("name", ["events", "receipts", "batches"])
def test_any_unstable_count_above_half_of_its_limit_withholds_the_date(name):
    points, data = history(), usage(4)
    points[2][name] += 25
    for limit, state in ((2 * data["counts"][name] - 1, "unstable"), (2 * data["counts"][name], "estimated")):
        data["limits"][name] = limit
        assert capacity.forecast(data, points, 3600)["state"] == state


def test_a_long_cleanup_is_a_rate_like_any_other(tmp_path):
    console = TelemetryStore(tmp_path / "console.sqlite")
    for i in range(5):
        capacity.sample(console, usage(50 - i), i * 900)
    view = capacity.overview(console, usage(46), 3600)
    assert view["state"] == "no_stable_growth" and view["days"] is None and view["sample_count"] == 5
    assert view["metrics"]["receipts"] == {"per_day": -1440, "state": "stable", "days": None}
    assert "计数重置" not in DASHBOARD_HTML


def test_samples_of_the_previous_release_are_read_and_continued(tmp_path):
    console = TelemetryStore(tmp_path / "console.sqlite")
    points = history()
    points[0]["reset"] = True   # That release marked the first sample after a fall.
    with console._connection(write=True) as db:
        db.execute("INSERT INTO maintenance(name,value) VALUES(?,?)", (capacity.KEY, json.dumps(points)))
    assert capacity.overview(console, usage(4), 3600) == capacity.forecast(usage(4), history(), 3600)
    capacity.sample(console, usage(5), 4500)
    view = capacity.overview(console, usage(5), 4500)
    assert (view["state"], view["earliest"], view["sample_count"]) == ("estimated", "receipts", 6)


def test_exhaustion_is_observed_even_without_history():
    view = capacity.forecast(dict(usage(), disk_free_bytes=0), [], 1)
    assert view["state"] == "exhausted" and view["days"] == 0
    assert view["earliest"] == "disk_free_bytes"


def test_ring_survives_restart_without_duplicate_samples_and_resets(tmp_path):
    console = TelemetryStore(tmp_path / "console.sqlite")
    for i in range(100):
        capacity.sample(console, usage(i, quiet=True), 900*i)
        capacity.sample(console, usage(i, quiet=True), 900*i+1)
    restarted = TelemetryStore(console.path)
    view = capacity.overview(restarted, usage(99, quiet=True), 900 * 99)
    assert view["sample_count"] == capacity.MAX_POINTS and view["state"] == "estimated"
    capacity.sample(restarted, usage(), 900*100)   # a cleanup made the counts fall
    assert capacity.overview(console, usage(), 900*100)["sample_count"] == capacity.MAX_POINTS
    capacity.sample(restarted, usage(1), 900*105)
    assert capacity.overview(console, usage(1), 900*105)["sample_count"] == 1
    capacity.sample(restarted, usage(2), 1)
    assert capacity.overview(console, usage(2), 1)["sample_count"] == 1
    with restarted._connection(write=True) as db:
        db.execute("UPDATE maintenance SET value='bad' WHERE name=?", (capacity.KEY,))
    assert capacity.overview(restarted, usage(), 2)["state"] == "insufficient"


def test_full_and_retention_recovery_without_removing_receipts(tmp_path, monkeypatch):
    clock = [NOW]
    monkeypatch.setattr(network_store, "_now_us", lambda: clock[0])
    net = NetworkStore(tmp_path / "net.sqlite", retention_days=1)
    # Inject the event ceiling independently, without increasing receipt capacity.
    net.max_events = 1
    console = TelemetryStore(tmp_path / "console.sqlite")
    worker = NetworkWorker(net, console, notify=False)
    ack = net.ingest(batch(1), profile())
    cursor = ack["cursor_after"]
    worker.tick(now=NOW / 1e6)
    view = capacity.overview(console, net.status(), NOW / 1e6)
    assert view["state"] == "exhausted" and view["earliest"] == "events"
    assert view["sample_count"] == 1
    with pytest.raises(NetworkStoreError, match="capacity"):
        net.ingest(batch(2, before=cursor), profile())
    assert net.sources()[0]["checkpoint"] == cursor
    clock[0] += 2 * DAY
    net.ingest(batch(3, [], before=cursor, collected=clock[0]), profile())
    worker.tick(now=clock[0] / 1e6)
    now = net.status()
    assert now["capacity_available"] and now["counts"]["receipts"] == 1
    assert now["empty_heartbeat_batches"] == 1
    assert capacity.overview(console, now, clock[0] / 1e6)["state"] == "insufficient"


def test_immutable_receipt_capacity_does_not_recover_by_expiring_raw_events(tmp_path):
    net = NetworkStore(tmp_path / "limited.sqlite", max_receipts=1, retention_days=1)
    ack = net.ingest(batch(1), profile(), now_us=NOW)
    net.ingest(batch(2, [], before=ack["cursor_after"], collected=NOW + 2 * DAY),
               profile(), now_us=NOW + 2 * DAY)
    status = net.status()
    assert status["counts"]["events"] == 0 and status["exhausted"] == ["receipts"]
    assert capacity.forecast(status, [], NOW // 1_000_000)["earliest"] == "receipts"
    with pytest.raises(NetworkStoreError, match="capacity"):
        net.ingest(batch(3, before=ack["cursor_after"]), profile(), now_us=NOW + 2 * DAY)


def test_capacity_panel_explains_unknown_rates_and_time():
    run_dashboard(FIXTURE + r"""
networkCapacity({...networkFixture,forecast:{state:'unstable',sampled_at:1800000000,as_of:1800000020,
 metrics:{events:{per_day:20,days:2},receipts:{state:'unstable'}}},wal_bytes:0,empty_heartbeat_batches:123});
assert.match($('network-capacity-prediction').textContent,/最早耗尽项未知.*增长不稳定.*采样时间.*数据更新/);
const rows=$('network-growth').textContent;
assert.match(rows,/保留事件.*20.*持久回执.*增长不稳定.*空心跳批次.*123.*数据库页.*WAL 文件.*总文件.*磁盘可用/);
assert.doesNotMatch(rows,/NaN|undefined|Infinity/);
networkCapacity({...networkFixture,forecast:{state:'estimated',earliest:'batches',days:1.75}});
assert.match($('network-capacity-prediction').textContent,/最早耗尽 采集批次.*1.75 天/);
networkCapacity({enabled:false});assert.equal($('network-growth').textContent,'');
assert.equal($('network-capacity-prediction').textContent,'');
""")


def test_imminent_estimate_never_rounds_to_observed_exhaustion():
    data = usage(4)
    data["limits"]["receipts"] = 61
    view = capacity.forecast(data, history(), 3600)
    assert view["state"] == "estimated" and 0 < view["days"] < .001
    assert view["metrics"]["receipts"]["days"] == view["days"]
