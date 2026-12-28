"""Capacity warnings survive a full network database without inventing attacks."""
from contextlib import nullcontext
import sqlite3
from types import SimpleNamespace
import pytest

from app.telemetry import notifications
from app.telemetry.network_worker import NetworkWorker, capacity_health
from app.telemetry.store import TelemetryStore


def status(**updates):
    value = {"counts": {"events": 0, "receipts": 0, "batches": 0},
             "limits": {"events": 100, "receipts": 100, "batches": 100,
                        "storage_bytes": 10000},
             "storage_bytes": 0, "page_count": 0, "page_limit": 100,
             "exhausted": []}
    value.update(updates)
    return value


@pytest.mark.parametrize("resource", ["events", "receipts", "batches", "storage", "database_pages"])
def test_capacity_threshold_is_deduplicated_and_recovery_is_visible(tmp_path, resource):
    console = TelemetryStore(tmp_path / "console.sqlite")
    current = status()
    store = SimpleNamespace(status=lambda: current)
    def set_usage(value):
        if resource in current["counts"]:
            current["counts"][resource] = value
        elif resource == "storage":
            current["storage_bytes"] = value * 100
        else:
            current["page_count"] = value
    set_usage(69)
    capacity_health(store, console, 1000)
    console.run_notifications([], now=1000)
    assert console.list_notifications(kind="network_collection")["total"] == 0
    set_usage(70)
    capacity_health(store, console, 1001)
    capacity_health(store, console, 1002)
    console.run_notifications([], now=1002)
    notice, = console.list_notifications(kind="network_collection")["items"]
    assert notice["payload"]["conditions"] == ["capacity_" + resource]
    assert notice["payload"]["step"] == 70 and "请先处理容量" in notice["payload"]["note"]
    for value, total in ((69, 1), (65, 1), (64.9, 2)):   # It starts at 70% and ends below 65%.
        set_usage(value)
        capacity_health(store, console, 1003)
        console.run_notifications([], now=1003)
        notices = console.list_notifications(kind="network_collection")
        assert notices["total"] == total
    assert notices["items"][0]["payload"]["active"] is False and "note" not in notices["items"][0]["payload"]
    assert console.list_notifications(kind="network_incident")["total"] == 0


def test_each_step_is_reported_once_and_values_moving_around_it_are_not(tmp_path):
    console = TelemetryStore(tmp_path / "console.sqlite")

    def notices(hour, used):
        current = status(counts={"events": used, "receipts": 0, "batches": 0})
        capacity_health(SimpleNamespace(status=lambda: current), console, hour * 3600)
        console.run_notifications([], now=hour * 3600)
        return [(item["payload"]["step"], item["payload"]["title"])
                for item in reversed(console.list_notifications(kind="network_collection")["items"])]

    near, full, ended = "网络采集容量接近上限", "网络采集容量已达上限", "网络采集容量已恢复"
    expected = []
    for hour, used, added in (
            (100, 70, (70, near)), (102, 79.9, None), (104, 80, (80, near)), (106, 79, None), (108, 81, None),
            (110, 90, (90, near)), (112, 95, (95, near)), (114, 99.9, None), (116, 100, (100, full)), (118, 97, None),
            (140, 97, (100, full)),  # The daily reminder still names the highest step.
            (142, 69, (70, near)), (144, 64, (0, ended)), (145, 68, None),
            (146, 72, (70, near))):  # The next problem starts afresh, and only at 70%.
        expected += [added] if added else []
        assert notices(hour, used) == expected, hour


def test_a_second_limit_moving_around_the_first_step_is_named_once(tmp_path):
    console = TelemetryStore(tmp_path / "console.sqlite")

    def notices(hour, events, receipts):
        current = status(counts={"events": events, "receipts": receipts, "batches": 0})
        capacity_health(SimpleNamespace(status=lambda: current), console, hour * 3600)
        console.run_notifications([], now=hour * 3600)
        return [item["payload"]["conditions"]
                for item in reversed(console.list_notifications(kind="network_collection")["items"])]

    one, both = ["capacity_events"], ["capacity_events", "capacity_receipts"]
    assert notices(100, 75, 69) == [one]
    for hour, receipts in ((102, 70), (104, 69), (106, 71), (108, 69)):
        assert notices(hour, 75, receipts) == [one, both], hour
    assert notices(110, 64, 65) == [one, both]
    assert notices(112, 64, 64) == [one, both, []]
    assert notices(114, 75, 69) == [one, both, [], one], "the next problem starts afresh"
    assert notices(116, 60, 65) == [one, both, [], one, ["capacity_receipts"]], "every limit has to be below 65%"
    assert notices(118, 60, 64) == [one, both, [], one, ["capacity_receipts"], []]


def test_a_real_fall_is_reported_once_and_shows_the_present_state(tmp_path):
    console = TelemetryStore(tmp_path / "console.sqlite")

    def latest(hour, pages, receipts):
        current = status(counts={"events": 0, "receipts": receipts, "batches": 0}, page_count=pages)
        capacity_health(SimpleNamespace(status=lambda: current), console, hour * 3600)
        console.run_notifications([], now=hour * 3600)
        notices = console.list_notifications(kind="network_collection")
        payload = notices["items"][0]["payload"]
        return notices["total"], payload["title"], payload["step"], payload["conditions"]

    near, full = "网络采集容量接近上限", "网络采集容量已达上限"
    one, both = ["capacity_database_pages"], ["capacity_database_pages", "capacity_receipts"]
    for hour, pages, receipts, expected in (
            (100, 100, 72, (1, full, 100, both)),
            (102, 90.1, 69, (1, full, 100, both)),   # Not ten points yet.
            (104, 90, 69, (2, near, 90, one)),       # Ten points: only what is true now.
            (106, 89.9, 69.9, (2, near, 90, one)), (108, 90.1, 69, (2, near, 90, one)),
            (110, 89, 70, (3, near, 90, both)), (112, 89, 60.1, (3, near, 90, both)),
            (114, 89, 60, (4, near, 90, one)),       # One limit falls while the other one stays.
            (116, 80.1, 0, (4, near, 90, one)),
            (118, 79, 0, (5, near, 80, one)),        # The nearest step, for usage may move around it.
            (120, 81, 0, (5, near, 80, one)), (122, 70.5, 0, (5, near, 80, one)), (124, 90, 0, (6, near, 90, one)),
            (126, 71, 0, (7, near, 70, one))):
        assert latest(hour, pages, receipts) == expected, hour


def month(tmp_path, usage):
    """What the notices of 31 days say, one check an hour."""
    db = sqlite3.connect(":memory:")
    with TelemetryStore(tmp_path / "console.sqlite")._connection() as empty:
        empty.backup(db)
    db.row_factory = sqlite3.Row
    console = SimpleNamespace(_connection=lambda write: nullcontext(db))
    for hour in range(31 * 24):
        current = status(page_count=min(100, usage(hour)))
        capacity_health(SimpleNamespace(status=lambda: current), console, 10**9 + hour * 3600)
        notifications.tick(db, [], 300, 10**9 + hour * 3600)
    return [item["payload"] for item in reversed(notifications.snapshot(db, limit=100)["items"])]


@pytest.mark.parametrize("balance,falls,total", [
    (42, [90, 80, 70, 0], 17), (60, [90, 80, 70, 0], 17), (71, [90, 80], 32), (75, [90, 80], 32)])
def test_a_month_from_a_full_store_to_a_balance(tmp_path, balance, falls, total):
    """Ten days up to the limit, two days full, two days of cleanup, then level, moving by half a point."""
    def usage(hour):
        if hour < 288:
            return 60 + hour / 6
        return max(balance, 100 - (hour - 288) * (100 - balance) / 48) + (hour * 3 % 5 - 2) / 4
    notices = month(tmp_path, usage)
    changes = [new["step"] for old, new in zip([None, *notices], notices) if new != old]
    assert changes == [70, 80, 90, 95, 100, *falls]
    assert len(notices) == total   # The others are the daily reminders.


@pytest.mark.parametrize("level", [69.7, 70.0, 70.5])
def test_a_month_around_the_first_step_brings_only_the_daily_reminders(tmp_path, level):
    notices = month(tmp_path, lambda hour: level + (hour * 7 % 13 - 6) / 2)   # Up to three points up and down.
    assert len(notices) == 31 and all(notice == notices[0] for notice in notices)
    assert notices[0]["active"] and notices[0]["step"] == 70


@pytest.mark.parametrize("left,title,step", [
    (0, "网络采集容量已达上限", 100), (99, "网络采集容量已达上限", 100), (101, "网络采集容量接近上限", 95)])
def test_a_file_without_room_for_an_ordinary_upload_is_full(tmp_path, left, title, step):
    console = TelemetryStore(tmp_path / "console.sqlite")
    current = status(page_count=200000 - left, page_limit=200000)
    capacity_health(SimpleNamespace(status=lambda: current), console, 1000)
    console.run_notifications([], now=1000)
    notice, = console.list_notifications(kind="network_collection")["items"]
    assert (notice["payload"]["title"], notice["payload"]["step"]) == (title, step)


@pytest.mark.parametrize("pages", [72, 65])
def test_a_notice_of_the_previous_release_is_taken_over(tmp_path, pages):
    console = TelemetryStore(tmp_path / "console.sqlite")
    with console._connection(write=True) as db:
        notifications._condition(db, "network-capacity", "network_collection", True,
            {"title": "网络采集容量接近上限", "conditions": ["capacity_database_pages", "capacity_receipts"],
             "usage_percent": {"database_pages": 72.5, "receipts": 71.5}, "exhausted": [], "note": "synthetic"}, 1000)
    current = status(counts={"events": 0, "receipts": 44, "batches": 0}, page_count=pages)
    capacity_health(SimpleNamespace(status=lambda: current), console, 2000)
    console.run_notifications([], now=5000)
    payload = console.list_notifications(kind="network_collection")["items"][0]["payload"]
    assert (payload["conditions"], payload["step"], payload["since"]) == (["capacity_database_pages"], 70, 1000)


def test_capacity_warning_is_written_before_analysis_capacity_failure(tmp_path, monkeypatch):
    console = TelemetryStore(tmp_path / "console.sqlite")
    store = SimpleNamespace(status=lambda: status(page_count=100, exhausted=["storage"]))
    def full(*_args):
        raise RuntimeError("synthetic full store")
    monkeypatch.setattr("app.telemetry.network_worker.network_incidents.process", full)
    worker = NetworkWorker(store, console)
    with pytest.raises(RuntimeError, match="synthetic full store"):
        worker.tick(now=1000)
    console.run_notifications([], now=1000)
    notice, = console.list_notifications(kind="network_collection")["items"]
    assert notice["payload"]["conditions"] == ["capacity_database_pages"] and notice["payload"]["step"] == 100
    assert console.list_notifications(kind="network_incident")["total"] == 0


def test_capacity_notice_failure_does_not_block_analysis_and_is_retried(tmp_path, monkeypatch):
    from app.telemetry.network_store import NetworkStore
    import app.telemetry.network_worker as module
    network = NetworkStore(tmp_path / "network.sqlite")
    console = TelemetryStore(tmp_path / "console.sqlite")
    original = module.capacity_health
    calls = []
    def temporary_failure(*args):
        calls.append(True)
        if len(calls) == 1:
            raise RuntimeError("synthetic console write failure")
        return original(*args)
    monkeypatch.setattr(module, "capacity_health", temporary_failure)
    trims = iter([RuntimeError("synthetic")])   # A second failure in the same round does not hide the first.
    trim = module.network_trim.trim

    def fail_once(*args):
        for error in trims:
            raise error
        return trim(*args)
    monkeypatch.setattr(module.network_trim, "trim", fail_once)
    worker = NetworkWorker(network, console)
    assert worker.tick(now=1000)["caught_up"]
    status = network.analysis_status()
    assert status["last_run"] is not None
    assert status["last_error"] == "网络容量通知暂时失败，将自动重试"
    assert worker.tick(now=1001)["caught_up"]
    assert len(calls) == 2 and network.analysis_status()["last_error"] is None
