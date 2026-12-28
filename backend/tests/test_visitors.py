"""Who tries to get in: made-up login lines through the real store, and wrong passwords at the console."""
from datetime import datetime, timezone

import pytest

from app.telemetry import notifications, operator_auth, store as telemetry_store, visitors
from app.telemetry.store import TelemetryStore

NOW = 1_800_000_000
DAY = 86400
KEYS = ["ssh-dss", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384"]


class World:
    def __init__(self, path):
        self.store, self.now, self.number = TelemetryStore(path), NOW, 0

    def lines(self, *messages, source="server-a", ago=5):
        records = []
        for message in messages:
            self.number += 1
            stamp = datetime.fromtimestamp(self.now - ago, timezone.utc).isoformat().replace("+00:00", "Z")
            records.append({"event_id": f"line-{self.number}", "timestamp": stamp, "message": message, "identifier": "sshd"})
        self.number += 1
        self.store.ingest(source, source, f"batch-{self.number}", records)

    def news(self, seconds=30, wrong_logins=0):
        self.now += seconds
        self.store.run_notifications([], now=self.now, protected=lambda address: address == "9.9.9.9", wrong_logins=wrong_logins)
        return [(notice["news"], notice.get("ip")) for notice in self.notices()]

    def notices(self):
        return [item["payload"] for item in reversed(self.store.list_notifications(limit=100, kind="access")["items"])]


def failed(address, user="root"):
    return f"Failed password for {user} from {address} port 50000 ssh2"


def accepted(address, user="root"):
    return f"Accepted publickey for {user} from {address} port 50000 ssh2: ED25519 SHA256:made-up"


@pytest.fixture
def world(tmp_path, monkeypatch):
    made = World(tmp_path / "live.sqlite")
    monkeypatch.setattr(telemetry_store, "_now", lambda: datetime.fromtimestamp(made.now, timezone.utc))
    made.lines(accepted("10.0.0.1"), accepted("10.0.0.2"), ago=3 * DAY)
    made.lines("Server listening on 0.0.0.0 port 22.", source="server-b", ago=3 * DAY)
    assert made.news() == []        # What was there before is no news.
    return made


def test_known_devices_are_no_news(world):
    for _ in range(3):
        world.lines(accepted("10.0.0.1"), failed("10.0.0.2"), "Connection closed by 10.0.0.1 port 50001")
    assert world.news() == []


def test_a_stranger_and_a_first_login_are_told_once(world):
    world.lines(failed("10.0.0.9"))
    assert world.news() == [("new", "10.0.0.9")]
    world.lines(accepted("10.0.0.9"))
    assert world.news() == [("new", "10.0.0.9"), ("login", "10.0.0.9")]
    for _ in range(4):
        world.now += 4 * 3600
        world.lines(accepted("10.0.0.9"), failed("10.0.0.9"))
        assert len(world.news()) == 2


def test_a_server_that_was_never_open_to_the_internet_reports_the_first_public_address(world):
    world.lines(failed("8.8.8.8"))
    assert world.news() == [("open", "8.8.8.8")]
    world.lines(failed("1.1.1.1"), failed("8.8.4.4"))
    assert len(world.news()) == 1       # Now it is known. More addresses are the same problem.
    world.lines(accepted("8.8.8.8"))
    assert world.news()[1:] == [("login", "8.8.8.8")]


def test_a_server_that_is_open_as_usual_does_not_report_every_stranger(world):
    world.lines(failed("1.1.1.1"), source="server-b", ago=2 * DAY)
    assert world.news() == []
    world.lines(failed("8.8.8.8"), failed("8.8.4.4"), source="server-b")
    assert world.news() == []


def test_the_own_public_address_is_no_stranger_from_the_internet(world):
    world.lines(failed("9.9.9.9"))
    assert world.news() == []


@pytest.mark.parametrize("kinds,found", [(KEYS, True), (KEYS[:3], True), (KEYS[:2], False), ([KEYS[0]] * 5, False)], ids=["nmap", "three", "two", "one kind"])
def test_the_scripts_of_a_scanner_ask_for_one_kind_of_key_after_the_other(world, kinds, found):
    lines = [f"Unable to negotiate with 10.0.0.2 port {40000 + index}: no matching host key type found. Their offer: {kind} [preauth]" for index, kind in enumerate(kinds)]
    world.lines(*lines[:2])
    assert world.news(3) == []
    world.lines(*lines[2:], ago=7)
    assert world.news(3) == ([("scan", "10.0.0.2")] if found else [])


def test_what_a_server_had_logged_before_its_first_contact_is_no_news(world):
    world.lines(accepted("10.0.0.7"), failed("10.0.0.6"), source="server-new", ago=2 * 3600)
    assert world.news() == []
    world.lines(accepted("10.0.0.7"), accepted("10.0.0.5"), source="server-new")
    assert world.news() == [("login", "10.0.0.5")]      # The other one is known from the older line.


def test_a_login_that_an_outage_held_up_is_told_with_its_time(world):
    world.now += 3 * DAY
    world.lines(accepted("10.0.0.7"), ago=2 * DAY)
    world.lines(accepted("10.0.0.7"), ago=5)
    assert world.news() == [("login", "10.0.0.7")]
    assert world.notices()[0]["logins"]["server-a"]["at"] == pytest.approx(world.now - 30 - 2 * DAY)


def test_a_clock_that_runs_ahead_and_the_server_itself_are_no_news(world):
    world.lines(failed("10.0.0.8"), ago=-500)
    world.lines(accepted("127.0.0.1"), accepted("::1"))
    assert world.news() == []


def test_the_first_login_names_all_servers_and_own_addresses_carry_their_mark(world):
    world.lines(accepted("10.0.0.12"), accepted("10.0.0.12", "ops"), accepted("10.0.0.12"))
    world.lines(accepted("10.0.0.12", "deploy"), source="server-b")
    world.lines(accepted("9.9.9.9"))
    world.news()
    first, own = world.notices()
    assert first["title"] == "10.0.0.12 第一次登录 server-a、server-b" and {name: login["users"] for name, login in first["logins"].items()} == {"server-a": ["root", "ops"], "server-b": ["deploy"]}
    assert own["title"] == "管理白名单里的 9.9.9.9 第一次登录 server-a" and own["protected"]


@pytest.mark.parametrize("address,again,other", [
    ("2a00:1450:4001:81::5", "2a00:1450:4001:81:9d2c:1:2:3", "2a00:1450:4001:82::5"),
    ("2a00:1450:4001:0:9d2c:1:2:3", "2a00:1450:4001::7", "2a00:1450:4001:1::7"),
    ("2a00:1450::7", "2a00:1450:0:0:9d2c:1:2:3", "2a00:1450:0:1::7"),
])
def test_a_device_that_changes_its_public_ipv6_address_logs_in_for_the_first_time_once(world, address, again, other):
    world.lines(accepted(address))
    first = world.news()
    assert ("login", address) in first
    for days in range(20):
        world.now += DAY
        world.lines(accepted(again if days % 2 else address))
        assert world.news() == first
    world.lines(accepted(other))
    assert world.news() == [*first, ("login", other)]


def test_many_strangers_at_once_are_counted_and_own_addresses_do_not_hide_them(world):
    world.lines(failed("9.9.9.9"), ago=2 * 3600)
    assert world.news() == []
    world.now += 2 * DAY
    world.lines(*[failed(f"8.8.{index}.8") for index in range(40)])
    world.news()
    notice, = world.notices()
    assert (notice["news"], notice["addresses"]) == ("open", 40)


def test_each_scan_of_ssh_is_told_for_each_server(world):
    lines = [f"Unable to negotiate with 10.0.0.2 port {40000 + index}: no matching host key type found. Their offer: {kind} [preauth]" for index, kind in enumerate(KEYS)]
    world.lines(*lines)
    world.lines(*lines, source="server-b")
    assert world.news() == [("scan", "10.0.0.2")] * 2 and {notice["servers"][0] for notice in world.notices()} == {"server-a", "server-b"}
    world.now += 3600
    world.lines(*lines)
    assert len(world.news()) == 2
    world.now += 6 * 3600
    world.lines(*lines)
    assert len(world.news()) == 3


def test_trouble_with_the_visitors_does_not_hold_up_the_other_notices(world, monkeypatch):
    with world.store._connection(write=True) as db:
        db.execute("INSERT INTO notification_meta VALUES('visitors','{\"another\": 1}') ON CONFLICT(name) DO UPDATE SET value=excluded.value")
    assert world.news() == []
    world.lines(failed("10.0.0.9"))
    assert world.news() == [("new", "10.0.0.9")]        # The place could not be used any more, so it began anew.

    def broken(*args, **kwargs):
        raise KeyError("synthetic")
    def problems():
        return [item["payload"]["title"] for item in world.store.list_notifications(kind="health")["items"]]
    working = visitors.tick
    monkeypatch.setattr(visitors, "tick", broken)
    world.store.run_notifications([], now=world.now + 60, health=[{"key": "capacity", "status": "low", "title": "磁盘可用空间不足"}])
    assert problems() == ["磁盘可用空间不足"]
    for minutes in range(2, 63):        # Nobody would hear of a stranger meanwhile. After an hour this is a problem of its own.
        world.store.run_notifications([], now=world.now + 60 * minutes)
    assert problems() == ["登录日志里的新访客无法检查，期间的陌生登录要等恢复后才会提醒，请告知维护人员", "磁盘可用空间不足"]
    monkeypatch.setattr(visitors, "tick", working)
    with world.store._connection(write=True) as db:     # An earlier release ran for a while and knows no such check.
        notifications._set(db, "health", [])
    world.store.run_notifications([], now=world.now + 2 * 3600)
    assert problems()[0] == "新访客检查已恢复"
    world.store.run_notifications([], now=world.now + 3 * 3600)
    monkeypatch.setattr(visitors, "tick", broken)
    world.store.run_notifications([], now=world.now + 4 * 3600)
    assert len(problems()) == 3         # A single bad round is no news.


def test_a_flood_of_names_does_not_fill_the_page(world):
    world.lines(*[accepted("10.0.0.9", f"user{index}" + "x" * 200) for index in range(300)])
    world.news()
    login, = world.notices()
    users = login["logins"]["server-a"]["users"]
    assert len(users) == visitors.USERS and all(len(user) == visitors.USER_LETTERS for user in users)


def test_a_scan_is_told_in_the_middle_of_a_flood_of_more_important_notices(world):
    with world.store._connection(write=True) as db:
        notifications.enqueue(db, "network:x:scan:1-1", "network_scan", {"title": "scan", "scans": []}, world.now, priority=1)
    for number in range(3):
        with world.store._connection(write=True) as db:
            for index in range(60):
                notifications.enqueue(db, f"flood:{number}:{index:02}", "access", {"title": "x", "news": "scan", "ip": "8.8.8.8"}, world.now, priority=2)
        world.news()
    assert world.store.list_notifications(kind="network_scan")["total"] == 1


@pytest.mark.parametrize("address", ["::1234", "::", "::ffff:8.8.8.8", "fe80::1", "64:ff9b::808:808", "2001:db8::5", "ff02::1"])
def test_a_strange_address_does_not_stop_the_look_at_the_others(world, address):
    """Everybody with a shell on a server can write such a line. It must not hide what comes after it."""
    world.lines(accepted(address), accepted("10.0.0.9"))
    assert ("login", "10.0.0.9") in world.news()
    world.lines(failed(address), accepted("10.0.0.10"))
    assert ("login", "10.0.0.10") in world.news()


def test_a_line_that_cannot_be_handled_is_left_out_alone(world, monkeypatch):
    note = visitors._note
    monkeypatch.setattr(visitors, "_note", lambda row, *others: [][1] if row["src_ip"] == "10.0.0.8" else note(row, *others))
    world.lines(accepted("10.0.0.8"), accepted("10.0.0.9"))
    assert world.news() == [("login", "10.0.0.9")]


def test_many_looks_from_one_network_are_one_notice_and_do_not_hold_up_a_login(world):
    for index in range(70):
        address = f"2a00:1450:4001:81::{index + 1:x}"
        world.lines(*[f"Unable to negotiate with {address} port {40000 + number}: no matching host key type found. Their offer: {kind} [preauth]" for number, kind in enumerate(KEYS)])
    assert [news for news, _ in world.news()].count("scan") == 1
    with world.store._connection(write=True) as db:     # Sixty small ones are due already, and one step delivers fifty.
        for index in range(60):
            notifications.enqueue(db, f"small:{index:02}", "access", {"title": "x", "news": "scan", "ip": "8.8.8.8"}, world.now, priority=2)
    world.lines(accepted("10.0.0.9"))
    assert ("login", "10.0.0.9") in world.news()


def test_wrong_logins_at_the_console_are_told_once_an_hour(world):
    assert world.news(wrong_logins=4) == []
    for _ in range(20):
        assert world.news(wrong_logins=7) == [("console", None)]
    assert world.news(3600, wrong_logins=5) == [("console", None)] * 2
    assert len(world.news(7200)) == 2


def test_the_console_counts_different_wrong_logins_and_keeps_none(monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(operator_auth.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(operator_auth, "verify_operator_password", lambda password, stored: password == "right")
    verifier = operator_auth.OperatorVerifier()
    for _ in range(50):     # A page that repeats an old password.
        assert not verifier.verify("operator", "old", "operator", "hash")
    assert verifier.wrong_logins() == 1 and verifier.verify("operator", "right", "operator", "hash") and verifier.wrong_logins() == 1
    for number in range(500):
        verifier.verify("operator", f"guess-{number}", "operator", "hash")
    assert verifier.wrong_logins() == 100 and not any(isinstance(kept, str) or b"guess" in kept for kept in verifier._wrong)
    clock[0] += 599
    verifier.verify("somebody", "right", "operator", "hash")
    clock[0] += 2
    assert verifier.wrong_logins() == 1
