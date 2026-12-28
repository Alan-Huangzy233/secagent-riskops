"""One record and one notice for each scan: made-up lines through the real store and the real analysis."""
import json
import random
from types import SimpleNamespace

import pytest

from app.telemetry import network_incidents as analysis, network_scans as scans, network_store, notifications
from app.telemetry.network_store import NetworkStore
from test_network_detection import REALTIME_US, event, profile
from test_network_incidents import payload

START = REALTIME_US / 1_000_000 + 10 * 86400       # Lines may be some days old.
HOUR = 3600
FIRST = [80, 23, 443, 21, 22, 25, 3389, 110, 445, 139, 143, 53, 135, 3306, 8080, 1723, 111, 995, 993, 5900, 1025, 587, 8888, 199, 1720, 113, 554, 256]
BOTH = profile(log_labels=("[UFW BLOCK]", "[SCAN]"))


class World:
    """A store that gets lines and is looked at like in the service."""

    def __init__(self, path):
        self.store, self.now, self.number, self.batches = NetworkStore(path), START, 0, 0

    def line(self, port, *, ago=0, src="8.8.8.8", source_profile=BOTH, **changes):
        self.number += 1
        offset = int((self.now - ago) * 1_000_000) - REALTIME_US
        return event(self.number, source_profile=source_profile, offset_us=offset, dst_port=port, src_ip=src, **changes)

    def deliver(self, lines, *, source_profile=BOTH):
        for start in range(0, len(lines), 100):
            self.batches += 1
            previous = next((row for row in self.store.sources() if row["source_id"] == source_profile.source_id), None)
            batch = payload(self.batches, lines[start:start + 100], before=previous["checkpoint"] if previous else None, source_profile=source_profile)
            batch["collected_at_us"] = int(self.now * 1_000_000)
            self.store.ingest(batch, source_profile, now_us=int(self.now * 1_000_000))

    def look(self, seconds=0):
        self.now += seconds
        for _ in range(500):
            behind = not analysis.process(self.store, self.now)["caught_up"]
            if not scans.advance(self.store, self.now) and not behind:
                return
        raise AssertionError("not caught up")

    def settle(self):
        """Look at the new lines, and wait until a notice about them is due."""
        self.look()
        self.look(scans.WAIT + scans.APART)

    def list(self, **options):
        with self.store.connection() as db:
            return scans.listing(db, **options)["items"]

    def notices(self):
        with self.store.connection() as db:
            return [json.loads(row[0]) for row in db.execute("SELECT payload_json FROM network_notice_outbox WHERE topic LIKE '%:scan:%' ORDER BY rowid")]


@pytest.fixture
def world(tmp_path, monkeypatch):
    made = World(tmp_path / "network.sqlite3")
    monkeypatch.setattr(network_store, "_now_us", lambda: int(made.now * 1_000_000))
    made.look()         # The first start, with nothing there.
    return made


def test_a_scan_is_one_record_and_one_notice(world):
    world.deliver([world.line(port, ago=30 - index) for index, port in enumerate(range(1000, 1012))])
    world.look()
    scan, = world.list()
    assert (scan["ip"], scan["signs"], scan["servers"]["sensor-a"]["ports"]) == ("8.8.8.8", ["fast", "wide"], list(range(1000, 1012)))
    assert world.notices() == []        # Most scans are over soon. The notice waits for the number of ports.
    world.look(scans.WAIT)
    notice, = world.notices()
    assert notice["title"] == "8.8.8.8 扫描了 sensor-a" and notice["scans"][0]["servers"]["sensor-a"]["asked"] == 12
    for hour in range(5):
        world.now += HOUR
        world.deliver([world.line(2000 + hour * 20 + index, ago=index) for index in range(12)])
        world.look(scans.WAIT)
    scan, = world.list()
    assert scan["servers"]["sensor-a"]["lines"] == 72 and len(scan["servers"]["sensor-a"]["ports"]) == 72 and len(world.notices()) == 1


def told(world):
    return [scan["ip"] for notice in world.notices() for scan in notice["scans"]]


def test_a_new_visit_after_a_pause_is_a_new_scan_and_a_late_line_belongs_to_the_old_one(world):
    world.deliver([world.line(100 + index, ago=30 - index) for index in range(6)])
    world.settle()
    world.now += scans.PAUSE_US // 1_000_000 + 60
    world.deliver([world.line(200 + index, ago=30 - index) for index in range(6)])
    world.settle()
    new, old = world.list()
    assert new["servers"]["sensor-a"]["ports"] == list(range(200, 206)) and len(world.notices()) == 2
    world.deliver([world.line(99, ago=world.now - old["last"] / 1e6 - 60)])
    world.settle()
    assert [len(scan["servers"]["sensor-a"]["ports"]) for scan in world.list()] == [6, 7] and len(world.notices()) == 2


@pytest.mark.parametrize("ports,seconds,found", [
    ([22] * 200, 1, False), ([22, 80, 443] * 20, 1, False), ([1, 2, 3, 4], 190, True), ([1, 2, 3, 4], 210, False),
    ([1, 2, 3, 4, 5, 6], 4 * HOUR, True), ([1, 2, 3, 4, 5, 6], 5 * HOUR, False),
], ids=["one port again and again", "three ports", "four within ten minutes", "four slowly", "six within a day", "six in 25 hours"])
def test_what_counts_as_a_scan(world, ports, seconds, found):
    world.deliver([world.line(port, ago=(len(ports) - index) * seconds) for index, port in enumerate(ports)])
    world.look()
    assert len(world.list()) == found


@pytest.mark.parametrize("changes", [
    {"protocol": "UDP", "flags": ""}, {"flags": "ACK"}, {"flags": "SYN ACK"}, {"flags": "ACK FIN"}, {"flags": "RST"}, {"ingress": "eth9"},
], ids=str)
def test_answers_and_other_traffic_are_no_scan(world, changes):
    world.deliver([world.line(3000 + index, ago=60 - index, **changes) for index in range(40)])
    world.settle()
    assert world.list() == [] and world.notices() == []


@pytest.mark.parametrize("flags,signs", [
    (["", "", ""], ["odd"]), (["FIN"] * 3, ["odd"]), (["URG PSH FIN"] * 3, ["odd"]), (["SYN FIN", "SYN RST", "FIN"], ["odd"]),
    (["", "URG PSH SYN FIN", "SYN FIN"], ["odd", "os"]), (["", "FIN"], None),
], ids=str)
def test_packets_that_no_program_sends(world, flags, signs):
    world.deliver([world.line(80, ago=60 - index, flags=value) for index, value in enumerate(flags)])
    world.look()
    assert [scan["signs"] for scan in world.list()] == ([] if signs is None else [signs])


def test_the_sensor_rule_names_nmap_by_the_order_of_its_ports(world):
    """The rule on the server leaves out the first seven ports of a sender, so each line means at least eight."""
    order = FIRST[:]
    random.Random(3).shuffle(order)
    world.deliver([world.line(port, ago=60 - index, label="[SCAN]", src="8.8.4.4") for index, port in enumerate(order[7:22])])
    world.deliver([world.line(port, ago=60 - index, label="[SCAN]", src="1.1.1.1") for index, port in enumerate([23, 2323, 5555, 7547, 8081, 37215, 52869, 60001])])
    world.deliver([world.line(9000, label="[SCAN]", src="9.9.9.9")])
    world.settle()
    assert {scan["ip"]: scan["signs"] for scan in world.list()} == {"8.8.4.4": ["fast", "nmap", "wide"], "1.1.1.1": ["fast", "wide"], "9.9.9.9": ["fast"]}
    notice, = world.notices()
    assert notice["title"] == "3 个来源扫描了服务器" and sorted(told(world)) == ["1.1.1.1", "8.8.4.4", "9.9.9.9"]
    with world.store.connection() as db:    # The cases cannot use these lines, so they cost no work there.
        assert db.execute("SELECT count(*) FROM network_windows").fetchone()[0] == 0


@pytest.mark.parametrize("address,inside", [("10.1.2.3", True), ("192.168.1.9", True), ("100.64.3.3", True), ("fd00::7", True), ("8.8.8.8", False), ("192.0.2.77", False)])
def test_a_device_inside_the_private_network_needs_only_three_ports(world, address, inside):
    target = {"dst_ip": "2001:db8::10"} if ":" in address else {}
    world.deliver([world.line(port, ago=10 - port, src=address, **target) for port in (1, 2)])
    world.look()
    assert world.list() == []       # A mistyped port, and one more try.
    world.deliver([world.line(3, src=address, **target)])
    world.settle()
    assert [scan["signs"] for scan in world.list()] == ([["inside"]] if inside else [])
    assert [notice["title"] for notice in world.notices()] == ([f"内部网络里的 {address} 扫描了 sensor-a"] if inside else [])


def test_one_visitor_on_several_servers_is_one_scan(world):
    other = profile(source_id="sensor-b", log_labels=("[UFW BLOCK]", "[SCAN]"))
    world.deliver([world.line(port, ago=60 - port) for port in range(1, 4)])
    world.deliver([world.line(port, ago=50 - port, source_profile=other, dst_ip="192.0.2.11") for port in range(4, 7)], source_profile=other)
    world.settle()
    scan, = world.list()
    assert {source: server["ports"] for source, server in scan["servers"].items()} == {"sensor-a": [1, 2, 3], "sensor-b": [4, 5, 6]}
    assert len(world.notices()) == 1 and world.list(source_id="sensor-b") == [scan] and world.list(source_id="sensor-c") == []


def test_every_scan_is_named_and_many_at_once_share_notices(world, monkeypatch):
    monkeypatch.setattr(scans, "ROUND", 3)
    addresses = [f"9.9.{index // 250}.{index % 250}" for index in range(100)]
    for address in addresses[:3]:
        world.deliver([world.line(port, ago=30 - port, src=address) for port in range(1, 7)])
        world.look(60)
    for address in addresses[3:]:
        world.deliver([world.line(port, ago=30 - port, src=address) for port in range(1, 7)])
    world.look()
    for rounds in (4, 6, 6):
        world.look(scans.APART)
        assert len(world.notices()) == rounds       # three at a time after the first one
    assert sorted(told(world)) == sorted(addresses) and max(len(notice["scans"]) for notice in world.notices()) == scans.NAMED
    with world.store.connection() as db:
        assert all(json.loads(row[0])["told"] for row in db.execute("SELECT value FROM network_analysis_meta WHERE name LIKE 'scan|%'"))


def test_what_was_there_before_fills_the_list_without_a_notice(tmp_path, monkeypatch):
    world = World(tmp_path / "network.sqlite3")
    monkeypatch.setattr(network_store, "_now_us", lambda: int(world.now * 1_000_000))
    for address in ("8.8.8.8", "9.9.9.9"):
        world.deliver([world.line(port, ago=3 * 86400 + 60 - port, src=address) for port in range(1, 300)])
    analysis.process(world.store, world.now)
    world.settle()
    assert len(world.list()) == 2 and world.notices() == []
    world.deliver([world.line(port, ago=30 - port, src="1.1.1.1") for port in range(1, 7)])
    world.settle()
    assert told(world) == ["1.1.1.1"]


def pictures(world):
    return sorted((scan["ip"], scan["first"], scan["last"], scan["signs"], sorted((source, server["lines"], server["odd"], server["sensor"], sorted(server["ports"]))
                   for source, server in scan["servers"].items())) for scan in world.list(limit=200))


@pytest.mark.parametrize("seed", range(4))
def test_portions_and_restarts_change_nothing(tmp_path, monkeypatch, seed):
    """The same lines in other portions, with a new process after any step, give the same scans."""
    dice, results = random.Random(seed), []
    plan = []
    for _ in range(12):
        address, begin = dice.choice(["8.8.8.8", "9.9.9.9", "1.1.1.1", "10.0.0.7"]), dice.uniform(0, 2 * 86400)
        plan += [(begin + dice.uniform(0, 900) * number, address, dice.choice([dice.randrange(1, 9), dice.randrange(1, 65536)]), dice.choice(["SYN"] * 9 + ["", "FIN"]))
                 for number in range(dice.choice([2, 5, 8, 30]))]
    plan.sort()
    for way in range(2):
        world = World(tmp_path / f"{way}.sqlite3")
        monkeypatch.setattr(network_store, "_now_us", lambda world=world: int(world.now * 1_000_000))
        world.look()
        world.now += 3 * 86400
        lines = [world.line(port, ago=3 * 86400 - at, src=address, flags=flags) for at, address, port, flags in plan]
        while lines:
            size = len(lines) if way == 0 else dice.randrange(1, 90)
            world.deliver(lines[:size])
            lines = lines[size:]
            world.look()
            if way:
                world.store = NetworkStore(world.store.path)
        results.append(pictures(world))
    assert results[0] == results[1] and results[0]


@pytest.mark.parametrize("changes,state", [
    ({}, "limited"), ({"status": "never_seen"}, "never"), ({"status": "stale"}, "stopped"), ({"quiet_since": 5}, "stopped"),
    ({"last_report": {"reports": ["profile_drift"]}}, "stopped"), ({"last_report": {"reports": ["coverage_start"]}}, "limited"),
    ({"profile": {"logging_limit": "unlimited"}}, "open"), ({"profile": {"logging_limit": "unknown"}}, "limited"),
    ({"profile": {"rejection_labels": (), "local_input_labels": (), "local_input_interfaces": ()}}, "none"),
    ({"profile": {"log_labels": ("[UFW BLOCK]", "[SCAN]")}}, "sensor"), ({"profile_revision": "0" * 64}, "none"),
], ids=str)
def test_every_server_says_what_its_log_can_show(changes, state):
    enrolled = profile(**changes.get("profile", {}))

    def profile_for(revision):
        if revision != enrolled.revision:
            raise ValueError("Network profile is not enrolled")
        return enrolled
    source = SimpleNamespace(id="sensor-a", hostname="one.invalid", profile_for=profile_for)
    status = {"status": "current", "quiet_since": None, "received_at_us": 9_000_000, "last_event_at_us": 7_000_000, "last_report": {"reports": []},
              "profile_revision": enrolled.revision, **{key: value for key, value in changes.items() if key != "profile"}}
    if changes.get("status") == "never_seen":
        status = {"status": "never_seen", "quiet_since": None}
    assert scans.sight(source, status) == {"source_id": "sensor-a", "hostname": "one.invalid", "state": state, "since": 7000 if state == "stopped" else None}


def test_knocking_at_the_same_ports_does_not_make_a_scan_go_on(world):
    """Otherwise the next scan of an address that never rests would not be told."""
    world.deliver([world.line(port, ago=30 - port) for port in range(1, 7)])
    world.settle()
    for _ in range(9):
        world.now += 3600
        world.deliver([world.line(port) for port in (1, 2)])
        world.look()
    assert len(world.notices()) == 1 and world.list()[0]["servers"]["sensor-a"]["lines"] == 6 + 2 * 5     # for less than six hours
    world.deliver([world.line(port, ago=30 - index) for index, port in enumerate((1, 2, 70, 71, 72, 73))])
    world.settle()
    assert len(world.notices()) == 2 and [len(scan["servers"]["sensor-a"]["ports"]) for scan in world.list()] == [6, 6]


def test_old_records_are_forgotten(world, monkeypatch):
    for number in range(3):
        world.deliver([world.line(port, ago=30 - port, src=f"9.9.9.{number}") for port in range(1, 7)])
        world.settle()
    assert len(world.list()) == 3
    monkeypatch.setattr(scans, "MOST", 2)
    world.deliver([world.line(1)])
    world.look(3600)
    assert [scan["ip"] for scan in world.list()] == ["9.9.9.2", "9.9.9.1"]
    world.now += scans.KEEP_US // 1_000_000
    world.deliver([world.line(1)])
    world.look()
    assert world.list() == []


def test_an_earlier_release_can_go_on_with_the_file(world):
    """It knows neither the records nor the notice, and shows a waiting notice like one about a case."""
    world.deliver([world.line(port, ago=30 - port) for port in range(1, 7)])
    world.settle()
    notice, = world.notices()
    assert {"incident_id", "revision", "src_ip", "dst_ip", "source_id", "evidence_count", "stale"} <= set(notice) and notice["assessment"]["score"] == 0
    world.deliver([world.line(port, ago=30 - port) for port in range(100, 120)])
    for _ in range(20):
        analysis.process(world.store, world.now)
    NetworkStore(world.store.path)      # compares the tables with the known ones


def test_own_devices_and_scans_from_inside_stand_first(world):
    for number in range(30):
        world.deliver([world.line(port, ago=600 - number - port, src=f"9.9.9.{number}") for port in range(1, 7)])
    for address in ("10.0.0.7", "8.8.8.8"):
        world.deliver([world.line(port, ago=30 - port, src=address) for port in range(1, 7)])
    world.look()
    world.now += scans.WAIT
    scans.advance(world.store, world.now, protected=lambda address: address == "8.8.8.8")
    first, second = world.notices()
    assert [scan["ip"] for scan in first["scans"][:3]] == ["8.8.8.8", "10.0.0.7", "9.9.9.0"] and len(second["scans"]) == 12
    assert first["title"] == "20 个来源扫描了服务器，其中有管理白名单里的地址"


def test_a_port_counts_once_if_both_rules_of_a_server_name_it(world):
    """The rule with the label leaves out seven ports. UFW's own lines may name them, so they must not be added again."""
    ports = list(range(1, 13))
    world.deliver([world.line(port, ago=60 - port) for port in ports] + [world.line(port, ago=40 - port, label="[SCAN]") for port in ports[7:]])
    world.deliver([world.line(port, ago=40 - port, label="[SCAN]", src="9.9.9.9") for port in ports[7:]])
    world.look()
    assert {scan["ip"]: scan["servers"]["sensor-a"]["asked"] for scan in world.list()} == {"8.8.8.8": 12, "9.9.9.9": 12}


def analyzed(world):
    """An earlier release has seen everything that is there. The scans have not."""
    while not analysis.process(world.store, world.now, intake_limit=1000, window_limit=20)["caught_up"]:
        pass


def test_the_state_says_whether_lines_are_waiting_for_the_scan_detection(world):
    assert not world.store.analysis_status()["scans_pending"]
    world.deliver([world.line(100 + index, ago=30 - index) for index in range(6)])
    analyzed(world)
    state = world.store.analysis_status()
    assert state["scans_pending"] and not state["pending"]      # The cases are done, the scans are not.
    world.look()
    assert not world.store.analysis_status()["scans_pending"]


@pytest.mark.parametrize("knocks", [400, 900])
def test_the_first_start_finds_a_scan_before_many_later_lines(tmp_path, monkeypatch, knocks):
    world = World(tmp_path / "network.sqlite3")
    monkeypatch.setattr(network_store, "_now_us", lambda: int(world.now * 1_000_000))
    world.deliver([world.line(1000 + index, ago=7200 - index) for index in range(10)] + [world.line(22, ago=7100 - index * 5) for index in range(knocks)])
    analyzed(world)
    world.look()
    scan, = world.list()
    assert scan["servers"]["sensor-a"]["ports"][:10] == list(range(1000, 1010)) and scan["servers"]["sensor-a"]["lines"] == 10 + knocks


def test_a_scan_during_the_time_of_an_earlier_release_is_told_after_the_return(world):
    world.now += 86400
    world.deliver([world.line(1000 + index, ago=7200 - index) for index in range(10)] + [world.line(22, ago=7100 - index * 5) for index in range(600)])
    analyzed(world)
    world.settle()
    assert told(world) == ["8.8.8.8"] and world.list()[0]["servers"]["sensor-a"]["lines"] == 610


def test_a_device_in_the_vpn_is_seen_although_only_the_public_interface_is_enrolled(world):
    """The parser calls such a packet unknown, because its way in is not the enrolled one."""
    lines = [world.line(100 + index, ago=30 - index, src="10.8.0.7", ingress="wg0") for index in range(4)]
    passing = [world.line(200 + index, ago=30 - index, src="10.8.0.8", ingress="wg0", egress="eth0") for index in range(4)]
    outside = [world.line(300 + index, ago=30 - index, src="9.9.9.9", ingress="wg0") for index in range(4)]
    assert {line.direction for line in lines + passing + outside} == {"unknown"}
    world.deliver(lines + passing + outside)
    world.settle()
    assert told(world) == ["10.8.0.7"] and world.list()[0]["signs"] == ["fast", "inside"]


def test_who_knocked_all_day_has_not_scanned_all_day(world):
    world.deliver([world.line(22, ago=20 * HOUR - index * 600) for index in range(118)] + [world.line(port, ago=60 - port) for port in range(1, 7)])
    world.settle()
    scan, = world.list()
    assert scan["last"] - scan["first"] < HOUR * 1_000_000      # It begins with the last knock.
    assert sorted(scan["servers"]["sensor-a"]["ports"]) == [1, 2, 3, 4, 5, 6, 22]


def test_a_clock_that_was_set_back_holds_up_no_notice(world):
    world.deliver([world.line(100 + index, ago=30 - index) for index in range(6)])
    world.look()
    world.now -= HOUR
    world.look()
    assert told(world) == ["8.8.8.8"]


def test_the_history_of_an_address_is_read_from_its_index(world):
    world.deliver([world.line(100 + index, ago=30 - index) for index in range(6)])
    world.look()
    with world.store.connection() as db:
        plan = " ".join(row["detail"] for row in db.execute(
            "EXPLAIN QUERY PLAN SELECT receipt_seq,event_json FROM network_context WHERE source_id=? AND boot_id=? AND source_profile_revision=? "
            "AND src_ip=? AND dst_ip=? AND +receipt_seq<=? ORDER BY monotonic_us DESC,receipt_seq DESC LIMIT ?", ("",) * 5 + (1, 1)))
    assert "network_context_peer" in plan and "TEMP B-TREE" not in plan


@pytest.mark.parametrize("flags,seen", [("SYN PSH", True), ("SYN URG", True), ("ACK SYN", False), ("ACK", False), ("ACK PSH", False)])
def test_every_packet_that_opens_a_connection_asks_for_a_port(world, flags, seen):
    world.deliver([world.line(100 + index, ago=30 - index, flags=flags) for index in range(6)])
    world.settle()
    assert [scan["signs"] for scan in world.list()] == ([["fast", "wide"]] if seen else [])


def test_a_late_line_that_begins_a_scan_does_not_drag_in_lines_from_hours_later(world):
    """Three ports, a gap of ten hours and more ports; then the line that makes four of the first ones arrives late."""
    world.deliver([world.line(100 + index, ago=11 * HOUR - index) for index in range(3)] + [world.line(200 + index, ago=60 - index) for index in range(2)])
    world.look()
    world.deliver([world.line(103, ago=11 * HOUR - 3)])
    world.settle()
    scan, = world.list()
    assert scan["servers"]["sensor-a"]["ports"] == [100, 101, 102, 103] and scan["last"] - scan["first"] < 10_000_000


def test_a_server_with_many_addresses_of_its_own_loses_no_scan(world):
    """Only 200 places are remembered, but those of the present lines are always among them."""
    for part in range(3):
        world.deliver([world.line(1000 + index, ago=600 - part, src="9.9.9.9", dst_ip=f"203.0.113.{part * 80 + index}") for index in range(80)])
        world.look()
    world.deliver([world.line(100 + index, ago=30 - index, dst_ip="203.0.113.250") for index in range(6)])
    world.settle()
    assert "8.8.8.8" in told(world)


def test_a_scan_that_goes_on_for_months_stays_one_scan(world, monkeypatch):
    monkeypatch.setattr(scans, "KEEP_US", 5 * 86_400_000_000)
    world.deliver([world.line(1 + index, ago=30 - index) for index in range(4)] + [world.line(1 + index, ago=30 - index, src="9.9.9.9") for index in range(4)])
    world.settle()
    for number in range(48):        # Ten days with one new port every five hours; the other address stops.
        world.now += 5 * HOUR
        world.deliver([world.line(100 + number)])
        world.look()
    assert [scan["ip"] for scan in world.list()] == ["8.8.8.8"] and sorted(told(world)) == ["8.8.8.8", "9.9.9.9"]


def test_records_are_removed_until_none_is_too_much_and_never_before_their_notice(world, monkeypatch):
    monkeypatch.setattr(scans, "MOST", 10)
    monkeypatch.setattr(scans, "ROUND", 1)
    addresses = [f"9.9.9.{index}" for index in range(45)]
    for index, address in enumerate(addresses):
        world.deliver([world.line(port, ago=600 - index - port, src=address) for port in range(1, 5)])
    world.look()
    with world.store.write_connection() as db:      # All of them still wait, although there are far too many.
        assert not [name for name in scans._names(db) if name not in scans.meta(db, scans.STATE)["waiting"]]
        assert not scans._trim(db, int(world.now * 1_000_000), scans.meta(db, scans.STATE)["waiting"], step=20) and len(scans._names(db)) == 45
    for _ in range(3):
        world.look(scans.APART)
    assert sorted(told(world)) == sorted(addresses)
    with world.store.write_connection() as db:      # A flood: they all go on, so the oldest are removed in steps.
        assert not scans._trim(db, int(world.now * 1_000_000), [], step=20) and len(scans._names(db)) == 25
        assert scans._trim(db, int(world.now * 1_000_000), [], step=20) and len(scans._names(db)) == 10
    assert [scan["ip"] for scan in world.list()] == addresses[:-11:-1]


def test_a_flood_of_forged_senders_is_counted_and_the_own_device_still_named(world, monkeypatch):
    monkeypatch.setattr(scans, "FLOOD", 30)
    world.deliver([world.line(port, ago=900 - port, src="10.8.0.7") for port in range(1, 5)])
    for index in range(99):
        world.deliver([world.line(port, ago=800 - index - port, src=f"9.9.9.{index}") for port in range(1, 5)])
    world.settle()
    first, second = world.notices()
    assert (first["title"], first["scans"][0]["ip"], first["more"]) == ("90 个来源扫描了服务器，其中有内部网络的地址", "10.8.0.7", 70)
    assert (second["title"], second["more"]) == ("10 个来源扫描了服务器", 0) and len(world.list(limit=200)) == 100
    assert all(scan["told"] for scan in world.list(limit=200))


def test_knocking_at_one_of_very_many_ports_does_not_keep_a_scan_going(world):
    world.deliver([world.line(1000 + index, ago=600 - index) for index in range(scans.PORTS + 40)])
    world.settle()
    for _ in range(4):
        world.now += 3 * HOUR
        world.deliver([world.line(1000 + scans.PORTS + 39)])
        world.look()
    world.deliver([world.line(100 + index, ago=30 - index) for index in range(6)])
    world.settle()
    assert told(world) == ["8.8.8.8"] * 2 and len(world.list()) == 2


def test_the_list_can_be_read_page_by_page_and_for_one_server(world):
    other = profile(source_id="sensor-b", log_labels=("[UFW BLOCK]", "[SCAN]"))
    for index in range(7):
        world.deliver([world.line(port, ago=900 - index * 60 - port, src=f"9.9.9.{index}") for port in range(1, 5)])
    world.deliver([world.line(port, ago=30 - port, src="9.9.9.200", source_profile=other) for port in range(1, 5)], source_profile=other)
    world.look()
    pages = [[scan["ip"] for scan in world.list(page=page, limit=3)] for page in (1, 2, 3, 4)]
    assert pages[0] == ["9.9.9.200", "9.9.9.6", "9.9.9.5"] and pages[2] == pages[3] == ["9.9.9.1", "9.9.9.0"]
    assert [scan["ip"] for scan in world.list(source_id="sensor-b")] == ["9.9.9.200"] and world.list(address="9.9.9.3")[0]["ip"] == "9.9.9.3"


def test_lines_that_nobody_looks_at_are_reported(world, monkeypatch):
    def check(hours=0):
        found, = notifications._network_checks(world.store, world.now + hours * HOUR)
        return found["status"]
    assert check() == check(100) == "ok" and notifications._network_checks(None, world.now) == []
    world.deliver([world.line(100 + index, ago=30 - index) for index in range(6)])
    assert (check(.5), check(1.5)) == ("ok", "late")            # The cases have not been looked at,
    analyzed(world)
    assert check(1.5) == "late"                                 # then only the scans.
    world.look()
    assert check(100) == "ok"
    monkeypatch.setattr(scans, "oldest_waiting", lambda store: 1 / 0)
    assert check() == "unknown"


def test_in_a_flood_a_scan_that_matters_takes_the_place_of_an_ordinary_one(world, monkeypatch):
    monkeypatch.setattr(scans, "FLOOD", 30)
    for index in range(50):
        world.deliver([world.line(port, ago=800 - index - port, src=f"9.9.9.{index}") for port in range(1, 5)])
    world.look()
    world.deliver([world.line(port, ago=700 - port, src="10.8.0.7") for port in range(1, 5)]
                  + [world.line(port, ago=600 - index, src="8.8.8.8", label="[SCAN]") for index, port in enumerate(FIRST[:14])]
                  + [world.line(port, ago=500 - port, src="8.8.4.4") for port in range(1, 5)])
    world.settle()
    first, second = world.notices()
    assert [scan["ip"] for scan in first["scans"][:2]] == ["10.8.0.7", "8.8.8.8"] and first["more"] == 23
    assert len(told(world)) == 30 and "8.8.4.4" not in told(world) and all(scan["told"] for scan in world.list(limit=200))


def test_a_full_row_of_scans_that_matter_still_takes_an_own_address(world, monkeypatch):
    monkeypatch.setattr(scans, "FLOOD", 20)
    for index in range(30):
        world.deliver([world.line(port, ago=800 - index - port, src=f"10.8.0.{index}") for port in range(1, 5)])
    world.look()
    world.deliver([world.line(port, ago=100 - port, src="8.8.8.8") for port in range(1, 5)])
    world.look()
    world.now += scans.WAIT
    scans.advance(world.store, world.now, protected=lambda address: address == "8.8.8.8")
    assert "8.8.8.8" not in told(world)         # The look before did not know that this is an own address,
    world.deliver([world.line(port, ago=50 - port, src="1.1.1.1") for port in range(1, 5)])
    analyzed(world)
    scans.advance(world.store, world.now, protected=lambda address: address == "1.1.1.1")
    world.look(scans.APART)
    assert "1.1.1.1" in told(world)             # and this one did.


@pytest.mark.parametrize("flags,ports,seconds", [("FIN", 5, 60), ("FIN PSH URG", 5, 60), ("", 5, 60), ("SYN", 8, 8 * 1200)])
def test_every_scan_by_a_private_address_carries_the_mark(world, flags, ports, seconds):
    """Also one with packets of a tool, or one that takes hours."""
    world.deliver([world.line(100 + index, ago=30 + seconds - index * seconds / ports, src="10.8.0.7", ingress="wg0", flags=flags) for index in range(ports)])
    world.settle()
    assert [notice["title"].split(" 扫描了")[0] for notice in world.notices()] == ["内部网络里的 10.8.0.7"] and "inside" in world.list()[0]["signs"]


def test_a_late_line_completes_a_slow_scan_with_long_pauses(world):
    """Six ports with a pause of eight hours in the middle. The one that arrives last is one of the first."""
    lines = [world.line(100 + index, ago=20 * HOUR - index * 600) for index in range(3)] + [world.line(200 + index, ago=10 * HOUR - index * 600) for index in range(3)]
    world.deliver(lines[1:])
    world.look()
    assert world.list() == []
    world.deliver(lines[:1])
    world.settle()
    scan, = world.list()
    assert scan["signs"] == ["wide"] and sorted(scan["servers"]["sensor-a"]["ports"]) == [100, 101, 102, 200, 201, 202]


def test_scans_that_never_rest_do_not_stop_the_tidying(world, monkeypatch):
    monkeypatch.setattr(scans, "MOST", 30)
    with world.store.write_connection() as db:
        now = int(world.now * 1_000_000)
        for index in range(60):     # The oldest forty go on, the others are over.
            first = now - (100 - index) * 3_600_000_000
            scans.set_meta(db, f"scan|9.9.9.{index}|{first:017d}", {"ip": f"9.9.9.{index}", "first": first, "last": now if index < 40 else first, "found": first, "servers": {}, "signs": ["fast"], "told": 1})
        assert scans._trim(db, now, [], step=200)
        assert len(scans._names(db)) == 30 and {int(name.split("|")[1].split(".")[3]) for name in scans._names(db)} == set(range(10, 40))
