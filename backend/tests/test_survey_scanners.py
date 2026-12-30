"""Known survey scanners carry their name, and who comes again is told with the first visit."""
from datetime import date
import ipaddress

import pytest

from app.telemetry import network_scans as scans, survey_scanners
from app.telemetry.survey_scanners import surveyor
from test_network_scans import HOUR, world as world


@pytest.fixture
def surveys(monkeypatch):
    monkeypatch.setattr(survey_scanners, "SURVEYS", (
        ("Survey A", "https://example.org/a", "2026-01-01", ("8.8.4.0/24", "2001:4860:5::/48")),
        ("Survey B", "https://example.org/b", "2026-01-01", ("9.9.9.0/25",))))
    survey_scanners._spans.cache_clear()
    yield
    survey_scanners._spans.cache_clear()


def visit(world, *addresses, ports=6):
    world.deliver([world.line(1000 + index, ago=60 - index, src=address) for address in addresses for index in range(ports)])
    world.settle()


def test_the_list_is_well_formed():
    names, spans = [], survey_scanners._spans()         # Two that claim the same address raise an error here.
    for name, page, compared, networks in survey_scanners.SURVEYS:
        assert name.strip() == name and name and page.startswith("https://") and date.fromisoformat(compared) and networks
        names.append(name)
        for text in networks:
            network = ipaddress.ip_network(text)        # An address inside a network is refused.
            assert network.is_global and network.prefixlen >= (20 if network.version == 4 else 29), text
            assert surveyor(str(network[0])) == surveyor(str(network[-1])) == name
    assert len(set(names)) == len(names) and sum(map(len, spans.values())) == sum(len(entry[3]) for entry in survey_scanners.SURVEYS)


def test_an_address_belongs_to_a_survey_only_inside_its_networks(surveys):
    for address, name in (("8.8.4.0", "Survey A"), ("8.8.4.255", "Survey A"), ("8.8.3.255", None), ("8.8.5.0", None), ("::ffff:8.8.4.7", "Survey A"),
                          ("9.9.9.127", "Survey B"), ("9.9.9.128", None), ("0.0.0.0", None), ("255.255.255.255", None),
                          ("2001:4860:5::1", "Survey A"), ("2001:4860:5:ffff:ffff:ffff:ffff:ffff", "Survey A"), ("2001:4860:6::", None), ("::", None)):
        assert surveyor(address) == name, address


def test_two_surveys_cannot_claim_the_same_address(surveys, monkeypatch):
    monkeypatch.setattr(survey_scanners, "SURVEYS", (*survey_scanners.SURVEYS, ("Survey C", "https://example.org/c", "2026-01-01", ("8.8.4.128/25",))))
    survey_scanners._spans.cache_clear()
    with pytest.raises(ValueError):
        surveyor("1.1.1.1")


def test_a_survey_is_told_by_name_after_the_others_and_can_be_left_out_of_the_list(world, surveys):
    visit(world, "8.8.4.9")
    assert world.notices()[0]["title"] == "8.8.4.9 扫描了 sensor-a（Survey A 公布的扫描地址）"
    visit(world, "9.9.9.5", "8.8.4.10", "8.8.8.8")
    notice = world.notices()[1]
    assert notice["title"] == "3 个来源扫描了服务器" and [scan["ip"] for scan in notice["scans"]] == ["8.8.8.8", "8.8.4.10", "9.9.9.5"]
    assert [scan["survey"] for scan in notice["scans"]] == [None, "Survey A", "Survey B"]
    visit(world, "9.9.9.6", "8.8.4.11")
    assert world.notices()[2]["title"] == "2 个来源扫描了服务器，地址都在公开普查公布的范围里"
    with world.store.connection() as db:
        everything, others = scans.listing(db), scans.listing(db, surveys=False)
        assert scans.listing(db, surveys=False, address="8.8.4.9")["total"] == 0
    assert everything["total"] == 6 and [scan["survey"] for scan in everything["items"]].count(None) == 1
    assert [scan["ip"] for scan in others["items"]] == ["8.8.8.8"] and others["total"] == others["total_pages"] == 1
    for found in (everything, others):
        assert (found["surveys"], found["surveyors"]) == (5, ["Survey A", "Survey B"])


def test_an_own_device_with_such_an_address_still_stands_first(world, surveys):
    lines = [world.line(1000 + index, ago=60 - index, src=address) for address in ("8.8.8.8", "8.8.4.9") for index in range(6)]
    world.deliver(lines)
    world.look()
    world.now += scans.WAIT + scans.APART
    scans.advance(world.store, world.now, protected=lambda address: address == "8.8.4.9")
    notice, = world.notices()
    assert [scan["ip"] for scan in notice["scans"]] == ["8.8.4.9", "8.8.8.8"] and notice["title"].endswith("管理白名单里的地址")


@pytest.mark.parametrize("flags,signs", [(["", "", ""], "odd"), (["", "URG PSH SYN FIN", "SYN FIN"], "os")])
def test_a_survey_that_does_something_else_stays_in_view(world, surveys, flags, signs):
    world.deliver([world.line(80, ago=60 - index, src="8.8.4.9", flags=value) for index, value in enumerate(flags)])
    world.settle()
    with world.store.connection() as db:
        found = scans.listing(db, surveys=False)
    scan, = found["items"]
    assert signs in scan["signs"] and scan["survey"] == "Survey A" and found["surveys"] == 0
    assert world.notices()[0]["scans"][0]["survey"] == "Survey A"       # The notice still says whose address it is.
    assert [scans._survey({"ip": "8.8.4.9", "signs": signs}) for signs in (["fast", "nmap"], ["fast", "wide"])] == [None, "Survey A"]
    assert "普查" not in scans._title([{**scan, "protected": False}], 5)


def test_who_comes_again_is_told_with_the_first_visit(world):
    begun = []
    for number in range(3):
        visit(world, "8.8.8.8", *(["1.1.1.1"] if number == 1 else []))
        begun.append(world.list(address="8.8.8.8")[0]["first"])
        world.now += scans.PAUSE_US // 1_000_000 + HOUR
    told = [{scan["ip"]: scan["earlier"] for scan in notice["scans"]} for notice in world.notices()]
    assert told == [{"8.8.8.8": None}, {"8.8.8.8": {"scans": 1, "first": begun[0]}, "1.1.1.1": None}, {"8.8.8.8": {"scans": 2, "first": begun[0]}}]
    assert [scan["earlier"] for scan in world.list(address="8.8.8.8")] == [{"scans": 2, "first": begun[0]}, {"scans": 1, "first": begun[0]}, None]


def together(world):
    return {scan["ip"]: scan["together"] for notice in world.notices() for scan in notice["scans"]}


def test_forged_senders_beside_the_real_one_are_told_as_one(world):
    ports = [22, 80, 443, 3306, 5432, 8080]
    decoys = [f"198.51.101.{number}" for number in range(1, 5)]     # Beside the own address, as nmap -D sends them.
    world.deliver([world.line(port, ago=60 - 5 * index - place * .01, src=address)
                   for index, port in enumerate(ports) for place, address in enumerate(["8.8.8.8", *decoys])
                   if (index + place) % 6])                          # The log leaves out some lines.
    world.deliver([world.line(port, ago=40 - index, src="9.9.9.9") for index, port in enumerate([1, 2, 3, 4, 5, 6])])
    world.settle()
    assert together(world) == {"8.8.8.8": 5, **dict.fromkeys(decoys, 5), "9.9.9.9": 0}
    assert {scan["ip"]: scan["together"] for scan in world.list()} == together(world)


@pytest.mark.parametrize("change", ["later", "other ports", "only two"])
def test_scans_that_have_little_in_common_are_not_told_as_one(world, change):
    ports, addresses = [22, 80, 443, 3306, 5432, 8080], ["8.8.8.8", "1.1.1.1"] + ["9.9.9.9"] * (change != "only two")
    lines = []
    for place, address in enumerate(addresses):
        mine = [port + 7 * place for port in ports] if change == "other ports" else ports
        lines += [world.line(port, ago=1000 - 300 * place * (change == "later") - index, src=address) for index, port in enumerate(mine)]
    world.deliver(sorted(lines, key=lambda line: line.journal_realtime_us))
    world.settle()
    assert together(world) == dict.fromkeys(addresses, 0)


def test_only_scans_of_the_same_server_belong_together():
    server = {"first": 0, "ports": list(range(256)), "rule": list(range(1000, 1256))}
    everybody = [{"servers": {"sensor-a": {**server, "first": number}}} for number in range(scans.NAMED * scans.ROUND)]
    assert scans._together(everybody) == [100] * 100                # As many as one round tells, with as many ports as a record holds.
    assert scans._together([{"servers": {f"server-{number % 5}": server}} for number in range(10)]) == [0] * 10
    small = [{"servers": {"sensor-a": {**server, "ports": ports, "rule": []}}} for ports in ([22, 80, 110, 250], [23, 80, 110, 143, 8080])]
    assert scans._together([everybody[0], *small]) == [0, 0, 0]     # Whoever asks for everything also asks for these.
    some = [{"servers": {"sensor-a": {**server, "ports": [*range(4), *range(start, start + 6)], "rule": []}}} for start in (10, 20, 30)]
    assert scans._together(some) == [0, 0, 0]       # Four of ten ports are not mostly the same.


def test_everybody_in_a_group_gets_its_number_and_two_groups_stay_two():
    def scan(*ports, first=0):
        return {"servers": {"sensor-a": {"first": first * 1_000_000, "ports": list(ports), "rule": []}}}
    assert scans._together([scan(1, 2, 3, 4), scan(*range(1, 9)), scan(5, 6, 7, 8)]) == [3, 3, 3]       # The log has left out half of the lines.
    assert scans._together([scan(1, 2, 3, first=0), scan(1, 2, 3, first=31), scan(1, 2, 3, first=62)]) == [0, 0, 0]
    assert scans._together([scan(1, 2, 3, first=number // 4 * 60 + number) for number in range(8)]) == [4] * 8


def test_a_group_that_fills_two_notices_has_one_number(world):
    senders = [f"9.9.{number}.1" for number in range(25)]
    world.deliver([world.line(port, ago=60 - index - place * .01, src=address)
                   for index, port in enumerate([22, 80, 443, 3306, 5432]) for place, address in enumerate(senders)])
    world.settle()
    assert len(world.notices()) == 2 and together(world) == dict.fromkeys(senders, 25)


def test_one_address_with_two_scans_in_a_notice_is_one_source(world):
    world.now += 86400          # An outage has held up both.
    world.deliver([world.line(port, ago=hours * HOUR - port) for hours in (14, 1) for port in range(hours, hours + 4)])
    world.settle()
    notice, = world.notices()
    assert notice["title"] == "8.8.8.8 扫描了 sensor-a" and [scan["ip"] for scan in notice["scans"]] == ["8.8.8.8"] * 2


def test_the_earliest_visit_begins_where_the_list_says_although_a_late_line_moved_it(world):
    world.deliver([world.line(2000 + index, ago=100 - index) for index in range(6)])
    world.settle()
    world.deliver([world.line(1000 + index, ago=3 * HOUR - index) for index in range(6)])      # They were held up.
    world.settle()
    world.now += 30 * HOUR
    visit(world, "8.8.8.8")
    new, old = world.list()
    assert new["earlier"] == {"scans": 1, "first": old["first"]} and world.notices()[-1]["scans"][0]["earlier"] == new["earlier"]


@pytest.mark.parametrize("options", [{}, {"source_id": "sensor-a"}, {"surveys": False}])
def test_a_record_that_is_removed_while_the_list_is_read_does_no_harm(world, surveys, monkeypatch, options):
    for _ in range(2):
        visit(world, "8.8.4.9", "8.8.8.8")
        world.now += 30 * HOUR
    real, place, seen = scans.meta, 0, []

    def meta(db, name):
        if name.startswith(scans.FIRST):
            seen.append(name)
            if len(seen) == place:          # Just now the worker removes the oldest one.
                with world.store.write_connection() as other:
                    other.execute("DELETE FROM network_analysis_meta WHERE name=?", (oldest,))
        return real(db, name)
    monkeypatch.setattr(scans, "meta", meta)
    everything = len(world.list(**options))
    with world.store.connection() as db:
        oldest = scans._names(db)[-1]
        kept = real(db, oldest)
    for place in range(1, len(seen) + 1):
        seen.clear()
        assert len(world.list(**options)) in (everything - 1, everything)
        with world.store.write_connection() as db:
            scans.set_meta(db, oldest, kept)
