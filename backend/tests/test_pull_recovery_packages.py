"""The pulling node verifies a package before it publishes or confirms it, and loses nothing when its line breaks."""
from __future__ import annotations

from collections import namedtuple
from contextlib import closing
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import signal
import sqlite3
import subprocess
import sys
import time

import pytest

SCRIPTS = Path(__file__).parents[2] / "scripts"


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


puller = _load("pull_recovery_packages")
recovery = _load("recovery_package")

FAKE_SSH = '''#!/usr/bin/env python3
"""Stands in for ssh: sshd hands the last argument to the forced command.

Every request is written to a log. FAKE_SSH_RULES names a file with rules; the first one whose expression matches the
request and that was not used up yet says what goes wrong with it.
"""
import fcntl, importlib.util, io, json, os, re, signal, sys, time

request = sys.argv[-1]
rule = {}
if os.environ.get("FAKE_SSH_LOG"):
    with open(os.environ["FAKE_SSH_LOG"], "a") as log:
        fcntl.flock(log, fcntl.LOCK_EX)
        log.write(json.dumps({"request": request, "begin": time.monotonic(), "pid": os.getpid(), "argv": sys.argv[1:]}) + "\\n")
if os.environ.get("FAKE_SSH_RULES"):
    with open(os.environ["FAKE_SSH_RULES"], "r+") as rules:
        fcntl.flock(rules, fcntl.LOCK_EX)
        known = json.load(rules)
        for each in known:
            if each.get("times", 1) and re.search(each["match"], request):
                rule = dict(each)
                each["times"] = each.get("times", 1) - 1
                break
        rules.seek(0)
        rules.truncate()
        json.dump(known, rules)
if "say" in rule:
    sys.stderr.write(rule["say"])
    sys.stderr.flush()
if "exit" in rule and "after" not in rule:
    raise SystemExit(rule["exit"])
reply = os.environ.get("FAKE_SSH_LIST_REPLY")
if request == "list" and reply:
    sys.stdout.write(reply)
    raise SystemExit(0)
broken = os.environ.get("FAKE_SSH_FAIL_FETCH")
if broken and request.startswith("fetch ") and broken in request:
    sys.stderr.write("backup_export: the connection dropped\\n")
    raise SystemExit(255)
spec = importlib.util.spec_from_file_location("backup_export", os.environ["FAKE_SSH_HELPER"])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
command = ["--store", os.environ["FAKE_SSH_STORE"], "--peer", "nas", "--request", request]
if not rule:
    raise SystemExit(module.main(command))
real, sys.stdout = sys.stdout, io.TextIOWrapper(io.BytesIO())
code = module.main(command)
sys.stdout.flush()
data = sys.stdout.buffer.getvalue()
sys.stdout = real
if "hide" in rule:
    listing = json.loads(data)
    listing["packages"] = [entry for entry in listing["packages"] if entry["backup_id"] not in rule["hide"]]
    data = json.dumps(listing).encode()
if "flip" in rule:
    data = bytes([data[0] ^ 1]) + data[1:]
data += b"x" * rule.get("extra", 0)
step = rule.get("step", len(data) or 1)
end = rule.get("after", len(data))
for at in range(0, min(end, len(data)), step):
    os.write(1, data[at:min(at + step, end)])
    time.sleep(rule.get("pause", 0))
if "silent" in rule:
    time.sleep(rule["silent"])
raise SystemExit(rule.get("exit", code))
'''


def build(tmp_path: Path, label: str) -> None:
    assert recovery.main(["build", "--config", str(tmp_path / "package.json"), "--output-dir", str(tmp_path / "store"),
                          "--allow-unencrypted", "--label", label]) == 0


def deployment(tmp_path: Path, monkeypatch, cursor: str, labels: list[str]) -> dict:
    """A control node holding finished packages, reachable through a fake ssh."""
    live, state, store = tmp_path / "lib", tmp_path / "collector", tmp_path / "store"
    live.mkdir()
    state.mkdir()
    with closing(sqlite3.connect(live / "live.sqlite")) as database:
        database.execute("CREATE TABLE events (message TEXT)")
        database.execute("INSERT INTO events VALUES ('one')")
        database.commit()
    (state / "source.state.json").write_text(json.dumps({"cursor": cursor}), encoding="utf-8")
    config = tmp_path / "package.json"
    config.write_text(json.dumps({"host_id": "test-host", "components": [
        {"name": "collector", "kind": "state_dir", "path": str(state), "patterns": ["*.state.json"]},
        {"name": "telemetry", "kind": "sqlite", "path": str(live / "live.sqlite")}]}), encoding="utf-8")
    for label in labels:
        build(tmp_path, label)
    ssh = tmp_path / "fake-ssh"
    ssh.write_text(FAKE_SSH, encoding="utf-8")
    ssh.chmod(0o700)
    monkeypatch.setenv("FAKE_SSH_STORE", str(store))
    monkeypatch.setenv("FAKE_SSH_HELPER", str(SCRIPTS / "backup_export.py"))
    packages = sorted(path for path in store.iterdir() if path.name.startswith("rp-"))
    return {"store": store, "ssh": ssh, "destination": tmp_path / "node", "packages": packages}


@pytest.fixture
def control(tmp_path, monkeypatch) -> dict:
    return deployment(tmp_path, monkeypatch, "c1", ["generation 0", "generation 1"])


def pull(control: dict, *arguments: str, capsys, expect: int = 0) -> dict:
    code = puller.main(["--target", "backup@control", "--destination", str(control["destination"]),
                        "--ssh", str(control["ssh"]), "--patience", "0", *arguments])
    report = json.loads(capsys.readouterr().out)
    assert code == expect, report
    return report


def confirmations(package: Path) -> list[str]:
    directory = package / "confirmations"
    return sorted(path.stem for path in directory.iterdir()) if directory.is_dir() else []


def test_a_node_pulls_verifies_and_confirms_every_package(control, capsys):
    report = pull(control, capsys=capsys)
    assert report["ok"] is True and len(report["pulled"]) == 2 and report["failed"] == []
    for package in control["packages"]:
        copy = control["destination"] / package.name
        for name in ("manifest.json", "SHA256SUMS"):
            assert (copy / name).read_bytes() == (package / name).read_bytes()
        stored = json.loads((package / "manifest.json").read_text(encoding="utf-8"))["stored_object"]
        assert (copy / stored).read_bytes() == (package / stored).read_bytes()
        assert confirmations(package) == ["nas"]


def test_a_second_run_keeps_what_the_node_already_holds(control, capsys):
    pull(control, capsys=capsys)
    before = {path: path.stat().st_mtime_ns for path in control["destination"].rglob("*") if path.is_file()}
    report = pull(control, capsys=capsys)
    assert report["pulled"] == [] and sorted(report["skipped"]) == [path.name for path in control["packages"]]
    after = {path: path.stat().st_mtime_ns for path in control["destination"].rglob("*") if path.is_file()}
    assert before == after


def test_an_object_that_does_not_match_its_checksums_is_never_published(control, capsys):
    package = control["packages"][0]
    stored = json.loads((package / "manifest.json").read_text(encoding="utf-8"))["stored_object"]
    (package / stored).write_bytes((package / stored).read_bytes() + b"tampered")
    report = pull(control, "--keep-going", capsys=capsys, expect=1)
    assert [item["backup_id"] for item in report["failed"]] == [package.name]
    assert "SHA256SUMS" in report["failed"][0]["problem"]
    assert not (control["destination"] / package.name).exists()
    assert not list(control["destination"].glob(".*partial"))
    assert confirmations(package) == []
    # The healthy package in the same run still arrives.
    assert [item["backup_id"] for item in report["pulled"]] == [control["packages"][1].name]


def test_a_listing_that_names_a_path_is_refused_before_anything_is_written(control, capsys, monkeypatch):
    monkeypatch.setenv("FAKE_SSH_LIST_REPLY", json.dumps({"peer": "nas", "packages": [
        {"backup_id": "../../escape", "stored_object": "x.tar.zst", "files": ["x.tar.zst"],
         "sha256": "0" * 64}]}))
    report = pull(control, capsys=capsys, expect=1)
    assert "unusable backup id" in report["failed"][0]["problem"] and "error" not in report
    assert not control["destination"].exists() or list(control["destination"].iterdir()) == []


def test_a_listing_offering_a_file_name_with_a_path_is_refused(control, capsys, monkeypatch):
    monkeypatch.setenv("FAKE_SSH_LIST_REPLY", json.dumps({"peer": "nas", "packages": [
        {"backup_id": "rp-20260101T000000Z-abcdef12", "stored_object": "../../etc/passwd",
         "files": ["../../etc/passwd"], "sha256": "0" * 64}]}))
    report = pull(control, capsys=capsys, expect=1)
    assert "unusable object name" in report["failed"][0]["problem"]


def test_no_confirm_pulls_without_telling_the_control_node(control, capsys):
    report = pull(control, "--no-confirm", capsys=capsys)
    assert len(report["pulled"]) == 2
    assert all("confirmed" not in item for item in report["pulled"])
    assert all(confirmations(package) == [] for package in control["packages"])


def test_a_transfer_that_fails_stops_the_run_unless_told_to_continue(control, capsys, monkeypatch):
    monkeypatch.setenv("FAKE_SSH_FAIL_FETCH", control["packages"][0].name)
    report = pull(control, capsys=capsys, expect=1)
    assert report["pulled"] == [] and len(report["failed"]) == 1
    assert "error" in report
    report = pull(control, "--keep-going", capsys=capsys, expect=1)
    assert [item["backup_id"] for item in report["pulled"]] == [control["packages"][1].name]
    assert [item["backup_id"] for item in report["failed"]] == [control["packages"][0].name]
    assert confirmations(control["packages"][0]) == []
    assert confirmations(control["packages"][1]) == ["nas"]


# --- Parts, several connections and going on after a break -------------------------------------------------------------

Setup = namedtuple("Setup", "control package stored data log rules")


@pytest.fixture
def line(tmp_path, monkeypatch) -> Setup:
    """One package whose object has several parts, a log of all requests, and rules for what goes wrong."""
    control = deployment(tmp_path, monkeypatch, secrets.token_hex(60_000), ["large"])
    package, = control["packages"]
    stored = json.loads((package / "manifest.json").read_text(encoding="utf-8"))["stored_object"]
    log, rules = tmp_path / "requests.jsonl", tmp_path / "rules.json"
    rules.write_text("[]")
    monkeypatch.setenv("FAKE_SSH_LOG", str(log))
    monkeypatch.setenv("FAKE_SSH_RULES", str(rules))
    for name, value in {"PART": 8192, "START_GAP": 0, "FIRST_PAUSE": 0.05, "LAST_PAUSE": 0.1, "SAVE_SECONDS": 0}.items():
        monkeypatch.setattr(puller, name, value)
    data = (package / stored).read_bytes()
    assert len(data) > 5 * 8192
    return Setup(control, package, stored, data, log, rules)


def requests(line: Setup) -> list[str]:
    return [json.loads(row)["request"] for row in line.log.read_text().splitlines()] if line.log.exists() else []


def ranges(line: Setup) -> list[tuple[int, int]]:
    """Where every request for a part of the object began, and how much it asked for."""
    found = [request.split() for request in requests(line) if request.startswith(f"fetch {line.package.name} {line.stored} ")]
    return [(int(words[3]), int(words[4])) for words in found]


def break_it(line: Setup, *rules: dict) -> None:
    line.rules.write_text(json.dumps(rules))


def assert_complete(line: Setup) -> None:
    copy = line.control["destination"] / line.package.name
    assert (copy / line.stored).read_bytes() == line.data
    assert sorted(path.name for path in copy.iterdir()) == sorted(["manifest.json", "SHA256SUMS", line.stored])
    assert confirmations(line.package) == ["nas"]
    assert [path.name for path in line.control["destination"].iterdir()] == [line.package.name]


def test_an_object_is_fetched_in_parts_and_nothing_twice(line, capsys):
    report = pull(line.control, "--connections", "3", capsys=capsys)
    assert_complete(line)
    assert report["pulled"][0]["bytes"] == len(line.data) and report["pulled"][0]["kept_from_earlier_runs"] == 0
    assert sorted(ranges(line)) == [(at, min(8192, len(line.data) - at)) for at in range(0, len(line.data), 8192)]


@pytest.mark.parametrize("connections", [1, 3])
def test_no_more_connections_than_asked_for_work_at_the_same_time(line, capsys, connections):
    break_it(line, {"match": f"{line.stored} ", "times": 99, "step": 2048, "pause": 0.05})
    active, most = set(), 0
    original = puller.Stream

    class Watched(original):
        def __init__(self, *arguments):
            nonlocal most
            super().__init__(*arguments)
            active.add(self)
            most = max(most, sum(1 for stream in active if stream.process.poll() is None))

    puller.Stream = Watched
    try:
        pull(line.control, "--connections", str(connections), capsys=capsys)
    finally:
        puller.Stream = original
    assert_complete(line)
    # An answered connection may still be on its way out when the next one begins.
    assert connections <= most <= 2 * connections


def test_a_broken_connection_goes_on_at_its_last_byte(line, capsys):
    break_it(line, {"match": f"{line.stored} 8192 ", "after": 5000, "exit": 255, "say": "Connection reset by peer\n"},
             {"match": f"{line.stored} 13192 ", "after": 1, "exit": 255})
    pull(line.control, "--patience", "1", capsys=capsys)
    assert_complete(line)
    asked = ranges(line)
    assert (8192, 8192) in asked and (13192, 3192) in asked and (13193, 3191) in asked
    assert len(asked) == len(set(asked)) == -(-len(line.data) // 8192) + 2


def test_a_part_whose_connection_breaks_after_its_last_byte_is_complete(line, capsys):
    break_it(line, {"match": f"{line.stored} 0 ", "after": 8192, "exit": 255})
    pull(line.control, capsys=capsys)
    assert_complete(line)
    assert ranges(line).count((0, 8192)) == 1


def test_a_silent_connection_is_replaced(line, capsys, monkeypatch):
    monkeypatch.setattr(puller, "STALL_SECONDS", 1)
    break_it(line, {"match": f"{line.stored} 0 ", "after": 100, "silent": 60, "exit": 0})
    began = time.monotonic()
    pull(line.control, "--patience", "1", capsys=capsys)
    assert_complete(line)
    assert (100, 8092) in ranges(line) and time.monotonic() - began < 30


def test_what_has_arrived_is_kept_when_the_line_stays_dead(line, capsys):
    break_it(line, {"match": f"{line.stored} 0 ", "after": 3000, "exit": 255, "say": "client_loop: send disconnect\n"})
    report = pull(line.control, "--connections", "1", capsys=capsys, expect=1)
    assert "client_loop: send disconnect" in report["error"] and report["pulled"] == []
    assert [item["backup_id"] for item in report["failed"]] == [line.package.name]
    assert confirmations(line.package) == [] and not (line.control["destination"] / line.package.name).exists()
    line.log.unlink()
    report = pull(line.control, "--connections", "1", capsys=capsys)
    assert_complete(line)
    assert ranges(line)[0] == (3000, 5192) and report["pulled"][0]["kept_from_earlier_runs"] == 3000


def run_apart(line: Setup, *arguments: str, save: float = 0.05, **options) -> subprocess.Popen:
    """The program in a process of its own, as a timer starts it, with small parts."""
    code = ("import runpy, sys\n"
            "source = open(sys.argv[1]).read().replace('PART = 16 << 20', 'PART = 8192')\n"
            f"source = source.replace('SAVE_SECONDS = 15', 'SAVE_SECONDS = {save}').replace('START_GAP = 0.5', 'START_GAP = 0')\n"
            "source = source.replace('FIRST_PAUSE, LAST_PAUSE = 5, 300', 'FIRST_PAUSE, LAST_PAUSE = 0.1, 0.2')\n"
            "sys.argv = sys.argv[1:]\n"
            "exec(compile(source, sys.argv[0], 'exec'), {'__name__': '__main__'})\n")
    return subprocess.Popen([sys.executable, "-c", code, str(SCRIPTS / "pull_recovery_packages.py"), "--target", "backup@control",
                             "--destination", str(line.control["destination"]), "--ssh", str(line.control["ssh"]), *arguments],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, **options)


def wait_for_progress(line: Setup, at_least: int) -> list[int]:
    record = line.control["destination"] / f".{line.package.name}.parts.json"
    for _ in range(400):
        if record.exists() and sum(done := json.loads(record.read_text())["done"]) >= at_least:
            return done
        time.sleep(0.05)
    raise AssertionError("no progress was written down")


def hold(line: Setup, seconds: float, times: int = 99) -> None:
    """Connections that say nothing more after 4000 bytes, so that a run is still at work when the test needs it."""
    break_it(line, {"match": f"{line.stored} ", "times": times, "after": 4000, "silent": seconds, "exit": 255})


def wait_for_data(line: Setup, wanted: int) -> None:
    """Until so many right bytes are in the unfinished file, whether they were written down or not."""
    path = line.control["destination"] / f".{line.package.name}.parts" / line.stored
    for _ in range(400):
        here = path.read_bytes() if path.exists() else b""
        if sum(1000 for at in range(0, len(here), 1000) if here[at:at + 1000] == line.data[at:at + 1000] != b"") >= wanted:
            return
        time.sleep(0.05)
    raise AssertionError("the data has not arrived")


@pytest.mark.parametrize("damage", [False, True])
def test_a_killed_run_goes_on_where_it_was(line, capsys, damage):
    hold(line, 60)
    process = run_apart(line, "--connections", "2", start_new_session=True)
    try:
        done = wait_for_progress(line, 8000)
    finally:
        os.killpg(process.pid, signal.SIGKILL)  # With its connections: one that begins late would still write to the log.
        process.communicate()
    assert done == [4000, 4000] + [0] * (len(done) - 2)
    data = line.control["destination"] / f".{line.package.name}.parts" / line.stored
    if damage:  # After a power failure the file may hold anything where nothing was written down yet.
        content = bytearray(data.read_bytes())
        for part, known in enumerate(done):
            for at in range(part * 8192 + known, min((part + 1) * 8192, len(content))):
                content[at] = 0xEE
        data.write_bytes(content)
    break_it(line)
    line.log.unlink()
    report = pull(line.control, capsys=capsys)
    assert_complete(line)
    assert report["pulled"][0]["kept_from_earlier_runs"] == sum(done)
    assert sorted(ranges(line)) == [(part * 8192 + known, min(8192, len(line.data) - part * 8192) - known)
                                    for part, known in enumerate(done) if part * 8192 + known < min((part + 1) * 8192, len(line.data))]


@pytest.mark.parametrize("change", [
    lambda record: record.update(sha256="0" * 64), lambda record: record.update(bytes=record["bytes"] + 1),
    lambda record: record.update(part=4096), lambda record: record.update(object="other.tar.zst"),
    lambda record: record.update(format=2), lambda record: record.update(done=record["done"][:-1]),
    lambda record: record["done"].__setitem__(0, -1), lambda record: record["done"].__setitem__(0, 8193),
    lambda record: record["done"].__setitem__(0, 1.0), lambda record: record["done"].__setitem__(0, "1"),
    lambda record: record["done"].__setitem__(-1, 1), lambda record: record.update(done={}), lambda record: record.pop("done")])
def test_a_record_that_does_not_fit_is_not_believed(line, capsys, change):
    """In the last cases but two the file is shorter than the record says."""
    break_it(line, {"match": f"{line.stored} 0 ", "after": 3000, "exit": 255})
    pull(line.control, "--connections", "1", capsys=capsys, expect=1)
    path = line.control["destination"] / f".{line.package.name}.parts.json"
    record = json.loads(path.read_text())
    change(record)
    path.write_text(json.dumps(record))
    line.log.unlink()
    report = pull(line.control, capsys=capsys)
    assert_complete(line)
    assert report["pulled"][0]["kept_from_earlier_runs"] == 0 and (0, 8192) in ranges(line)


@pytest.mark.parametrize("text", ["", "[]", "null", "{", "7"])
def test_an_unreadable_record_is_not_believed(line, capsys, text):
    break_it(line, {"match": f"{line.stored} 0 ", "after": 3000, "exit": 255})
    pull(line.control, "--connections", "1", capsys=capsys, expect=1)
    (line.control["destination"] / f".{line.package.name}.parts.json").write_text(text)
    pull(line.control, capsys=capsys)
    assert_complete(line)


OLD = {"match": r"^fetch \S+ \S+ \d", "times": 99, "exit": 2, "say": "backup_export: request is not understood\n"}


def test_an_older_control_node_is_asked_for_the_whole_file(line, capsys):
    break_it(line, OLD)
    report = pull(line.control, capsys=capsys)
    assert_complete(line)
    assert requests(line).count(f"fetch {line.package.name} {line.stored}") == 1 and report["ok"]
    assert ranges(line) == [(0, 8192)]


def test_what_an_older_control_node_sent_counts_after_it_was_updated(line, capsys):
    whole = f"{line.stored}$"
    break_it(line, dict(OLD, times=1), {"match": whole, "after": 20000, "exit": 255})
    pull(line.control, "--patience", "1", capsys=capsys)
    assert_complete(line)
    fetched = [request for request in requests(line) if line.stored in request]
    assert fetched.count(f"fetch {line.package.name} {line.stored}") == 1
    assert (20000, 4576) in ranges(line)


def test_a_whole_file_that_is_sent_again_passes_over_what_is_here(line, capsys):
    whole = f"{line.stored}$"
    break_it(line, OLD, {"match": whole, "exit": 255}, {"match": whole, "after": 9000, "exit": 255},
             {"match": whole, "after": 20000, "exit": 255})
    pull(line.control, "--patience", "1", capsys=capsys)
    assert_complete(line)
    assert requests(line).count(f"fetch {line.package.name} {line.stored}") == 4


def test_a_whole_file_is_not_fetched_again_and_again_when_it_never_gets_further(line, capsys):
    whole = f"{line.stored}$"
    break_it(line, OLD, {"match": whole, "after": 9000, "exit": 255, "times": 99})
    report = pull(line.control, "--patience", "60", capsys=capsys, expect=1)
    assert requests(line).count(f"fetch {line.package.name} {line.stored}") == 2 and "error" in report
    break_it(line)
    assert pull(line.control, capsys=capsys)["pulled"][0]["kept_from_earlier_runs"] == 9000
    assert_complete(line)


def test_a_control_node_that_understands_nothing_ends_the_download(line, capsys):
    break_it(line, {"match": line.stored, "times": 99, "exit": 2, "say": "usage: something else\n"})
    report = pull(line.control, "--patience", "60", capsys=capsys, expect=1)
    assert "usage" in report["failed"][0]["problem"] and len([each for each in requests(line) if line.stored in each]) == 2


def test_a_wrong_byte_leaves_nothing_behind_and_the_next_run_begins_again(line, capsys):
    break_it(line, {"match": f"{line.stored} 8192 ", "flip": True})
    report = pull(line.control, capsys=capsys, expect=1)
    assert "does not match SHA256SUMS" in report["failed"][0]["problem"]
    assert confirmations(line.package) == [] and list(line.control["destination"].iterdir()) == []
    report = pull(line.control, capsys=capsys)
    assert_complete(line)
    assert report["pulled"][0]["kept_from_earlier_runs"] == 0


def test_more_than_was_asked_for_is_not_stored(line, capsys):
    break_it(line, {"match": f"{line.stored} 0 ", "extra": 5000})
    pull(line.control, capsys=capsys)
    assert_complete(line)


def test_less_than_was_asked_for_is_no_line_problem(line, capsys):
    break_it(line, {"match": f"{line.stored} 0 ", "after": 100, "exit": 0})
    report = pull(line.control, "--patience", "60", capsys=capsys, expect=1)
    assert "sent less than it announced" in report["failed"][0]["problem"]


@pytest.mark.parametrize("words", ["nas@control: Permission denied (publickey).", "Host key verification failed.",
                                   "Received disconnect: Too many authentication failures\nDisconnected from control"])
@pytest.mark.parametrize("where", ["^list", "0"])
def test_a_refused_key_is_not_tried_again(line, capsys, words, where):
    break_it(line, {"match": where if where == "^list" else f"{line.stored} ", "times": 99, "exit": 255, "say": words + "\n"})
    report = pull(line.control, "--patience", "60", capsys=capsys, expect=1)
    assert words.splitlines()[-1] in (report.get("error") or report["failed"][0]["problem"])
    assert requests(line).count("list") == 1 and len(ranges(line)) == (where == "0")


def test_a_dead_line_is_tried_by_one_connection_at_a_time_with_growing_pauses(line, capsys, monkeypatch):
    monkeypatch.setattr(puller, "FIRST_PAUSE", 0.2)
    monkeypatch.setattr(puller, "LAST_PAUSE", 0.8)
    break_it(line, {"match": f"{line.stored} ", "times": 4, "exit": 255, "say": "No route to host\n"})
    pull(line.control, "--patience", "1", capsys=capsys)
    assert_complete(line)
    begun = [json.loads(row)["begin"] for row in line.log.read_text().splitlines() if f"{line.stored} " in row]
    assert [later - sooner >= pause for sooner, later, pause in zip(begun, begun[1:], [0.2, 0.4, 0.8, 0.8], strict=False)] == [True] * 4
    assert ranges(line)[:5] == [(0, 8192)] * 5


def test_connections_that_die_together_count_as_one_broken_line(line, capsys, monkeypatch):
    monkeypatch.setattr(puller, "FIRST_PAUSE", 2)
    monkeypatch.setattr(puller, "LAST_PAUSE", 60)
    monkeypatch.setattr(puller, "QUIET_SECONDS", 1)
    break_it(line, {"match": f"{line.stored} ", "times": 4, "after": 100, "silent": 3, "exit": 255, "say": "Timeout\n"})
    pull(line.control, "--connections", "4", "--patience", "1", capsys=capsys)
    assert_complete(line)
    begun = [json.loads(row)["begin"] for row in line.log.read_text().splitlines() if f"{line.stored} " in row]
    assert begun[3] - begun[0] < 3  # All four were at work when the line died.
    assert begun[4] - begun[3] < 6  # Three seconds of silence and no long pause: 2 + 4 + 8 + 16 seconds would be wrong.


def test_one_failing_connection_does_not_slow_down_the_others(line, capsys, monkeypatch):
    monkeypatch.setattr(puller, "FIRST_PAUSE", 2)
    break_it(line, {"match": f"{line.stored} 8192 ", "exit": 255},
             {"match": f"{line.stored} ", "times": 99, "step": 1024, "pause": 0.05})
    pull(line.control, "--connections", "2", "--patience", "1", capsys=capsys)
    assert_complete(line)
    begun = [json.loads(row)["begin"] for row in line.log.read_text().splitlines() if f"{line.stored} " in row]
    assert begun[-1] - begun[0] > 1 and max(later - sooner for sooner, later in zip(begun, begun[1:], strict=False)) < 1.8


def test_short_requests_are_repeated_while_the_line_is_down(line, capsys):
    for request in ("^list", "manifest.json", "^ack"):
        line.rules.write_text(json.dumps(json.loads(line.rules.read_text()) + [
            {"match": request, "times": 2, "exit": 255, "say": "No route to host\n"}]))
    pull(line.control, "--patience", "1", capsys=capsys)
    assert_complete(line)
    assert [sum(1 for request in requests(line) if request.startswith(word)) for word in ("list", "ack")] == [4, 3]


def test_an_endless_reply_is_refused(line, capsys, monkeypatch):
    monkeypatch.setattr(puller, "SHORT_REPLY", 1000)
    break_it(line, {"match": "^list", "extra": 5000})
    assert "too long" in pull(line.control, capsys=capsys, expect=1)["error"]


def test_a_package_that_does_not_fit_on_this_machine_is_refused_before_it_is_fetched(line, capsys, monkeypatch):
    usage = namedtuple("usage", "total used free")
    monkeypatch.setattr(puller.shutil, "disk_usage", lambda path: usage(10**9, 0, puller.RESERVE + len(line.data) - 1))
    report = pull(line.control, capsys=capsys, expect=1)
    assert "free space" in report["failed"][0]["problem"] and ranges(line) == []
    monkeypatch.setattr(puller.shutil, "disk_usage", lambda path: usage(10**9, 0, puller.RESERVE + len(line.data)))
    pull(line.control, capsys=capsys)
    assert_complete(line)


def test_only_one_run_works_at_a_time(line, capsys):
    line.control["destination"].mkdir()
    handle = os.open(line.control["destination"], os.O_RDONLY)
    try:
        fcntl.flock(handle, fcntl.LOCK_EX)
        report = pull(line.control, capsys=capsys, expect=1)
    finally:
        os.close(handle)
    assert "another run is still at work" in report["error"] and requests(line) == []
    pull(line.control, capsys=capsys)
    assert_complete(line)


def test_a_package_that_was_finished_during_the_run_is_fetched_as_well(line, capsys, tmp_path):
    build(tmp_path, "later")
    capsys.readouterr()
    later = next(path.name for path in line.control["store"].iterdir() if path.name.startswith("rp-") and path != line.package)
    break_it(line, {"match": "^list", "hide": [later]})
    report = pull(line.control, capsys=capsys)
    assert [item["backup_id"] for item in report["pulled"]] == [line.package.name, later]
    assert requests(line).count("list") == 3


def test_a_copy_is_read_again_before_a_late_confirmation(line, capsys):
    pull(line.control, "--no-confirm", capsys=capsys)
    copy = line.control["destination"] / line.package.name / line.stored
    sums = copy.with_name("SHA256SUMS")
    right = sums.read_text()
    copy.write_bytes(bytes([line.data[0] ^ 1]) + line.data[1:])
    for listed in (right, right.replace(hashlib.sha256(line.data).hexdigest(), puller.digest_file(copy))):
        sums.write_text(listed)  # The second one fits the wrong object, but the control node offers another one.
        report = pull(line.control, capsys=capsys, expect=1)
        assert "damaged" in report["failed"][0]["problem"] and confirmations(line.package) == [] and copy.exists()
    sums.write_text(right)
    copy.write_bytes(line.data[:-1])
    report = pull(line.control, capsys=capsys, expect=1)
    assert "no complete copy" in report["failed"][0]["problem"] and confirmations(line.package) == [] and copy.exists()
    copy.write_bytes(line.data)
    report = pull(line.control, capsys=capsys)
    assert report["skipped"] == [line.package.name] and confirmations(line.package) == ["nas"]


@pytest.mark.parametrize("damage, problem", [("nonsense", "malformed"), ("no text", "malformed"), ("empty object", "unusable size"),
                                             ("no digest", "unusable digest"), ("other id", "unusable backup id")])
def test_one_bad_package_does_not_keep_the_others_from_being_fetched(control, capsys, damage, problem):
    package, manifest = control["packages"][0], control["packages"][0] / "manifest.json"
    content = json.loads(manifest.read_text(encoding="utf-8"))
    if damage == "nonsense":
        (package / "SHA256SUMS").write_text("nonsense\n", encoding="utf-8")
    elif damage == "no text":
        (package / "SHA256SUMS").write_bytes(b"\xff" + (package / "SHA256SUMS").read_bytes()[1:])
    elif damage == "empty object":
        (package / content["stored_object"]).write_bytes(b"")
    else:
        changed = {"archive": None, "encryption": None} if damage == "no digest" else {"backup_id": "../x"}
        manifest.write_text(json.dumps({**content, **changed}), encoding="utf-8")
    report = pull(control, capsys=capsys, expect=1)
    assert [item["backup_id"] for item in report["pulled"]] == [control["packages"][1].name]
    assert [problem in item["problem"] for item in report["failed"]] == [True] and "error" not in report
    assert confirmations(package) == [] and confirmations(control["packages"][1]) == ["nas"]


def test_everything_is_on_the_disk_before_the_control_node_hears_of_it(line, capsys, monkeypatch):
    events = []
    real_sync, real_replace, real_stream = os.fsync, os.replace, puller.Stream

    def sync(handle):
        events.append(("sync", os.readlink(f"/proc/self/fd/{handle}")))
        real_sync(handle)

    def replace(old, new):
        events.append(("rename", str(new)))
        real_replace(old, new)

    monkeypatch.setattr(puller.os, "fsync", sync)
    monkeypatch.setattr(puller.os, "replace", replace)
    monkeypatch.setattr(puller, "Stream", lambda args, request: events.append(("ask", request)) or real_stream(args, request))
    pull(line.control, capsys=capsys)
    destination = line.control["destination"]
    parts, final = destination / f".{line.package.name}.parts", destination / line.package.name
    receipt = next(n for n, event in enumerate(events) if event[1].startswith("ack "))
    published = events.index(("rename", str(final)))
    last_part = max(n for n, event in enumerate(events) if event[1].startswith(f"fetch {line.package.name} {line.stored} "))
    assert last_part < events.index(("sync", str(parts / line.stored)), last_part) < published
    assert last_part < events.index(("sync", str(parts)), last_part) < published
    # The record of the progress must never be ahead of the bytes that it counts, nor be written halfway.
    record = destination / f".{line.package.name}.parts.json"
    written = [n for n, event in enumerate(events) if event == ("rename", str(record))]
    assert written and all(events[n - 2:n] == [("sync", str(parts / line.stored)), ("sync", str(record.with_name(f".{record.name}.tmp")))]
                           for n in written)
    assert published < events.index(("sync", str(destination)), published) < receipt


@pytest.mark.parametrize("number", [signal.SIGTERM, signal.SIGINT, signal.SIGHUP])
def test_a_stopped_run_writes_down_what_it_has(line, capsys, number):
    hold(line, 60)
    # Nothing is written down before the end. A shell that starts the tests in the background lets them ignore SIGINT.
    process = run_apart(line, "--connections", "2", save=1000, preexec_fn=lambda: signal.signal(number, signal.SIG_DFL))
    try:
        wait_for_data(line, 6000)
        process.send_signal(number)
        out, _ = process.communicate(timeout=20)
    finally:
        process.kill()
    report = json.loads(out)
    assert process.returncode == 1 and signal.Signals(number).name in report["error"] and "goes on from here" in report["error"]
    kept = sum(wait_for_progress(line, 1))
    assert kept >= 6000
    break_it(line)
    assert pull(line.control, capsys=capsys)["pulled"][0]["kept_from_earlier_runs"] == kept
    assert_complete(line)


def test_a_closed_terminal_does_not_stop_a_run_that_was_started_with_nohup(line):
    hold(line, 3, times=2)
    process = run_apart(line, "--connections", "2", preexec_fn=lambda: signal.signal(signal.SIGHUP, signal.SIG_IGN))
    try:
        wait_for_progress(line, 1000)
        process.send_signal(signal.SIGHUP)
        out, _ = process.communicate(timeout=60)
    finally:
        process.kill()
    assert process.returncode == 0 and json.loads(out)["ok"]
    assert_complete(line)


def test_beginnings_of_packages_that_are_no_longer_offered_are_removed_after_a_week(line, capsys):
    destination = line.control["destination"]
    destination.mkdir()
    old, fresh = "rp-20260101T000000Z-aaaaaaaa", "rp-20260101T000000Z-bbbbbbbb"
    for name in (old, fresh, "notes"):
        (destination / f".{name}.parts").mkdir()
        (destination / f".{name}.parts" / "data").write_text("x")
        (destination / f".{name}.parts.json").write_text("{}")
    unfinished = "rp-20260101T000000Z-dddddddd"  # Its folder was made a week ago, but data still came yesterday.
    (destination / f".{unfinished}.parts").mkdir()
    (destination / f".{unfinished}.parts" / "data").write_text("x")
    kept = destination / "rp-20250101T000000Z-cccccccc"
    kept.mkdir()
    for name in (old, "notes"):
        for path in (destination / f".{name}.parts" / "data", destination / f".{name}.parts"):
            os.utime(path, (1, 1))
    os.utime(destination / f".{unfinished}.parts", (1, 1))
    pull(line.control, capsys=capsys)
    assert not (destination / f".{old}.parts").exists() and not (destination / f".{old}.parts.json").exists()
    assert all((destination / f".{name}.parts" / "data").exists() for name in (fresh, unfinished, "notes")) and kept.is_dir()


def test_what_an_earlier_version_left_behind_is_removed_unless_it_is_still_at_work(line, capsys):
    left = line.control["destination"] / f".{line.package.name}.partial"
    left.mkdir(parents=True)
    (left / line.stored).write_bytes(b"beginning")
    pull(line.control, capsys=capsys)
    assert left.exists() and confirmations(line.package) == ["nas"]
    for path in (left / line.stored, left):
        os.utime(path, (time.time() - 4000,) * 2)
    assert pull(line.control, capsys=capsys)["pulled"] == []  # The package is complete, and still the rest of it goes.
    assert_complete(line)


def test_a_beginning_that_cannot_be_removed_does_not_stop_the_run(line, capsys, monkeypatch):
    left = line.control["destination"] / ".rp-20260101T000000Z-aaaaaaaa.partial"
    left.mkdir(parents=True)
    os.utime(left, (1, 1))
    (left.parent / ".rp-20260101T000000Z-bbbbbbbb.parts").write_bytes(b"")  # Not even a directory.

    def refuse(path):
        raise PermissionError(13, "Permission denied", str(path))

    monkeypatch.setattr(puller.shutil, "rmtree", refuse)
    pull(line.control, capsys=capsys)
    assert left.exists() and confirmations(line.package) == ["nas"]


def test_own_ssh_options_come_first_and_connections_are_not_shared(line, capsys):
    pull(line.control, "--ssh-option=-oServerAliveInterval=7", capsys=capsys)
    for row in line.log.read_text().splitlines():
        words = json.loads(row)["argv"]
        assert words.index("-oServerAliveInterval=7") < words.index("ServerAliveInterval=20")
        assert "ControlMaster=no" in words and "ControlPath=none" in words and "BatchMode=yes" in words
        assert "LogLevel=INFO" in words  # The program reads what ssh says; the settings of this machine must not hide it.
        assert words[-2] == "backup@control"


def test_much_noise_on_the_side_does_not_stop_a_connection(line, capsys):
    break_it(line, {"match": f"{line.stored} 0 ", "say": "x" * 1_000_000 + "\n", "exit": 0, "after": 99999})
    pull(line.control, "--patience", "1", capsys=capsys)
    assert_complete(line)


def test_the_listing_must_give_a_usable_size(control, capsys, monkeypatch):
    entry = {"backup_id": "rp-20260101T000000Z-abcdef12", "stored_object": "x.tar.zst", "files": ["x.tar.zst"], "sha256": "0" * 64}
    for size in (None, 0, -1, "5", 1.5, True, 1 << 50):
        monkeypatch.setenv("FAKE_SSH_LIST_REPLY", json.dumps({"packages": [dict(entry, stored_bytes=size)]}))
        assert "unusable size" in pull(control, capsys=capsys, expect=1)["failed"][0]["problem"]


def test_the_digest_is_that_of_the_whole_file(tmp_path):
    path = tmp_path / "file"
    path.write_bytes(secrets.token_bytes(3_000_000))
    assert puller.digest_file(path) == hashlib.sha256(path.read_bytes()).hexdigest()


# --- Damaged packages, damaged copies and troubles of this machine -----------------------------------------------------


def listed(package: Path, **changes) -> str:
    """What the control node says about a package, with changes."""
    manifest = json.loads((package / "manifest.json").read_text(encoding="utf-8"))
    entry = {"backup_id": package.name, "stored_object": manifest["stored_object"], "sha256": manifest["archive"]["sha256"],
             "stored_bytes": manifest["archive"]["bytes"], "files": ["manifest.json", "SHA256SUMS", manifest["stored_object"]]}
    return json.dumps({"packages": [{**entry, **changes}]})


@pytest.mark.parametrize("damage", ["manifest", "damaged line", "no checksums", "not offered", "other digest"])
def test_a_package_whose_small_files_do_not_fit_is_neither_published_nor_confirmed(line, capsys, monkeypatch, damage):
    if damage == "manifest":
        with (line.package / "manifest.json").open("a") as file:
            file.write(" ")
    elif damage == "damaged line":
        sums = line.package / "SHA256SUMS"
        sums.write_text("".join(row + "\n" if "manifest" not in row else "x" + row[1:] + "\n" for row in sums.read_text().splitlines()))
    elif damage == "no checksums":
        (line.package / "SHA256SUMS").unlink()
    elif damage == "not offered":
        monkeypatch.setenv("FAKE_SSH_LIST_REPLY", listed(line.package, files=["SHA256SUMS", line.stored]))
    else:
        monkeypatch.setenv("FAKE_SSH_LIST_REPLY", listed(line.package, sha256="0" * 64))
    report = pull(line.control, capsys=capsys, expect=1)
    assert "SHA256SUMS" in report["failed"][0]["problem"] or "not offered" in report["failed"][0]["problem"]
    assert ranges(line) == [] and confirmations(line.package) == [] and not (line.control["destination"] / line.package.name).exists()


@pytest.mark.parametrize("change", [{"files": ["../../escape"]}, {"files": [".profile"]}, {"files": ["manifest.json"]}, {"files": None}, {"sha256": None}, {"sha256": "0" * 63}])
def test_a_list_with_unusable_names_or_digests_is_refused(line, capsys, monkeypatch, change):
    if change.get("files") in (["../../escape"], [".profile"]):
        change = {"files": [*change["files"], "manifest.json", "SHA256SUMS", line.stored]}
    monkeypatch.setenv("FAKE_SSH_LIST_REPLY", listed(line.package, **change))
    report = pull(line.control, capsys=capsys, expect=1)
    assert "listing" in (report.get("error") or report["failed"][0]["problem"]) and requests(line) == ["list"]


def test_a_manifest_that_changed_since_the_earlier_run_is_fetched_again(line, capsys):
    break_it(line, {"match": f"{line.stored} 0 ", "after": 3000, "exit": 255})
    pull(line.control, "--connections", "1", capsys=capsys, expect=1)
    manifest = (line.package / "manifest.json").read_text() + " "
    (line.package / "manifest.json").write_text(manifest)
    sums = (line.package / "SHA256SUMS").read_text().splitlines()
    (line.package / "SHA256SUMS").write_text("".join(f"{hashlib.sha256(manifest.encode()).hexdigest()}  manifest.json\n" if "manifest" in row else row + "\n" for row in sums))
    assert pull(line.control, capsys=capsys)["pulled"][0]["kept_from_earlier_runs"] == 3000
    assert_complete(line)
    assert (line.control["destination"] / line.package.name / "manifest.json").read_text() == manifest


def test_the_lock_is_held_as_long_as_the_run_is_at_work(line, capsys):
    hold(line, 3, times=2)
    process = run_apart(line, "--connections", "2")
    try:
        wait_for_progress(line, 1)
        assert "another run is still at work" in pull(line.control, capsys=capsys, expect=1)["error"]
        out, _ = process.communicate(timeout=60)
    finally:
        process.kill()
    assert json.loads(out)["ok"]
    assert_complete(line)


def test_a_beginning_older_than_a_week_goes_on_when_the_package_is_still_offered(line, capsys):
    break_it(line, {"match": f"{line.stored} 0 ", "after": 3000, "exit": 255})
    pull(line.control, "--connections", "1", capsys=capsys, expect=1)
    parts = line.control["destination"] / f".{line.package.name}.parts"
    for path in (*parts.iterdir(), parts):
        os.utime(path, (1, 1))
    assert pull(line.control, capsys=capsys)["pulled"][0]["kept_from_earlier_runs"] == 3000


def test_only_the_missing_part_needs_room(line, capsys, monkeypatch):
    break_it(line, {"match": f"{line.stored} 0 ", "after": 3000, "exit": 255})
    pull(line.control, "--connections", "1", capsys=capsys, expect=1)
    usage = namedtuple("usage", "total used free")
    monkeypatch.setattr(puller.shutil, "disk_usage", lambda path: usage(10**9, 0, puller.RESERVE + len(line.data) - 3000))
    pull(line.control, capsys=capsys)
    assert_complete(line)


def test_a_run_that_ends_while_it_publishes_does_not_begin_again(line, capsys):
    real = os.replace

    def replace(old, new):
        if Path(new).name == line.package.name:
            raise OSError("ended here")
        real(old, new)

    puller.os.replace = replace
    try:
        pull(line.control, capsys=capsys, expect=1)
    finally:
        puller.os.replace = real
    assert pull(line.control, capsys=capsys)["pulled"][0]["kept_from_earlier_runs"] == len(line.data)
    assert_complete(line)


def test_a_silent_short_request_is_given_up(line, capsys, monkeypatch):
    monkeypatch.setattr(puller, "STALL_SECONDS", 1)
    break_it(line, {"match": "^list", "after": 1, "silent": 60, "exit": 0})
    began = time.monotonic()
    pull(line.control, "--patience", "1", capsys=capsys)
    assert_complete(line)
    assert time.monotonic() - began < 30


def test_a_short_reply_that_breaks_off_is_not_taken_for_the_whole(line, capsys):
    whole = (line.package / "SHA256SUMS").read_bytes()
    break_it(line, {"match": "SHA256SUMS$", "after": whole.index(b"\n") + 1, "exit": 255, "say": "Connection reset\n"})
    pull(line.control, "--patience", "1", capsys=capsys)
    assert_complete(line)
    assert (line.control["destination"] / line.package.name / "SHA256SUMS").read_bytes() == whole


def test_a_refused_receipt_is_reported(line, capsys):
    break_it(line, {"match": "^ack", "exit": 2, "say": "backup_export: Permission denied\n"})
    report = pull(line.control, capsys=capsys, expect=1)
    assert "ack failed" in report["failed"][0]["problem"] and "confirmed" not in report["pulled"][0]
    pull(line.control, capsys=capsys)
    assert_complete(line)


def test_a_copy_that_is_confirmed_is_not_confirmed_again(line, capsys):
    pull(line.control, capsys=capsys)
    pull(line.control, capsys=capsys)
    assert sum(request.startswith("ack ") for request in requests(line)) == 1


def test_trouble_with_the_disk_at_one_package_does_not_keep_the_others_from_being_fetched(control, capsys, monkeypatch):
    real, first = os.pwrite, json.loads((control["packages"][0] / "manifest.json").read_text())["stored_object"]

    def pwrite(file, *rest):
        if os.readlink(f"/proc/self/fd/{file}").endswith(first):
            raise OSError(28, "No space left on device")
        return real(file, *rest)

    monkeypatch.setattr(puller.os, "pwrite", pwrite)
    report = pull(control, capsys=capsys, expect=1)
    assert [item["backup_id"] for item in report["pulled"]] == [control["packages"][1].name]
    assert "No space left" in report["failed"][0]["problem"]


def test_a_second_signal_does_not_cut_the_writing_short(line):
    hold(line, 60)
    process = run_apart(line, "--connections", "2", save=1000)
    try:
        wait_for_data(line, 6000)
        for number in [signal.SIGTERM] * 20:
            process.send_signal(number)
            time.sleep(0.002)
        out, _ = process.communicate(timeout=20)
    finally:
        process.kill()
    assert "goes on from here" in json.loads(out)["error"] and sum(wait_for_progress(line, 1)) >= 6000


def test_a_copy_is_synced_and_read_from_the_disk_before_a_late_confirmation(line, capsys, monkeypatch):
    pull(line.control, "--no-confirm", capsys=capsys)
    copy, events = line.control["destination"] / line.package.name / line.stored, []
    real_sync, real_advise, real_stream = os.fsync, os.posix_fadvise, puller.Stream

    def note(what, handle):
        events.append((what, os.readlink(f"/proc/self/fd/{handle}")))

    monkeypatch.setattr(puller.os, "fsync", lambda handle: note("sync", handle) or real_sync(handle))
    monkeypatch.setattr(puller.os, "posix_fadvise", lambda handle, *rest: note("forget", handle) or real_advise(handle, *rest))
    monkeypatch.setattr(puller, "Stream", lambda args, request: events.append(("ask", request.split()[0])) or real_stream(args, request))
    pull(line.control, capsys=capsys)
    order = [events.index(event) for event in [("sync", str(copy)), ("forget", str(copy)), ("ask", "ack")]]
    assert order == sorted(order)


def test_a_part_that_lacks_one_byte_is_missing(tmp_path):
    size, record = puller.PART + 5, tmp_path / "record"
    with (tmp_path / "x").open("wb") as file:
        file.truncate(size - 1)
    record.write_text(json.dumps({"format": 1, "object": "x", "sha256": "0" * 64, "bytes": size, "part": puller.PART, "done": [puller.PART - 1, 4]}))
    entry = {"backup_id": "x", "stored_object": "x", "sha256": "0" * 64, "stored_bytes": size}
    assert puller.Download(entry, tmp_path / "x", record).missing() == [0, 1]


def test_what_is_left_of_a_longer_object_is_cut_away(line, capsys):
    parts = line.control["destination"] / f".{line.package.name}.parts"
    parts.mkdir(parents=True)
    (parts / line.stored).write_bytes(line.data + b"more")
    pull(line.control, capsys=capsys)
    assert_complete(line)


def test_leftover_temporary_files_are_not_published(line, capsys):
    parts = line.control["destination"] / f".{line.package.name}.parts"
    parts.mkdir(parents=True)
    (parts / ".other.json.tmp").write_bytes(b"x")
    pull(line.control, capsys=capsys)
    assert_complete(line)


def test_nobody_else_can_read_the_copies(line, capsys):
    before = os.umask(0o022)
    try:
        pull(line.control, capsys=capsys)
    finally:
        os.umask(before)
    assert [path.name for path in line.control["destination"].rglob("*") if path.stat().st_mode & 0o077] == []


def test_a_log_that_cannot_be_written_does_not_stop_the_run(line, capsys, monkeypatch):
    class Full:
        def write(self, text):
            raise OSError(28, "No space left on device")

        def flush(self):
            pass

        def isatty(self):
            return False

    monkeypatch.setattr(puller.sys, "stderr", Full())
    pull(line.control, capsys=capsys)
    assert_complete(line)


@pytest.mark.parametrize("name", ["manifest.json", "SHA256SUMS"])
def test_a_late_confirmation_needs_every_file_of_the_package(line, capsys, name):
    pull(line.control, "--no-confirm", capsys=capsys)
    copy = line.control["destination"] / line.package.name / name
    data = copy.read_bytes()
    for content in (b"", data.replace(b"a", b"b"), None):
        copy.unlink()
        if content is not None:
            copy.write_bytes(content)
        assert "damaged" in pull(line.control, capsys=capsys, expect=1)["failed"][0]["problem"]
        assert confirmations(line.package) == []
        copy.touch()
    copy.write_bytes(data)
    pull(line.control, capsys=capsys)
    assert_complete(line)


def test_nothing_is_written_down_after_a_failed_sync(line, capsys, monkeypatch):
    """The next sync of the same file succeeds, although the bytes have never reached the disk."""
    real, failed = os.fsync, []

    def sync(handle):
        if not failed and os.readlink(f"/proc/self/fd/{handle}").endswith(line.stored):
            failed.append(handle)
            raise OSError(5, "Input/output error")
        real(handle)

    monkeypatch.setattr(puller.os, "fsync", sync)
    assert "Input/output error" in pull(line.control, capsys=capsys, expect=1)["failed"][0]["problem"]
    assert failed and not (line.control["destination"] / f".{line.package.name}.parts.json").exists()
    pull(line.control, capsys=capsys)
    assert_complete(line)


def test_a_record_that_was_not_believed_cannot_be_believed_later(tmp_path):
    entry = {"backup_id": "x", "stored_object": "x", "sha256": "0" * 64, "stored_bytes": 100}
    record = tmp_path / "record"
    record.write_text(json.dumps({"format": 1, "object": "x", "sha256": "0" * 64, "bytes": 100, "part": puller.PART, "done": [90]}))
    download = puller.Download(entry, tmp_path / "x", record)  # The file is empty: the record is ahead of it.
    os.pwrite(download.file, b"y" * 95, 0)
    os.close(download.file)  # Killed before anything new was written down.
    assert puller.Download(entry, tmp_path / "x", record).have == 0


@pytest.mark.parametrize("extra", [[], ["--keep-going"]])
def test_a_refused_key_ends_the_run_and_not_only_one_package(control, capsys, tmp_path, monkeypatch, extra):
    log, rules = tmp_path / "requests.jsonl", tmp_path / "rules.json"
    rules.write_text(json.dumps([{"match": "^fetch", "times": 99, "exit": 255, "say": "nas@control: Permission denied (publickey).\n"}]))
    monkeypatch.setenv("FAKE_SSH_LOG", str(log))
    monkeypatch.setenv("FAKE_SSH_RULES", str(rules))
    report = pull(control, *extra, capsys=capsys, expect=1)
    assert [json.loads(row)["request"].split()[0] for row in log.read_text().splitlines()] == ["list", "fetch"]
    assert "Permission denied" in report["error"] and len(report["failed"]) == 1


@pytest.mark.parametrize("after", ["debug1: Exit status 2", "Bytes per second: sent 1000.0, received 1000.0"])
def test_an_older_control_node_is_recognised_whatever_ssh_adds(line, capsys, after):
    break_it(line, dict(OLD, say=OLD["say"] + after + "\n"))
    pull(line.control, capsys=capsys)
    assert_complete(line)


def test_the_last_line_of_the_log_says_how_the_run_ended(line, tmp_path):
    def last_line() -> str:
        with (tmp_path / "log").open("ab") as log:
            process = subprocess.run([sys.executable, str(SCRIPTS / "pull_recovery_packages.py"), "--target", "backup@control", "--patience", "0",
                                      "--destination", str(line.control["destination"]), "--ssh", str(line.control["ssh"])], stdout=log, stderr=log)
        return f"{process.returncode} " + (tmp_path / "log").read_text().splitlines()[-1].partition(" ")[2]

    break_it(line, {"match": "^list", "exit": 255, "say": "No route to host\n"})
    assert last_line() == "1 finished with trouble: list failed: No route to host"
    break_it(line, {"match": "SHA256SUMS", "exit": 2, "say": "backup_export: unknown file\n"})
    assert last_line() == "1 finished with trouble: fetching SHA256SUMS failed: backup_export: unknown file"
    assert last_line() == "0 finished: 1 fetched, everything is right"
