"""What the backup account records for the console about recovery packages, and nothing more."""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timedelta, timezone
from inspect import signature
import io
import json
import os
from pathlib import Path
import secrets
import shlex
import shutil
import sqlite3
import subprocess
import sys
from types import SimpleNamespace

import pytest

SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"
UNITS = SCRIPTS.parent / "deploy" / "systemd"
sys.path.insert(0, str(SCRIPTS))
import backup_export as export  # noqa: E402
import offsite_status  # noqa: E402
import recovery_package as recovery  # noqa: E402

from app.telemetry import notifications  # noqa: E402

SEALED = {"bytes": 9, "sha256": "b2" * 32}


@pytest.fixture
def store(tmp_path):
    directory = tmp_path / "packages"
    directory.mkdir()
    return directory


@pytest.fixture
def output(tmp_path):
    directory = tmp_path / "status"
    directory.mkdir()
    return directory / "recovery.json"


def package(store, hours, *, now=None, captured=30, confirmed=False, **changes):
    """A published package with synthetic bytes, and its creation time."""
    created = (now or datetime.now(timezone.utc)) - timedelta(hours=hours)
    backup_id = created.strftime("rp-%Y%m%dT%H%M%SZ-") + secrets.token_hex(4)
    directory = store / backup_id
    (directory / "confirmations").mkdir(parents=True)
    (directory / f"{backup_id}.tar.zst.gpg").write_bytes(b"synthetic")
    (directory / "manifest.json").write_text(json.dumps({
        "manifest_version": 1, "backup_id": backup_id, "stored_object": f"{backup_id}.tar.zst.gpg", "components": [],
        "created_at": created.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "archive": {"bytes": 20, "sha256": "a1" * 32, "captured_bytes": captured}, "encryption": SEALED, **changes}))
    if confirmed:
        confirm(directory)
    return directory, int(created.timestamp())


def confirm(directory, **changes):
    path = directory / "confirmations" / "nas.json"
    path.write_text(json.dumps({"peer": "nas", "backup_id": directory.name, "sha256": SEALED["sha256"], **changes}))
    return path


def record(store, output):
    assert offsite_status.main(["--store", str(store), "--output", str(output)]) == 0
    return json.loads(output.read_text())


def test_record_of_packages_made_by_the_real_tools_satisfies_the_console(tmp_path, store, output, monkeypatch, capsys):
    with closing(sqlite3.connect(tmp_path / "live.sqlite")) as database:
        database.execute("CREATE TABLE events (message TEXT)")
    config = tmp_path / "package.json"
    config.write_text(json.dumps({"host_id": "test-host", "components": [
        {"name": "telemetry", "kind": "sqlite", "path": str(tmp_path / "live.sqlite")}]}))
    # The export refuses a store below a world-writable directory, as every temporary one is.
    monkeypatch.setattr(export, "secure_directory", lambda path: path)
    now = datetime.now(timezone.utc)
    built = []
    for hours in (30, 6):
        created = (now - timedelta(hours=hours)).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        monkeypatch.setattr(recovery, "utc_now", lambda created=created: created)
        assert recovery.main(["build", "--config", str(config), "--output-dir", str(store),
                              "--allow-unencrypted"]) == 0
        built.append(int((now - timedelta(hours=hours)).timestamp()))
        if hours == 30:
            older, = store.iterdir()
            digest = json.loads((older / "manifest.json").read_text())["archive"]["sha256"]
            assert export.main(["--store", str(store), "--peer", "nas",
                                "--request", f"ack {older.name} {digest}"]) == 0
    capsys.readouterr()
    assert recovery.main(["list", str(store)]) == 0
    newest = max(json.loads(capsys.readouterr().out)["packages"], key=lambda row: row["created_at"])
    assert newest["captured_bytes"] > newest["stored_bytes"] > 0
    expected = {"format": "riskops-offsite-status-v1", "newest_confirmed_at": built[0], "newest_package_at": built[1],
                "newest_captured_bytes": newest["captured_bytes"], "newest_stored_bytes": newest["stored_bytes"],
                "packages": 2, "unreadable": 0}
    status = record(store, output)
    assert status.pop("checked_at") >= int(now.timestamp()) and status == expected
    # Rotation removes the confirmed package. The node still holds its copy, and the console still counts it.
    assert recovery.main(["prune", str(store), "--keep", "1", "--require-confirmations", "1", "--apply"]) == 0
    assert not older.exists()
    status = record(store, output)
    assert {**expected, "packages": 1} == {name: status[name] for name in expected}
    _, *checks = notifications.monitor_health(tmp_path, [], now.timestamp() + 60, offsite_status=output,
                                              disk_usage=lambda _: SimpleNamespace(total=2 ** 40, free=2 ** 39))
    assert [(check["key"], check["status"], check.get("newest")) for check in checks] == [
        ("recovery-package", "ok", built[1]), ("offsite", "ok", built[0]), ("package-room", "ok", None)]


@pytest.mark.parametrize("spoil", [
    lambda directory: confirm(directory, sha256="c3" * 32),
    lambda directory: confirm(directory, sha256="a1" * 32),  # The archive before encryption is not the stored object.
    lambda directory: confirm(directory, backup_id="rp-20260101T000000Z-deadbeef"),
    lambda directory: confirm(directory, peer=None),
    lambda directory: confirm(directory).write_text("{"),
    lambda directory: confirm(directory).write_text("[" * 200000),
    lambda directory: confirm(directory).write_bytes(b"\xff\xfe"),
    lambda directory: confirm(directory).rename(directory / "confirmations" / ".nas.partial.tmp"),
    lambda directory: (directory / "confirmations" / "nas.json").symlink_to(confirm(directory).rename(directory / "x")),
], ids=["other digest", "digest before encryption", "other package", "no peer", "cut short", "nested too deeply",
        "not text", "unfinished", "link"])
def test_only_a_valid_confirmation_of_the_stored_object_counts(store, output, spoil):
    _, confirmed = package(store, 48, confirmed=True)
    directory, newest = package(store, 2)
    spoil(directory)
    status = record(store, output)
    assert (status["newest_package_at"], status["newest_confirmed_at"]) == (newest, confirmed)
    assert (status["packages"], status["unreadable"]) == (2, 0)


def change(**changes):
    def write(directory):
        path = directory / "manifest.json"
        path.write_text(json.dumps({**json.loads(path.read_text()), **changes}))
    return write


def stored(directory):
    return directory / f"{directory.name}.tar.zst.gpg"


DAMAGE = {
    "manifest missing": lambda directory: (directory / "manifest.json").unlink(),
    "manifest cut short": lambda directory: (directory / "manifest.json").write_text("{"),
    "manifest not text": lambda directory: (directory / "manifest.json").write_bytes(b"\xff\xfe"),
    "manifest nested too deeply": lambda directory: (directory / "manifest.json").write_text("[" * 200000),
    "manifest not an object": lambda directory: (directory / "manifest.json").write_text("[]"),
    "other version": change(manifest_version=2),
    "no creation time": change(created_at=None),
    "creation time invalid": change(created_at="yesterday"),
    "created in the future": change(created_at="2999-01-01T00:00:00.000Z"),
    "size not recorded": change(encryption={"sha256": "b2" * 32}),
    "encryption not an object": change(encryption=[1]),
    "captured size missing": change(archive={"bytes": 20, "sha256": "a1" * 32}),
    "captured size as text": change(archive={"bytes": 20, "sha256": "a1" * 32, "captured_bytes": "30"}),
    "captured size negative": change(archive={"bytes": 20, "sha256": "a1" * 32, "captured_bytes": -1}),
    "object missing": lambda directory: stored(directory).unlink(),
    "object cut short": lambda directory: stored(directory).write_bytes(b"synth"),
    "object is a link": lambda directory: stored(directory).symlink_to(stored(directory).rename(directory / "x")),
}


@pytest.mark.parametrize("damage", DAMAGE.values(), ids=DAMAGE)
def test_damaged_package_is_counted_and_does_not_hide_the_others(store, output, damage):
    _, good = package(store, 30, confirmed=True)
    directory, _ = package(store, 2, confirmed=True)
    damage(directory)
    status = record(store, output)
    assert (status["newest_package_at"], status["newest_confirmed_at"]) == (good, good)
    assert (status["packages"], status["unreadable"]) == (2, 1)


def test_sizes_are_those_of_the_newest_package(store, output):
    package(store, 30, captured=5000)
    package(store, 2, captured=40)
    package(store, 54, captured=7000)
    status = record(store, output)
    assert (status["newest_captured_bytes"], status["newest_stored_bytes"]) == (40, SEALED["bytes"])


def test_directory_without_packages_has_no_times_or_sizes(tmp_path, store, output):
    (store / ".incoming-rp-20260101T000000Z-deadbeef").mkdir()
    (store / "notes.txt").write_text("not a package")
    (store / "rp-20260101T000000Z-deadbeef").write_text("a file")
    elsewhere, _ = package(tmp_path / "elsewhere", 1, confirmed=True)
    (store / elsewhere.name).symlink_to(elsewhere)
    status = record(store, output)
    del status["checked_at"]
    assert status == {"format": "riskops-offsite-status-v1", "newest_package_at": None, "newest_confirmed_at": None,
                      "newest_captured_bytes": None, "newest_stored_bytes": None, "packages": 0, "unreadable": 0}


@pytest.mark.parametrize("function,first,packages", [
    ("read_manifest", True, 1), ("read_manifest", False, 1), ("read_confirmations", True, 2)])
def test_package_that_disappears_while_being_read_is_no_error(store, output, monkeypatch, function, first, packages):
    vanishing, _ = package(store, 50, confirmed=True)
    _, kept = package(store, 2)
    real = getattr(offsite_status, function)

    def rotated(directory, *args):
        if first and directory == vanishing:
            shutil.rmtree(directory)
        result = real(directory, *args)
        if directory == vanishing:
            shutil.rmtree(directory)
        return result

    monkeypatch.setattr(offsite_status, function, rotated)
    status = record(store, output)
    assert (status["newest_package_at"], status["newest_confirmed_at"]) == (kept, None)
    assert (status["packages"], status["unreadable"]) == (packages, 0)


def test_confirmed_copy_is_remembered_when_rotation_removes_its_package(store, output):
    oldest, confirmed = package(store, 53, confirmed=True)
    late, second = package(store, 29)
    package(store, 5)
    assert record(store, output)["newest_confirmed_at"] == confirmed
    shutil.rmtree(oldest)
    assert record(store, output)["newest_confirmed_at"] == confirmed
    confirm(late)
    assert record(store, output)["newest_confirmed_at"] == second


@pytest.mark.parametrize("content", [
    "", "{", "[]", "{}", *(json.dumps({"newest_confirmed_at": value})
                           for value in (None, "1", True, 1.5, 32503680000))])
def test_unusable_earlier_record_is_not_continued(store, output, content):
    output.write_text(content)
    assert record(store, output)["newest_confirmed_at"] is None


@pytest.mark.parametrize("fault", ["store missing", "store not a directory", "disk full", "not replaced"])
def test_failure_leaves_the_earlier_record_untouched(store, output, monkeypatch, capsys, fault):
    package(store, 2)
    output.write_text("earlier record")
    directory = store

    def broken(*_args):
        raise OSError(28, "synthetic", "/private/path")

    if fault == "store missing":
        directory = store / "missing"
    elif fault == "store not a directory":
        directory = output
    else:
        monkeypatch.setattr(os, "fsync" if fault == "disk full" else "replace", broken)
    assert offsite_status.main(["--store", str(directory), "--output", str(output)]) == 1
    assert output.read_text() == "earlier record" and list(output.parent.iterdir()) == [output]
    printed = capsys.readouterr()
    assert printed.out == "" and printed.err.startswith("offsite_status: ") and "/" not in printed.err


def test_store_is_only_read_and_the_record_names_nothing(store, output, monkeypatch, capsys):
    directory, _ = package(store, 2, confirmed=True)

    def contents():
        return {path: (path.lstat().st_size, path.lstat().st_mtime_ns) for path in [store, *store.rglob("*")]}

    before, opened = contents(), []
    for owner in (os, io):
        monkeypatch.setattr(owner, "open", lambda path, *args, real=owner.open, **kwargs:
                            opened.append(str(path)) or real(path, *args, **kwargs))
    status = record(store, output)
    monkeypatch.undo()
    assert contents() == before
    assert str(directory / "manifest.json") in opened and str(stored(directory)) not in opened
    assert output.stat().st_mode & 0o777 == 0o644
    assert set(status) == notifications.OFFSITE_FIELDS
    printed = capsys.readouterr().out
    assert json.loads(printed) == status
    for private in (directory.name, "nas", SEALED["sha256"], str(store)):
        assert private not in printed + output.read_text()


def directives(name):
    source = (UNITS / name).read_text().replace("\\\n", "")
    pairs = [line.split("=", 1) for line in source.splitlines() if "=" in line and not line.startswith("#")]
    assert len(dict(pairs)) == len(pairs)
    return dict(pairs)


SERVICE, TIMER = "secagent-riskops-offsite-status.service", "secagent-riskops-offsite-status.timer"


def test_unit_command_runs_isolated_from_any_directory(tmp_path, store, output):
    _, created = package(store, 2, confirmed=True)
    command = shlex.split(directives(SERVICE)["ExecStart"])
    paths = {"/usr/bin/python3": sys.executable, "/var/backups/secagent-riskops-packages": str(store),
             "/opt/secagent-riskops/current/scripts/offsite_status.py": str(SCRIPTS / "offsite_status.py"),
             str(notifications.OFFSITE_STATUS): str(output)}
    assert paths.keys() <= set(command) and command[1:3] == ["-I", "-B"]
    subprocess.run([paths.get(part, part) for part in command], cwd=tmp_path, env={}, check=True, timeout=60)
    assert json.loads(output.read_text())["newest_confirmed_at"] == created


def test_units_give_the_backup_account_one_writable_directory_and_no_network():
    service, timer = directives(SERVICE), directives(TIMER)
    assert service["User"] == service["Group"] == "riskops-backup"
    assert Path("/var/lib", service["StateDirectory"]) == notifications.OFFSITE_STATUS.parent
    # The worker passes no path, so it reads the file that the unit writes.
    assert signature(notifications.monitor_health).parameters["offsite_status"].default == notifications.OFFSITE_STATUS
    assert service["StateDirectoryMode"] == "0755"
    assert service["ProtectSystem"] == "strict" and "ReadWritePaths" not in service
    assert service["PrivateNetwork"] == service["NoNewPrivileges"] == "true"
    assert service["CapabilityBoundingSet"] == ""
    # An older release has no such script: the service is skipped instead of failing every hour.
    assert service["ConditionPathExists"] in service["ExecStart"]
    assert timer["OnCalendar"] == "hourly" and timer["OnBootSec"] == "2min"
    assert timer["WantedBy"] == "timers.target"


@pytest.mark.skipif(not shutil.which("systemd-analyze"), reason="systemd deployment")
def test_systemd_accepts_the_units():
    result = subprocess.run(["systemd-analyze", "verify", str(UNITS / SERVICE), str(UNITS / TIMER)],
                            capture_output=True, text=True, timeout=60)
    # An unknown or misspelt setting is only a warning, so the units must not be mentioned at all.
    assert result.returncode == 0 and "offsite-status" not in result.stderr, result.stderr
