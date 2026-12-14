"""Synthetic custody checks. The external pin never comes from the parcel."""

from contextlib import closing
from dataclasses import replace
import json
import os
import sqlite3

import pytest

from app.team.base import COLLABORATION_APP_ID
from scripts import r2_custody as custody
from scripts import r2_custody_ledger as ledger
from scripts import r2_custody_transport as courier


@pytest.fixture(scope="module")
def captured(tmp_path_factory):
    patch = pytest.MonkeyPatch()
    patch.syspath_prepend(str(custody.ROOT / "scripts"))
    try:
        yield custody.fixture(tmp_path_factory.mktemp("site"))
    finally:
        patch.undo()


@pytest.fixture
def parcel(tmp_path, captured):
    source, anchor, _ = captured
    folder = tmp_path / "test-transfer"
    return folder, courier.seal(folder, source, anchor)


def test_independently_authenticated_copy_is_not_a_site(tmp_path, captured, parcel):
    source, _, _ = captured
    raw, summary = courier.reconcile(*parcel)
    assert ledger.digest(raw) == source.report["sha256"] and summary == source.report
    assert (
        summary["collaboration_tables"] >= 42
        and summary["tables"] > summary["collaboration_tables"]
    )
    assert summary["audit"] > 40 and summary["generations"] == 2
    assert (
        summary["charged_micro"] == 12
        and summary["outstanding_micro"] == 20
        and summary["unresolved"] == 1
    )
    assert summary["review_count"] == 3 and summary["decision_states"] == [
        "invalidated",
        "approved",
    ]
    assert summary["handoffs"] == 1 and summary["executable_tables"] == 0
    out = tmp_path / "inspection"
    assert courier.publish(out, raw, summary["sha256"]) == summary
    path = out / courier.PUBLIC
    assert list(out.iterdir()) == [path] and path.stat().st_mode & 0o777 == 0o400
    assert courier.verify_copy(path, summary["sha256"]) == summary
    with pytest.raises(ledger.Refused):
        courier.publish(out, raw, summary["sha256"])
    with closing(
        sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)
    ) as db:
        assert db.execute("PRAGMA application_id").fetchone()[0] != COLLABORATION_APP_ID
        assert {
            t[0]
            for t in db.execute("SELECT name FROM sqlite_master WHERE type='table'")
        } == set(ledger.LAYOUT)
        assert not db.execute(
            "SELECT * FROM sqlite_master WHERE type IN ('trigger','view')"
        ).fetchall()
        assert (
            db.execute("SELECT count(*) FROM inventory").fetchone()[0]
            == summary["tables"]
        )
        assert (
            db.execute("SELECT sum(outstanding_micro) FROM liabilities").fetchone()[0]
            == 20
        )
        with pytest.raises(sqlite3.OperationalError):
            db.execute("DELETE FROM chain")
    for item in (
        b"__Host-",
        b"argon2",
        b"password",
        b"legacy-private-",
        b"analyst",
        b"checker",
        b"relief",
        b"192.0.2.",
        b"session_token",
        b"csrf",
        b"reviewer-a",
        str(tmp_path).encode(),
        parcel[1].key.encode(),
    ):
        assert item not in raw
    assert parcel[1].key not in repr(parcel[1])
    assert b"applicant" not in raw and b"approver" not in raw


@pytest.mark.parametrize("fault", sorted(custody.FAULTS))
def test_corruption_aborts_before_a_publication(tmp_path, captured, fault):
    folder = tmp_path / "staged"
    pin = custody._damage(folder, *captured, fault)
    with pytest.raises(ledger.Refused, match="^" + custody.FAULTS[fault] + "$"):
        courier.reconcile(folder, pin)


@pytest.mark.parametrize(
    "name", ["key", "expected", "projection", "parcel", "manifest", "receipt"]
)
def test_detached_material_cannot_be_substituted(parcel, name):
    folder, pin = parcel
    changes = {name: [1, 2] if name in {"parcel", "manifest"} else "0" * 64}
    with pytest.raises(ledger.Refused):
        courier.reconcile(folder, replace(pin, **changes))


@pytest.mark.parametrize(
    "change",
    [
        "hardlink",
        "symlink",
        "writable",
        "foreign",
        "directory",
        "alias",
        "pipe",
        "public_read",
    ],
)
def test_directory_and_file_identity_precedes_sqlite(
    tmp_path, parcel, change, monkeypatch
):
    folder, pin = parcel
    item = folder / "ssh-1"
    dest = tmp_path / "elsewhere"
    if change == "hardlink":
        os.link(item, dest)
    elif change == "symlink":
        item.rename(dest)
        item.symlink_to(dest)
    elif change == "writable":
        item.chmod(0o600)
    elif change == "foreign":
        monkeypatch.setattr(os, "geteuid", lambda: -2)
    elif change == "directory":
        folder.chmod(0o755)
    elif change == "alias":
        dest.symlink_to(folder, target_is_directory=True)
        folder = dest
    elif change == "pipe":
        item.unlink()
        os.mkfifo(item)
    else:
        item.chmod(0o444)
    monkeypatch.setattr(
        courier, "snapshot", lambda data: pytest.fail("must fail before parsing SQLite")
    )
    with pytest.raises(ledger.Refused):
        courier.reconcile(folder, pin)


@pytest.mark.parametrize("phase", ["flushed", "ready"])
def test_interruption_does_not_leave_an_output(tmp_path, parcel, phase):
    data, observed = courier.reconcile(*parcel)
    dest = tmp_path / "new"
    before = set(tmp_path.iterdir())

    def stop(step):
        if step == phase:
            raise OSError("simulated interruption")

    with pytest.raises(OSError, match="interruption"):
        courier.publish(dest, data, observed["sha256"], checkpoint=stop)
    assert set(tmp_path.iterdir()) == before and not dest.exists()


def test_no_replacement_even_if_destination_appears_after_validation(tmp_path, parcel):
    raw, report = courier.reconcile(*parcel)
    out = tmp_path / "copy"

    def competing_writer(step):
        if step == "ready":
            (out / courier.PUBLIC).write_bytes(b"existing")

    with pytest.raises(ledger.Refused):
        courier.publish(out, raw, report["sha256"], checkpoint=competing_writer)
    assert (out / courier.PUBLIC).read_bytes() == b"existing"


def test_no_parsing_before_copy_digest_or_sidecar_check(tmp_path, parcel, monkeypatch):
    raw, summary = courier.reconcile(*parcel)
    out = tmp_path / "copy"
    path = out / courier.PUBLIC
    courier.publish(out, raw, summary["sha256"])
    monkeypatch.setattr(ledger, "snapshot", lambda data: pytest.fail("untrusted bytes"))
    with pytest.raises(ledger.Refused):
        courier.verify_copy(path, "0" * 64)
    (out / (courier.PUBLIC + "-journal")).touch()
    with pytest.raises(ledger.Refused):
        courier.verify_copy(path, summary["sha256"])


def test_real_process_and_isolated_cli_copy(tmp_path, captured, monkeypatch, capsys):
    # The fault suite, transport and verifier are real. This case uses the
    # already authenticated sample instead of creating user credentials twice.
    monkeypatch.setattr(custody, "fixture", lambda root: captured)
    folder = tmp_path / "public"
    assert custody.main(["--output", str(folder)]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["independent_process"] and result["external_calls"] == 0
    assert set(result["rejected"]) >= set(custody.FAULTS)
    assert (
        custody.main(
            [
                "--verify",
                str(folder / courier.PUBLIC),
                "--sha256",
                result["copy"]["sha256"],
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out) == result["copy"]
    assert custody.main(["--output", str(folder)]) == 2
    assert str(folder) not in capsys.readouterr().out


def test_no_command_for_importing_or_mounting_a_backup(tmp_path):
    with pytest.raises(SystemExit):
        custody.main(["--input", str(tmp_path)])
    with pytest.raises(SystemExit):
        custody.main(["--verify", str(tmp_path / "abc")])
