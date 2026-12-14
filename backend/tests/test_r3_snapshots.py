"""Rehearse current WAL backup and reject healthy-but-wrong copies."""

from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from unittest.mock import patch

import pytest

from scripts import r3_snapshots as snapshots


@pytest.fixture
def image(tmp_path):
    path = tmp_path / "writer.sqlite"
    folder = tmp_path / "images"
    folder.mkdir(mode=0o700)
    with snapshots.store.TelemetryStore(path, batch_writes=True) as writer:
        for i in range(2):
            with patch.object(snapshots.store, "_now", return_value=snapshots.AT[i]):
                assert writer.ingest(**snapshots._packet(i)) == snapshots._reply(i)
        copy = snapshots._backup(path, folder)
        assert snapshots._check_copy(copy, 2)["receipts"] == 85
    return copy


def test_cli_is_self_contained_and_exercises_the_shipped_online_backup_command(
    tmp_path,
):
    command = [sys.executable, "-ISB", str(Path(snapshots.__file__).resolve())]
    result = subprocess.run(
        command,
        cwd=tmp_path,
        env={"HOME": str(tmp_path), "TMPDIR": str(tmp_path), "LANG": "C.UTF-8"},
        capture_output=True,
        check=True,
        timeout=180,
    )
    data = json.loads(result.stdout)
    assert data["helper_sha256"] == sha256(snapshots.HELPER.read_bytes()).hexdigest()
    assert (
        data["synthetic"] and data["wal_bytes"] > 0 and data["production_changes"] == 0
    )
    assert data["held_reader_receipts"] == data["before_commit"]["receipts"] == 20
    assert data["stale_copy_rejected"] is True
    assert data["after_commit"]["receipts"] == data["after_commit"]["raw"] == 85
    assert data["after_expiry"]["receipts"] == 85 and data["after_expiry"]["raw"] == 0
    assert data["resume"] == dict(
        repeated=65, reaccepted=0, appended=1, receipts=86, raw=1, input_preserved=True
    )
    assert not list(tmp_path.iterdir())
    assert str(tmp_path).encode() not in result.stdout
    assert (
        b"collector" not in result.stdout and b"snapshot-fixture" not in result.stdout
    )


def test_caller_cannot_point_the_drill_at_an_existing_store(tmp_path):
    sentinel = tmp_path / "not-a-test-file"
    sentinel.write_bytes(b"unchanged")
    result = subprocess.run(
        [
            sys.executable,
            "-ISB",
            str(Path(snapshots.__file__).resolve()),
            "--database",
            str(sentinel),
        ],
        capture_output=True,
        timeout=60,
    )
    assert result.returncode == 2
    assert sentinel.read_bytes() == b"unchanged"


@pytest.mark.parametrize(
    "change,group",
    [
        ("UPDATE batches SET response_json='{}' WHERE batch_id='check-0'", "batches"),
        ("UPDATE batches SET payload_hash='wrong'", "batches"),
        ("UPDATE event_receipts SET record_hash='wrong'", "event_receipts"),
        ("UPDATE events SET incident_id='other'", "events"),
        ("UPDATE events SET record_json='{}'", "events"),
        ("UPDATE sources SET accepted_total=accepted_total-1", "sources"),
        ("UPDATE event_totals SET n=n+1", "event_totals"),
    ],
)
def test_same_table_lengths_and_integrity_are_insufficient(image, change, group):
    with closing(sqlite3.connect(image)) as db:
        counts = "SELECT (SELECT count(*) FROM events), (SELECT count(*) FROM event_receipts), (SELECT count(*) FROM batches)"
        assert db.execute(counts).fetchone() == (85, 85, 2)
        db.execute(change)
        db.commit()
        assert db.execute(counts).fetchone() == (85, 85, 2)
        assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
    with pytest.raises(ValueError, match="unexpected_" + group):
        snapshots._check_copy(image, 2)


def test_missing_generation_and_later_generation_need_distinct_reconciliation(image):
    before = sha256(image.read_bytes()).hexdigest()
    for target in (1, 3):
        with pytest.raises(ValueError, match="unexpected_batches"):
            snapshots._check_copy(image, target)
    assert before == sha256(image.read_bytes()).hexdigest()


@pytest.mark.parametrize(
    "case", ["alias", "symlink", "wal", "shm", "journal", "permissions"]
)
def test_restricted_to_finished_private_copies(image, case):
    target = image
    if case == "alias":
        image.with_suffix(".second").hardlink_to(image)
    elif case == "symlink":
        target = image.with_suffix(".link")
        target.symlink_to(image)
    elif case == "permissions":
        image.chmod(0o640)
    else:
        Path(str(image) + "-" + case).touch()
    with pytest.raises(ValueError, match="not_a_closed_copy"):
        snapshots._check_copy(target, 2)


def test_failed_online_capture_cannot_be_marked_as_a_success(tmp_path, monkeypatch):
    def fail(*_args, **_kw):
        raise OSError("no test snapshot")

    with (
        patch.object(snapshots.store, "_now", return_value=snapshots.AT[0]),
        snapshots.store.TelemetryStore(
            tmp_path / "test.db", batch_writes=True
        ) as service,
    ):
        service.ingest(**snapshots._packet(0))
        monkeypatch.setattr(snapshots, "_backup", fail)
        with pytest.raises(OSError, match="no test snapshot"):
            snapshots._during_write(service, tmp_path)
        # The live acknowledgement is unaffected by a broken capture.
        assert service.get_source(snapshots.SOURCE)["accepted_total"] == 85
        assert service.ingest(**snapshots._packet(1))["replayed_batch"]


def test_does_not_open_a_working_copy_for_an_unverified_receipt_boundary(
    image, tmp_path
):
    with pytest.raises(ValueError, match="unexpected_batches"):
        snapshots._resume(image, tmp_path)
    assert not (tmp_path / "disposable.sqlite").exists()
