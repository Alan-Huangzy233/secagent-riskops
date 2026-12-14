"""A real crash/restart round trip must also run with the opt-in window."""

import os
from pathlib import Path

import pytest

from scripts import r2_continuity as drill


def test_window_survives_the_six_process_exercise():
    result = drill._exercise(None, batch_writes=True)
    assert result["verified"]
    assert result["mode"] == "current_only"
    assert result["cross_version"] is False
    assert result["batch_writes"] is True
    assert result["lost_ack_batches_per_collector"] == 3
    assert result["pending_after_recovery"] == 0
    assert result["losses"] == {
        "acknowledged": 0,
        "pending": 0,
        "duplicate_notifications": 0,
    }
    assert result["external_sends"] == result["model_calls"] == 0
    steps = result["steps"]
    assert [s["step"] for s in steps] == list(drill.STEPS)
    assert all(s["batch_writes"] is True for s in steps)
    assert all(s["previous_state_verified"] is True for s in steps[1:])
    assert all(s["state"]["source_summary_differences"] == 0 for s in steps)
    assert steps[-1]["transaction_rolled_back"] is True
    assert steps[-1]["state"]["cursor_positions"] == {"ssh": 28, "network": 70}


@pytest.fixture
def private_db(tmp_path, monkeypatch):
    lab = tmp_path / "lab #1 ?"
    lab.mkdir(mode=0o700)
    monkeypatch.chdir(lab)
    path = Path.cwd() / "ssh.sqlite"
    path.touch(mode=0o600)
    return path


def connect_uri(path, *, batch=True, query="?mode=rw"):
    drill._offline("sqlite3.connect", (path.as_uri() + query,), batch=batch)


def test_only_the_opted_in_worker_can_open_the_existing_file(private_db):
    connect_uri(private_db)
    uri = private_db.as_uri() + "?mode=rw"
    with pytest.raises(drill.Failure, match="external_database"):
        drill._offline("sqlite3.connect", (uri,))
    for value in (False, 1, "true", None):
        with pytest.raises(drill.Failure, match="external_database"):
            connect_uri(private_db, batch=value)


@pytest.mark.parametrize(
    "case",
    [
        "absent",
        "symlink",
        "extra_link",
        "directory",
        "public",
        "net",
        "http",
        "outside",
    ],
)
def test_batch_uri_requires_one_existing_private_ssh_file(private_db, case):
    path = private_db
    if case == "absent":
        path.rename("old")
    elif case == "symlink":
        path.symlink_to(path.rename("old"))
    elif case == "extra_link":
        os.link(path, "alias")
    elif case == "directory":
        path.rename("old")
        path.mkdir(mode=0o700)
    elif case == "public":
        path.chmod(0o644)
    else:
        path = (
            path.parent.parent / path.name
            if case == "outside"
            else path.with_name(case + ".sqlite")
        )
        path.touch(mode=0o600)
    with pytest.raises(drill.Failure, match="external_database"):
        connect_uri(path)


@pytest.mark.parametrize(
    "query",
    [
        "?mode=rwc",
        "?mode=rw&mode=ro",
        "?mode=rw&cache=shared",
        "?mode=rw#extra",
        "?Mode=rw",
        "?mode=%72w",
        "",
    ],
)
def test_batch_uri_checks_the_complete_canonical_query(private_db, query):
    with pytest.raises(drill.Failure, match="external_database"):
        connect_uri(private_db, query=query)


@pytest.mark.parametrize(
    "event",
    [
        "socket.connect",
        "socket.getaddrinfo",
        "subprocess.Popen",
        "os.chdir",
        "os.system",
        "os.exec",
        "os.posix_spawn",
    ],
)
def test_the_batch_mode_keeps_the_same_no_io_boundary(event):
    with pytest.raises(drill.Failure, match="external_io"):
        drill._offline(event, (), batch=True)
