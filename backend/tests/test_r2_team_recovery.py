"""End-to-end process interruption in private candidate-only and failure drills."""

from contextlib import closing
import json
import sqlite3
from types import SimpleNamespace

import pytest

from scripts import r2_team_recovery as rehearsal
from scripts.r2_case_recovery import tables
from scripts.r2_writes_plan import InvalidRun


def test_child_exit_and_reopen_preserve_human_writes():
    result = rehearsal.run()
    assert result["verified"] and result["cross_version"] is False
    assert result["recovery_ms"] > 0
    assert (
        result["acknowledged_lost"]
        == result["model_calls"]
        == result["network_requests"]
        == 0
    )
    assert result["real_actions"] == result["simulation_executed"] == 0
    assert result["snapshot_overwrite"] is False and result["reserved_micro"] == 20
    steps = {s["step"]: s["observations"] for s in result["steps"]}
    assert list(steps) == list(rehearsal.STEPS)
    assert steps["author"] == steps["restart_before_upgrade"]
    assert steps["upgrade"] == steps["repair"]
    assert steps["rollback_code"] == {"legacy_mount": "not_exercised"}
    assert steps["author"]["original"] == steps["resume"]["original"]
    assert steps["upgrade"]["protected"] == steps["resume"]["protected"]
    assert steps["upgrade"]["schema_sha256"] == steps["resume"]["schema_sha256"]
    assert steps["author"]["schema_sha256"] != steps["resume"]["schema_sha256"]
    assert steps["resume"]["protected_tables"] >= 14
    assert steps["resume"]["states"] == {"approved": 1, "invalidated": 1}
    assert steps["resume"]["blind"]["completed"] == 1
    assert steps["resume"]["reviews"] == 3
    assert (
        steps["resume"]["audit"] > steps["upgrade"]["audit"] > steps["author"]["audit"]
    )
    assert [s["fault"] for s in result["fault_to_verification"]] == list(
        rehearsal.CRASHES
    )
    for marker in (
        "passphrase",
        "session",
        "csrf",
        "private-annotation",
        "synthetic private",
        "/workspace",
        "ticket",
        "password",
        "reviewer-a",
        "reviewer-b",
    ):
        assert marker not in json.dumps(result).lower()


def test_no_unverified_original_source(tmp_path, monkeypatch):
    def should_not_run(*args, **kwargs):
        pytest.fail("must reject an unrelated source tree before spawning")

    monkeypatch.setattr(rehearsal.subprocess, "run", should_not_run)
    for folder in (tmp_path, rehearsal.ROOT):
        with pytest.raises(InvalidRun):
            rehearsal.run(folder)


def test_logical_proof_detects_same_count_substitution(tmp_path):
    with closing(sqlite3.connect(tmp_path / "checks.sqlite")) as db:
        db.execute("CREATE TABLE example(k INTEGER, v)")
        db.executemany(
            "INSERT INTO example VALUES(?,?)", [(1, "01"), (2, b"data"), (3, None)]
        )
        good = tables(db)["example"]
        db.execute("UPDATE example SET v=1 WHERE k=1")
        changed = tables(db)["example"]
        assert good["rows"] == changed["rows"] == 3
        assert good["sha256"] != changed["sha256"]
        db.execute('CREATE TABLE "another name"(id)')
        with pytest.raises(RuntimeError, match="table_name"):
            tables(db)


@pytest.mark.parametrize(
    "event",
    [
        "socket.connect",
        "socket.bind",
        "socket.getaddrinfo",
        "socket.sendto",
        "subprocess.Popen",
        "os.system",
    ],
)
def test_external_paths_are_blocked(event):
    with pytest.raises(PermissionError, match="offline_only"):
        rehearsal._offline(event, ())


@pytest.mark.parametrize(
    "step,code,output,reason",
    [
        ("author", 1, b"sensitive synthetic carrier", "child_author_exit_1"),
        ("after_commit", 0, b"{}", "child_after_commit_exit_0"),
        ("after_commit", 93, b'{"interrupted":"other","at_ns":1}', "bad_fault"),
    ],
)
def test_wrong_process_exit_never_counts_as_recovered(
    tmp_path, monkeypatch, step, code, output, reason
):
    def fail(*args, **kwargs):
        return SimpleNamespace(
            returncode=code, stdout=output, stderr=b"private synthetic error"
        )

    monkeypatch.setattr(rehearsal.subprocess, "run", fail)
    with pytest.raises(RuntimeError, match=reason) as caught:
        rehearsal._dispatch(tmp_path, rehearsal.ROOT, step, "guard", {}, False)
    assert "synthetic" not in str(caught.value)


def test_catalog_catches_definition_changes_with_byte_identical_records(tmp_path):
    from scripts.r2_recovery_proof import catalog

    with closing(sqlite3.connect(tmp_path / "private.sqlite")) as db:
        db.execute("CREATE TABLE records(id INTEGER PRIMARY KEY, marker)")
        db.execute("INSERT INTO records VALUES(1,'old')")
        content, schema = tables(db), catalog(db)
        db.execute("SAVEPOINT change")
        db.execute("CREATE UNIQUE INDEX unique_marker ON records(marker)")
        indexed = catalog(db)
        assert indexed != schema and tables(db) == content
        db.execute("""CREATE TRIGGER keep_old BEFORE DELETE ON records
                      BEGIN SELECT RAISE(ABORT,'retain'); END""")
        assert catalog(db) not in (indexed, schema) and tables(db) == content
        db.execute("ROLLBACK TO change")
        assert catalog(db) == schema and tables(db) == content
        db.execute("PRAGMA user_version=17")
        assert catalog(db) != schema and tables(db) == content


def test_typed_records_use_the_main_schema_even_with_a_temp_table(tmp_path):
    from scripts.r2_recovery_proof import catalog

    with closing(sqlite3.connect(tmp_path / "shadow.sqlite")) as db:
        db.execute("CREATE TABLE sqliteXdata(value)")
        db.executemany(
            "INSERT INTO sqliteXdata VALUES(?)", [(None,), (1.0,), (b"1",), ("1",)]
        )
        before, schema = tables(db), catalog(db)
        assert before["sqliteXdata"]["rows"] == 4
        db.execute("CREATE TEMP TABLE sqliteXdata(value)")
        assert tables(db) == before and catalog(db) == schema
        db.execute("UPDATE main.sqliteXdata SET value=1 WHERE typeof(value)='real'")
        assert tables(db) != before and catalog(db) == schema
