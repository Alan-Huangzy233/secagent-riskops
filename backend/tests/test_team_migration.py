"""Pre-collaboration fixtures and migration failure points. No online service."""

from contextlib import closing
from dataclasses import replace
from pathlib import Path
import os
import secrets
import sqlite3

import pytest

from app.investigation.access import Rejected
from app.team import audit, migration
from app.team.base import IntegrityError, fingerprint, transaction
from app.team.identity import Directory, Login
from app.telemetry.store import TelemetryStore
from scripts.team_fixture import fixture


def test_upgrade_keeps_history_human_and_financial_ownership(tmp_path):
    t = fixture(tmp_path)
    inputs = (Path(t.old.config.database_path), t.old.jobs)
    original = list(map(fingerprint, inputs))
    result = t.install()
    assert result["users"] == 8 and result["created"] and not result["changed"]
    assert (
        result["counts"]["incident_evidence"] == 8 and result["counts"]["ai_jobs"] == 1
    )
    assert result["amounts"] == dict(
        attempts=2, charged_micro=12, reserved_micro=20, unresolved=1, old_approvals=1
    )
    with transaction(t.site) as db:
        assert tuple(
            db.execute("SELECT actor,note FROM incident_triage_log").fetchone()
        ) == ("pilot", "legacy-private-annotation")
        assert db.execute("SELECT actor FROM ai_jobs").fetchone()[0] == "pilot"
        assert (
            db.execute(
                "SELECT actor FROM ai_audit WHERE event='authorized_activity'"
            ).fetchone()[0]
            == "pilot"
        )
        assert db.execute("SELECT count(*) FROM team_plans").fetchone()[0] == 0
        assert (
            db.execute(
                "SELECT count(*) FROM team_people WHERE name='pilot'"
            ).fetchone()[0]
            == 0
        )
        assert audit.verify(audit.export(db, t.site), audit.anchor(db, t.site))
        assert not db.execute(
            "SELECT 1 FROM team_meta WHERE body LIKE '%token_sha256%' OR body LIKE '%pbkdf2%'"
        ).fetchone()
    with pytest.raises(sqlite3.IntegrityError), transaction(t.site, write=True) as db:
        db.execute("DELETE FROM ai_calls")
    with pytest.raises(ValueError, match="isolated"):
        TelemetryStore(t.site.path)
    old_inode = t.site.path.stat().st_ino
    assert t.install() == {**result, "created": False}
    assert (
        t.site.path.stat().st_ino == old_inode
        and list(map(fingerprint, inputs)) == original
    )
    assert not os.stat(t.site.path).st_mode & 0o077
    assert not os.stat(t.site.directory).st_mode & 0o077


@pytest.mark.parametrize(
    "point", ["telemetry", "archive", "accounts", "publish", "published"]
)
def test_interruption_is_atomic_and_retry_safe(tmp_path, point):
    t = fixture(tmp_path)

    def interrupt(phase):
        if phase == point:
            raise OSError("synthetic interruption")

    with pytest.raises(OSError):
        t.install(checkpoint=interrupt)
    assert t.site.path.exists() == (point == "published")
    assert not list(tmp_path.glob(".offline-*"))
    result = t.install()
    assert result["created"] == (point != "published")
    assert result["events"] == 9 and result["counts"]["incident_triage_log"] == 1


def test_bad_inputs_never_overwrite_or_initialize(tmp_path):
    t = fixture(tmp_path)
    with pytest.raises(Rejected):
        t.install(passphrase=secrets.token_urlsafe(24))
    with pytest.raises(Rejected):
        t.install(members=[t.people["analyst"]])
    with pytest.raises(Rejected):
        t.install(
            members=[
                t.people["manager"],
                replace(t.people["analyst"], passphrase=t.old.passphrase),
            ]
        )
    with pytest.raises(Rejected):
        t.install(
            members=[t.people["manager"], replace(t.people["analyst"], name="pilot")]
        )
    with pytest.raises(Rejected):
        t.install(
            members=[
                t.people["manager"],
                replace(t.people["analyst"], sources=frozenset({"ssh/unknown"})),
            ]
        )
    with pytest.raises(IntegrityError):
        t.install(jobs=Path(t.old.config.database_path))
    bad = tmp_path / "bad"
    bad.write_bytes(t.old.jobs.read_bytes()[:111])
    with pytest.raises((IntegrityError, sqlite3.DatabaseError)):
        t.install(jobs=bad)
    wal = Path(str(t.old.jobs) + "-wal")
    wal.write_bytes(b"unfinished")
    with pytest.raises(IntegrityError):
        t.install()
    wal.unlink()
    assert not t.site.directory.exists()
    t.site.directory.symlink_to(tmp_path)
    with pytest.raises(IntegrityError):
        t.install()
    assert not (tmp_path / t.site.path.name).exists()


def test_no_queue_and_wrong_install_key_fail_closed(tmp_path):
    t = fixture(tmp_path)
    assert t.install(jobs=None)["amounts"] is None
    with pytest.raises(IntegrityError):
        migration.inspect(replace(t.site, key=secrets.token_bytes(32)))
    with pytest.raises(Rejected, match="migration_conflict"):
        t.install()
    with closing(sqlite3.connect(t.site.path)) as db, db:
        db.execute("PRAGMA user_version=400")
    with pytest.raises(IntegrityError):
        migration.inspect(t.site)


def test_clean_cutback_only_seals_and_revokes(tmp_path):
    t = fixture(tmp_path)
    t.install()
    directory = Directory(t.site, t.enrolled)
    cookie, csrf = directory.login(
        Login(name="analyst", passphrase=t.people["analyst"].passphrase)
    )
    assert directory.lookup(cookie, csrf=csrf).name == "analyst"
    old = fingerprint(t.old.jobs)
    assert (
        migration.cutback(t.site, t.old.config, jobs=t.old.jobs)["status"] == "sealed"
    )
    assert (
        migration.inspect(t.site)["status"] == "sealed"
        and fingerprint(t.old.jobs) == old
    )
    with pytest.raises(Rejected, match="frozen"):
        directory.lookup(cookie)
    with pytest.raises(Rejected, match="frozen"):
        t.install()


@pytest.mark.parametrize("where", ["original", "team", "disposition"])
def test_new_charge_or_case_prevents_direct_cutback(tmp_path, where):
    t = fixture(tmp_path)
    t.install()
    path = t.old.jobs if where == "original" else t.site.path
    with closing(sqlite3.connect(path)) as db, db:
        if where == "disposition":
            db.execute("UPDATE incident_triage_log SET note='later'")
        else:
            if where == "team":
                db.execute("DROP TRIGGER freeze_ai_calls_UPDATE")
            db.execute("UPDATE ai_calls SET charged=7 WHERE charged IS NULL")
    old = fingerprint(path)
    with pytest.raises(Rejected, match="reconcile_required"):
        migration.cutback(t.site, t.old.config, jobs=t.old.jobs)
    assert old == fingerprint(path)
    with transaction(t.site) as db:
        assert db.execute("SELECT count(*) FROM team_people").fetchone()[0] == 8
