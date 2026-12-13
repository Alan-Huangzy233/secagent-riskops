"""The team archive has an import date, never a moving financial clock."""

from contextlib import closing
import sqlite3

import pytest

from app.team.api import create_team_app
from app.team.base import transaction
from app.team import migration
from app.telemetry.ai_jobs import Jobs
from scripts.team_fixture import START, fixture, pilot
from team_support import session, ROOT, detail
from weekly_fixture import simulated_week


def branch(root):
    src = pilot(root)
    owner = Jobs(src.jobs, clock=START.timestamp)
    owner.set_budget(1_000_000, 500_000, weekly=simulated_week(limit=80))
    t = fixture(root, source=src)
    return t, owner


def installed(root):
    t, owner = branch(root)
    t.install()
    t.app = create_team_app(t.site, enabled=True)
    return t, owner


def test_archive_instant_is_signed_and_stable_across_rollover(tmp_path):
    t, owner = installed(tmp_path)
    old = owner.budget()
    captured = t.tick.value
    before = migration.inspect(t.site)
    c = session(t, "manager")
    result = c.get(ROOT + "budget").json()
    assert result["as_of"] == captured and result["period"] == old
    week = result["period"]["weekly"]
    assert week["left"] == 48 and week["charged"] == 12 and week["reserved"] == 20
    assert week["all_unsettled"] == week["uncertain"] == 1
    assert result["mode"] == "archive" and not result["paid"]
    assert "approval" not in week and "owner_sha256" not in week
    t.tick.value += 35 * 86400
    again = session(t, "manager")
    assert again.get(ROOT + "budget").json() == result
    assert migration.inspect(t.site)["amounts"] == before["amounts"]
    viewer = session(t, "observer")
    assert viewer.get(ROOT + "budget").status_code == 403
    case = detail(viewer, t.east)
    assert case["ai"]["history"] == "archived"
    assert case["ai"]["status"]["budget"] is None
    with transaction(t.site, write=True) as db:
        with pytest.raises(sqlite3.IntegrityError):
            db.execute("UPDATE ai_calls SET charged=0")


def test_legacy_copy_has_no_invented_weekly_credit(tmp_path):
    t = fixture(tmp_path)
    t.install()
    t.app = create_team_app(t.site, enabled=True)
    out = session(t, "manager").get(ROOT + "budget").json()
    week = out["period"]["weekly"]
    assert not week["known"] and week["reason"] == "weekly_unknown"
    assert week["left"] is None and week["reset_at"] is None
    assert out["as_of"] == t.tick.value and out["paid"] is False
    assert out["accounting"]["unresolved"] == 1


@pytest.mark.parametrize(
    "change",
    [
        "UPDATE ai_meta SET value='ssh' WHERE name='queue_kind'",
        "UPDATE ai_calls SET week_start=week_start+60",
        "UPDATE ai_calls SET channel='unknown'",
        "UPDATE ai_calls SET policy_version=27",
        "DELETE FROM ai_meta WHERE name='weekly_seen_us'",
    ],
)
def test_incompatible_weekly_input_never_creates_a_team(change, tmp_path):
    t, owner = branch(tmp_path)
    with closing(sqlite3.connect(owner.path)) as db:
        db.execute(change)
        db.commit()
    with pytest.raises(ValueError):
        t.install()
    assert not t.site.path.exists()
