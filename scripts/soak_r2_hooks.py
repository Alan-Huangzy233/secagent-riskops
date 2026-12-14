"""Actual offline evidence and single-owner transactions for the fixed soak.

Each cycle closes and reopens one case under the normal team credentials, then
replays a synthetic settlement on a fresh connection. Nothing is dispatched.
"""

from pathlib import Path
import secrets

from app.team import audit, generations, migration, shift_state
from app.team.base import transaction
from app.team.identity import Login
from app.team.shift_schema import Action
from app.telemetry.ai_jobs import Jobs, Ledger
from app.telemetry.ai_weekly import WeeklyPolicy

if __package__:
    from .r2_fixture import late_config, shift_team
else:
    from r2_fixture import late_config, shift_team


def _check(test):
    if not test:
        raise RuntimeError("soak_business_reconciliation")


class Hooks:
    def __init__(self, root: Path):
        self.root = root
        fixture = root / "team"
        fixture.mkdir(mode=0o700)
        self.t = shift_team(fixture)
        self.config = self.t.config
        self.team = self.t.app.state.team
        self.auth = {}
        for name in ("alice", "bob"):
            self.auth[name] = self.team.auth.login(
                Login(name=name, passphrase=self.t.people[name].passphrase)
            )
        with transaction(self.t.site) as db:
            self.initial = migration.accounting(db)
            self.west = shift_state.load(db, self.t.site, self.t.west)
        self.policy = WeeklyPolicy(
            scope="synthetic",
            unit="micro_usd",
            source="exercise",
            account="synthetic",
            version=1,
            limit=50000,
            timezone="UTC",
            reset_weekday=1,
            reset_time="00:00",
        )
        self.revision = 1
        self.completed = 0
        self._action("alice", "claim")

    def _action(self, name, operation):
        cookie, csrf = self.auth[name]
        actor = self.team.auth.lookup(cookie, csrf=csrf)
        cmd = Action(
            passphrase=self.t.people[name].passphrase,
            action=operation,
            reason="synthetic evidence check",
            version=self.revision,
            incident_id=self.t.east,
            request_id=secrets.token_hex(16),
        )
        ack = self.team.post(self.t.app.state, actor, "shifts/action", cmd)
        self.revision += 1
        _check(ack["version"] == self.revision and not ack["replay"])

    def _switch(self, n):
        self._action("alice", "submit")
        self._action("bob", "archive")
        site = self.t.site
        new = late_config(self.config, self.root / f"input-{n}", serial=n)
        source_hash = migration._inputs(new, None)
        p = generations.preview(site, new, synthetic=True)
        _check(p["changed"] == p["reopened"] == 1 and p["added"] == 0)
        update = generations.switch(site, new, p["ticket"], synthetic=True)
        with transaction(site) as db:
            after = audit.head(db, site)
        duplicate = generations.switch(site, new, p["ticket"], synthetic=True)
        self.revision += 1
        with transaction(site) as db:
            doc = shift_state.load(db, site, self.t.east)
            mismatches = sum(
                (
                    migration._inputs(new, None) != source_hash,
                    not update["applied"],
                    update["changed"] != 1,
                    update["reopened"] != 1,
                    duplicate["applied"],
                    duplicate["changed"] != 0,
                    duplicate["added"] != 0,
                    audit.head(db, site) != after,
                    len(audit.export(db, site)) != after[0],
                    shift_state.load(db, site, self.t.west) != self.west,
                    doc["version"] != self.revision,
                    doc["facts"]["count"] != 4 + n,
                    doc["owner"] != "alice",
                    not doc["recheck"],
                    doc["archive"] is not None,
                    migration.accounting(db) != self.initial,
                    db.execute("SELECT count(*) FROM team_generations").fetchone()[0]
                    != n + 1,
                    db.execute("SELECT count(*) FROM team_simulation").fetchone()[0]
                    != 0,
                )
            )
        self.config = new
        return dict(
            evidence_switches=int(update["applied"]),
            evidence_replays=int(not duplicate["applied"]),
            evidence_mismatches=mismatches,
        )

    def _open(self):
        jobs = Jobs(self.root / "analysis.sqlite3", clock=self.t.site.clock)
        jobs.set_budget(total=100000, daily=70000, weekly=self.policy)
        return jobs

    def _bill(self, n):
        jobs = self._open()
        ident = f"soak-{n}"
        bundle = dict(
            case=dict(kind="ssh", incident_id=ident, revision=ident),
            meta=dict(execution_mode="api"),
            local_refs={},
        )
        jid = jobs.enqueue(
            ident, bundle, "synthetic-load-v1", "request-" + ident, "fixture"
        )
        job = jobs.claim()
        _check(job and job["id"] == jid and not jobs.admission(50)[1])
        ledger = Ledger(jobs, job)
        call = job["call_id"]
        before = jobs.budget()["weekly"]
        _check(ledger.reserve(call, 50) is None)
        reserved = jobs.budget()["weekly"]
        _check(
            reserved["reserved"] == before["reserved"] + 50
            and reserved["all_unsettled"] == 1
        )
        receipt = dict(cycle=n, synthetic=True)
        ledger.complete(call, 7, receipt)
        jobs.finish(job, "review", record=receipt)
        reopened = self._open()
        settled = reopened.budget()
        Ledger(reopened, job).complete(call, 7, receipt)
        current = reopened.budget()
        _check(settled == current)
        with reopened.connection() as db:
            count, paid, pending = (
                db.execute("""SELECT count(*),sum(charged),count(*)-count(charged)
                       FROM ai_calls""").fetchone()
            )
            matches = db.execute(
                """SELECT count(*) FROM ai_calls WHERE id=? AND reserved=50
                 AND charged=7 AND status='complete' AND channel='ssh'""",
                (call,),
            ).fetchone()[0]
        _check(
            paid == 7 * n
            and count == n
            and current["weekly"]["all_unsettled"] == pending
        )
        return dict(
            reservations=reserved["all_unsettled"] - before["all_unsettled"],
            settlements=matches,
            receipt_replays=int(settled == current),
            duplicate_charges=max(0, count - n),
            charged_microusd=paid - before["charged"],
            expected_microusd=7,
            unresolved=pending,
        )

    def cycle(self, n: int):
        _check(n == self.completed + 1)
        self.t.tick.value += 180
        result = {**self._switch(n), **self._bill(n)}
        self.completed += 1
        return result
