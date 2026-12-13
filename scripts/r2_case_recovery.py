"""Business checks for cross-version, synthetic team recovery.

Used only inside a throw-away trusted rehearsal. Never print the in-memory
carrier. It contains the synthetic identities and the application test key.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import replace
from pathlib import Path
import secrets
import shutil
from types import SimpleNamespace

from scripts.r2_recovery_proof import catalog, tables


def check(value, code):
    if not value:
        raise RuntimeError(code)


def prepare(root):
    """The original executable creates the actual pre-upgrade workspace."""
    from app.team.api import create_team_app
    from app.team.identity import Member
    from app.team import migration
    from rehearse_team import Operator
    from team_fixture import fixture

    sample = fixture(root)
    sample.people["relief"] = Member(
        "relief", "analyst", frozenset({"ssh/east"}), secrets.token_urlsafe(24)
    )
    sample.install()
    app = create_team_app(sample.site, enabled=True)
    author, checker = (Operator(app, sample, name) for name in ("analyst", "checker"))
    try:
        author.review(sample.east, "acknowledged")
        request, _ = author.apply(sample.east)
        approval = checker.act(request, "approve")
        check(approval["state"] == "approved", "original_approval")
    finally:
        author.c.close()
        checker.c.close()
    old = sample.old
    carrier = dict(
        config=old.config.model_dump(mode="json"),
        key=sample.site.key.hex(),
        members=[
            [name, member.role, sorted(member.sources), member.passphrase]
            for name, member in sample.people.items()
        ],
        now=sample.tick.value,
        east=sample.east,
        west=sample.west,
        approval=approval["id"],
        inputs=migration._inputs(old.config, old.jobs),
    )
    # An isolated stale directory is used only for a rejection check. No copy
    # or rename is ever directed at the workspace with later business writes.
    shutil.copytree(sample.site.directory, root / "before")
    return carrier


def reopen(root, data):
    from app.team.base import Site
    from app.team.identity import Member
    from app.team import migration
    from app.telemetry.config import LiveConfig
    from team_fixture import ORIGIN

    config = LiveConfig.model_validate(data["config"])
    check(
        Path(config.database_path) == root / "telemetry.sqlite3"
        and not config.http_ingest
        and not config.network_ingest
        and not config.joint_cases,
        "unexpected_inputs",
    )
    jobs = root / "jobs.sqlite3"
    check(migration._inputs(config, jobs) == data["inputs"], "source_changed")
    people = {
        name: Member(name, role, frozenset(scope), phrase)
        for name, role, scope, phrase in data["members"]
    }
    site = Site(
        root / "workspace",
        ORIGIN,
        bytes.fromhex(data["key"]),
        clock=lambda: data["now"],
    )
    return SimpleNamespace(
        root=root,
        site=site,
        people=people,
        east=data["east"],
        west=data["west"],
        config=config,
        jobs=jobs,
        enrolled=migration.keys(config),
    )


def install(t, *, checkpoint=lambda _: None):
    from app.team import generations
    from app.team.shift_schema import Policy

    result = generations.install(
        t.site,
        t.config,
        Policy(case_seconds=300, handoff_seconds=90),
        synthetic=True,
        checkpoint=checkpoint,
    )
    check(result["installed"] and result["added"] == 2, "unexpected_case_count")


def extra_writes(t, data):
    """Keep an active new approval, new review, handoff offer and blind answers."""
    from app.evaluation import blind
    from app.team.api import create_team_app
    from rehearse_team import Operator
    from scripts.r2_demo import Analyst

    # Set the blinded study up locally. The actual responses go through the
    # authenticated API, including passphrase and version checks.
    study = blind.install(
        t.site,
        [
            dict(
                key="practice-east",
                evidence=[
                    dict(
                        source="ssh/east",
                        ref="event-a",
                        at=data["now"] - 1,
                        kind="failure",
                    ),
                    dict(
                        source="ssh/east", ref="event-b", at=data["now"], kind="success"
                    ),
                ],
                rule="review",
                advice=None,
                truth="unknown",
            )
        ],
        reviewers={"analyst": "reviewer-a", "relief": "reviewer-b"},
        simulated=True,
    )
    t.app = create_team_app(t.site, enabled=True, shifts=True, blind_review=True)
    author, checker = (Operator(t.app, t, name) for name in ("analyst", "checker"))
    a, b = (Analyst(t, name) for name in ("analyst", "relief"))
    try:
        author.review(t.east, "pending")
        author.review(t.east, "acknowledged")
        proposal, _ = author.apply(t.east, "priority")
        approved = checker.act(proposal, "approve")
        check(approved["state"] == "approved", "new_approval")
        data["latest"] = approved["id"]
        claim = a.act(t.east, "claim", "已核实演练回执")
        offer = dict(
            incident_id=t.east,
            version=claim["version"],
            action="offer",
            reason="交班后核对原始采集记录",
            target="relief",
            request_id=secrets.token_hex(16),
        )
        reply = a.post("shifts/action", offer, confirm=True)
        check(
            b.queue("incoming")["counts"]["incoming"] == 1
            and b.read(t.east)["owner"] == "analyst",
            "handoff_history",
        )
        data.update(offer=offer, reply=reply)
        (selector,) = study["items"]
        for phase in ("blind", "reveal"):
            for person in (a, b):
                view = person.post("blind/read", selector)
                check(view["phase"] == phase, "blind_phase")
                decision = dict(
                    ticket=view["ticket"],
                    evidence=[view["evidence"][0]["id"]],
                    verdict="review"
                    if phase == "reveal" or person is a
                    else "escalate",
                )
                person.post("blind/submit", decision, confirm=True)
        done = b.post("blind/read", selector)
        check(
            done["phase"] == "complete"
            and done["comparison"]["initial_disagreement"]
            and not done["comparison"]["final_disagreement"],
            "blind_outcome",
        )
    finally:
        author.c.close()
        checker.c.close()
        a.client.close()
        b.client.close()


def inspect(t, data, *, upgraded):
    """Check authenticated history and current state, not just aggregate counts."""
    from app.team import audit, migration, plans
    from app.team.base import transaction, metadata
    from app.investigation.access import digest

    with transaction(t.site) as db:
        meta = metadata(db, t.site)
        migration._archives(t.site, meta, full=True)
        migration._valid(db)
        history = audit.export(db, t.site)
        archived = migration._summarize(db, migration.AI)
        check(
            archived == {k: meta["baseline"][k] for k in migration.AI},
            "archived_rows_changed",
        )
        account = migration.accounting(db)
        check(
            account["reserved_micro"] == 20
            and account["charged_micro"] == 12
            and account["unresolved"] == 1,
            "archive_accounting",
        )
        previous = plans._get(db, t.site, data["approval"])
        check(
            previous["state"] == ("invalidated" if upgraded else "approved"),
            "original_plan_state",
        )
        old_review = db.execute(
            "SELECT * FROM team_reviews ORDER BY seq LIMIT 1"
        ).fetchone()
        check(old_review is not None, "missing_first_review")
        original = digest([archived, list(old_review), previous["hash"]])
        check(
            data.setdefault("original", original) == original,
            "original_history_changed",
        )
        for p in db.execute("SELECT * FROM team_plans"):
            plans._load(t.site, p)
        check(
            db.execute("SELECT count(*) FROM team_simulation").fetchone()[0] == 0,
            "unwanted_execution",
        )
        facts = tables(db)
        info = dict(
            schema=db.execute("PRAGMA user_version").fetchone()[0],
            tables=len(facts),
            schema_sha256=catalog(db),
            original=original,
            content=digest(facts),
            manifest=facts["team_meta"]["sha256"],
            audit=len(history),
            head=history[-1]["entry_hash"],
            accounting=account,
            reviews=facts["team_reviews"]["rows"],
            plans=facts["team_plans"]["rows"],
            states=dict(
                Counter(r[0] for r in db.execute("SELECT state FROM team_plans"))
            ),
        )
        if upgraded:
            from app.team import generation_view, shift_state

            # Only the other source changes. All these exact business rows
            # must survive the switch, not just the number of records.
            protected = (
                *migration.AI,
                "team_people",
                "team_plans",
                "team_work",
                "team_reviews",
                "team_simulation",
                "incident_triage_log",
                "team_shift_receipts",
                "team_blind_index",
                "team_blind_versions",
            )
            value = digest({k: facts[k] for k in protected})
            check(
                data.setdefault("protected", value) == value, "protected_rows_changed"
            )
            info.update(protected=value, protected_tables=len(protected))
            _, g = generation_view.active(db, t.site, full=True)
            check(
                plans._get(db, t.site, data["latest"])["state"] == "approved",
                "approval_lost",
            )
            east = shift_state.load(db, t.site, t.east)
            west = shift_state.load(db, t.site, t.west)
            check(
                east["owner"] == "analyst" and east["offer"]["target"] == "relief",
                "offer_lost",
            )
            info.update(
                generation=g["ordinal"],
                east=east["version"],
                west=west["version"],
                shift_events=facts["team_shift_events"]["rows"],
                shift_receipts=facts["team_shift_receipts"]["rows"],
            )
        # Anchor previous observations independently of the database's own head.
        for count, head in data.get("anchors", []):
            check(
                count <= len(history) and history[count - 1]["entry_hash"] == head,
                "audit_prefix_lost",
            )
    if upgraded:
        from app.evaluation import blind

        stats = blind.verify(t.site)
        check(
            stats["completed"] == 1 and stats["initial"] == stats["final"] == 2,
            "blind_history",
        )
        info["blind"] = stats
    check(migration._inputs(t.config, t.jobs) == data["inputs"], "source_drift")
    return info


def reject_old(t):
    from app.team.base import transaction, IntegrityError

    try:
        with transaction(t.site):
            pass
    except IntegrityError:
        return
    raise RuntimeError("older_code_opened_upgrade")


def reject_replacement(t):
    from app.investigation.access import Rejected
    from app.team import migration

    old = replace(t.site, directory=t.root / "before")
    reject_old(SimpleNamespace(site=old))
    try:
        migration.cutback(t.site, t.config, jobs=t.jobs)
    except Rejected as exc:
        check(exc.code == "reconcile_required", "bad_rollback_reason")
        return
    raise RuntimeError("rollback_accepted")


def replay_receipt(t, data):
    from app.team.api import create_team_app
    from scripts.r2_demo import Analyst

    t.app = create_team_app(t.site, enabled=True, shifts=True, blind_review=True)
    actor = Analyst(t, "analyst")
    try:
        result = actor.post("shifts/action", data["offer"], confirm=True)
        check(result == dict(data["reply"], replay=True), "delivery_replay")
    finally:
        actor.client.close()
