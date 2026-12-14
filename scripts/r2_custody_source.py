"""Capture only a trusted, quiescent synthetic site. Never rebind a copied Site."""

from __future__ import annotations

from contextlib import closing
from types import SimpleNamespace
import os

from app.team import audit, generation_view, identity, migration, plans, shift_state
from app.team.base import checked, metadata, transaction

from scripts.r2_custody_ledger import (
    assemble,
    canonical,
    digest,
    extract,
    inspect_db,
    project,
    require,
    snapshot,
    verify,
)
from scripts.r2_custody_transport import FILES, Capture, read_private


def _permissions(db, site):
    for row in db.execute("SELECT name FROM team_people"):
        require(identity.user(db, site, row[0]) is not None, "person")
    for row in db.execute("SELECT token_hash FROM team_sessions"):
        identity._session(db, site, row[0])
    for row in db.execute("SELECT * FROM team_settings"):
        checked(site, "settings", row)
    for row in db.execute("SELECT * FROM team_work"):
        checked(site, ["object", row["collection"], row["id"]], row)
    for row in db.execute("SELECT * FROM team_plans"):
        item = plans._load(site, row)
        if item["state"] == "approved":
            plans._decision(db, site, item)
    for row in db.execute("SELECT * FROM team_reviews"):
        ref = checked(site, "review-ref", row)
        log = db.execute(
            "SELECT * FROM incident_triage_log WHERE seq=?", (row["seq"],)
        ).fetchone()
        require(
            log
            and ref["incident"] == row["incident"] == log["incident_id"]
            and ref["seq"] == row["seq"]
            and log["cause"] == "manual",
            "review_ref",
        )
        site.check("review", dict(log), ref["record"])
        entry = audit.entry(db, site, ref["event"])
        require(
            entry["actor"] == log["actor"]
            and entry["payload"]["revision"] == ref["revision"],
            "author",
        )
    for doc in shift_state.rows(db, site):
        history, remaining = shift_state.history(
            db, site, doc, SimpleNamespace(sources=None)
        )
        require(not remaining and len(history) == doc["version"], "shift_history")
    for row in db.execute("SELECT * FROM team_shift_receipts"):
        receipt = checked(site, "shift-receipt", row)
        require(
            row["incident"] == receipt["ack"]["incident_id"]
            and row["request_id"] == receipt["ack"]["request_id"]
            and row["actor"] == receipt["actor"],
            "shift_receipt",
        )


def _closed(path):
    for ext in ("-wal", "-shm", "-journal"):
        require(not os.path.lexists(str(path) + ext), "live_journal")


def _lineage(db, site, meta, history):
    events = [
        r
        for r in history
        if r["event_type"] in {"evidence.installed", "evidence.switched"}
    ]
    require(len(events) == meta["shifts"]["ordinal"] == 2, "generation_count")
    prev = None
    for i, (row, event) in enumerate(
        zip(
            db.execute("SELECT * FROM team_generations ORDER BY ordinal"),
            events,
            strict=True,
        ),
        1,
    ):
        gen = checked(site, "generation", row)
        facts = event["payload"]
        require(
            row["ordinal"] == gen["ordinal"] == facts["version"] == i
            and row["id"] == gen["id"] == facts["manifest"]
            and gen["parent"] == facts["previous"] == prev
            and event["event_type"]
            == ("evidence.installed" if i == 1 else "evidence.switched")
            and set(gen["files"]) == {"ssh"},
            "generation_links",
        )
        base = generation_view.verify(site, meta, gen, full=True)
        require({p.name for p in base.iterdir()} == {"ssh.sqlite3"}, "extra_source")
        yield gen, base / "ssh.sqlite3"
        prev = row["id"]
    require(prev == meta["shifts"]["active"], "active")


def capture(site, anchor):
    """The caller pinned anchor in a preceding transaction, before staging."""
    files, proof, lineage = {}, {}, []
    with transaction(site) as db:
        meta = metadata(db, site)
        migration._archives(site, meta, full=True)
        generation_view.active(db, site, full=True)
        require(
            not meta["archives"]
            and set(meta["inputs"]) == {"ai", "ssh"}
            and meta["has_ai"]
            and migration.accounting(db) == meta["amounts"]
            and migration._summarize(db, migration.AI)
            == {k: meta["baseline"][k] for k in migration.AI},
            "archive",
        )
        _closed(site.path)
        events = audit.export(db, site)
        audit.verify(events, anchor)
        _permissions(db, site)
        files["collaboration"], source = read_private(site.path, writable=True)
        require(source[:2] == meta["file"], "live_identity")
        business = extract(db, anchor)
        proof["collaboration"] = dict(
            inspect_db(db), source=source, sha256=digest(files["collaboration"])
        )
        with closing(snapshot(files["collaboration"])) as replica:
            require(
                inspect_db(replica)
                == {k: proof["collaboration"][k] for k in ("inventory", "layout")}
                and extract(replica, anchor) == business,
                "snapshot_mismatch",
            )
        for gen, path in _lineage(db, site, meta, events):
            name = f"ssh-{gen['ordinal']}"
            data, identity_stamp = read_private(path)
            item = gen["files"]["ssh"]
            require(
                identity_stamp[:2] == item["file"] and digest(data) == item["hash"],
                "source_identity",
            )
            files[name] = data
            with closing(snapshot(data)) as archive:
                proof[name] = dict(
                    inspect_db(archive), source=identity_stamp, sha256=item["hash"]
                )
            lineage.append([gen["ordinal"], gen["id"], gen["parent"], name])
        _closed(site.path)
        require(
            set(files) == set(FILES)
            and source == read_private(site.path, writable=True)[1],
            "changed",
        )
    projection = project(proof, business, lineage)
    raw = assemble(projection)
    summary = verify(raw, digest(raw))
    return Capture(files, proof, summary, digest(canonical(projection)))
