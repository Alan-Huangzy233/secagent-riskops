"""One-way, offline synthetic evidence updates for a separately installed team.

A preview signs the source bytes, current generation, workflow versions and
material differences. An apply recreates those results in the write transaction.
The only visibility switch is the signed pointer committed with the audit.
"""

from __future__ import annotations

from contextlib import closing, contextmanager
from datetime import datetime
import hmac
import json
import os
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory

from ..investigation.access import Viewer, catalog, digest
from ..telemetry import http_incidents, network_incidents
from ..telemetry.joint_case_query import open_query
from ..telemetry.joint_config import compile_joint_config
from ..telemetry.store import _normalize
from . import audit, generation_view as view, migration, plans, shift_refs, shift_state
from .base import (
    SHIFT_SCHEMA,
    Principal,
    intact,
    make_row,
    metadata,
    require,
    transaction,
    update_meta,
)
from .shift_schema import DDL, Policy

SYSTEM = Principal("system", "runtime", 1, frozenset(), False, "")
READER = Viewer("system", "", None, False, False)
HISTORY = {
    "ssh": ("event_receipts", "batches"),
    "network": ("network_receipts", "network_batches"),
    "http": ("http_receipts", "http_batches"),
    "joint": ("joint_case_revisions",),
}


def _policy(config, policy):
    known = {
        (s["id"], service)
        for s in catalog(config, READER)
        if s["channel"] == "http"
        for service in s["services"]
    }
    assets = (
        {m.asset_id for m in compile_joint_config(config).scope.mappings}
        if config.joint_cases
        else set()
    )
    require(
        all(
            (s.source_id, s.service_id) in known and s.asset_id in assets
            for s in policy.services
        ),
        "mapping_invalid",
        422,
    )


def _lineage(kind, old, path):
    # Synthetic imports intentionally require append-preserving receipt archives.
    # Re-enrollment, a pruned receipt prefix or a different producer needs a new lab.
    with closing(migration._read(path)) as db:
        db.execute("ATTACH DATABASE ? AS prior", (view._uri(old),))
        for table in HISTORY[kind]:
            require(
                db.execute(
                    f"SELECT * FROM prior.{table} EXCEPT SELECT * FROM main.{table} LIMIT 1"
                ).fetchone()
                is None,
                "history_conflict",
                409,
            )
        if kind in ("http", "network"):
            module = http_incidents if kind == "http" else network_incidents
            with closing(migration._read(old)) as before:
                previous = module.meta(before, "producer_id")
                require(
                    previous and previous == module.meta(db, "producer_id"),
                    "producer_changed",
                    409,
                )
        if kind == "joint":
            require(
                not db.execute("""SELECT 1 FROM prior.joint_cases a LEFT JOIN main.joint_cases b
                USING(case_id) WHERE b.case_id IS NULL OR b.current_revision<a.current_revision LIMIT 1""").fetchone(),
                "history_conflict",
                409,
            )
        if kind == "http":
            require(
                not db.execute("""SELECT 1 FROM prior.http_incidents a LEFT JOIN main.http_incidents b
                USING(incident_id) WHERE b.incident_id IS NULL OR b.revision<a.revision
                OR (b.revision=a.revision AND b.payload_json!=a.payload_json) LIMIT 1""").fetchone(),
                "history_conflict",
                409,
            )


def _check_ssh(path, config):
    known = {s.id: s.hostname for s in config.sources}
    with closing(migration._read(path)) as db:
        for source, host in db.execute("SELECT source_id,hostname FROM sources"):
            intact(known.get(source) == host)
        for source, eid, ts, raw in db.execute(
            "SELECT source_id,event_id,event_ts,snapshot_json FROM incident_evidence"
        ):
            # Recompute from the raw normalized fields instead of trusting a
            # copy of the digest embedded in the candidate.
            row = json.loads(raw)
            expected = _normalize(row, datetime.fromisoformat(row["received_at"]))
            intact(
                row["event_id"] == eid
                and row["source_id"] == source
                and row["hostname"] == known[source]
                and ts == expected["event_ts"]
                and all(row[k] == v for k, v in expected.items())
            )
        intact(
            not db.execute("""SELECT 1 FROM incident_evidence e
           LEFT JOIN event_receipts r USING(source_id,event_id)
           WHERE r.event_id IS NULL OR json_extract(e.snapshot_json,'$.record_hash') IS NOT r.record_hash
           OR json_extract(e.snapshot_json,'$.received_at') IS NOT r.received_at
           OR e.event_ts IS NULL LIMIT 1""").fetchone()
        )
        intact(
            not db.execute("""SELECT 1 FROM incidents WHERE
               (status='merged')!=(merged_into IS NOT NULL) LIMIT 1""").fetchone()
        )


def _stage(site, meta, config, old, inputs, root, checkpoint):
    paths = migration._paths(config, None)
    files = {}
    for kind, original in paths.items():
        destination = root / f"{kind}.sqlite3"
        migration._duplicate(original, destination, kind)
        destination.chmod(0o400)
        migration._sync(destination)
        if old:
            _lineage(kind, view.directory(site, old) / destination.name, destination)
        files[kind] = view.describe(destination, full=True)
        checkpoint("copied_" + kind)
    _check_ssh(root / "ssh.sqlite3", config)
    if "joint" in files:
        spec = compile_joint_config(migration.configuration(root, meta["sources"]))
        open_query(
            spec.database_path,
            spec.scope,
            spec.limits,
            catalog_min_seq=spec.catalog_min_seq,
        ).status()
    intact(migration._inputs(config, None) == inputs)
    migration._sync(root)
    return dict(
        site=meta["id"],
        id=digest([meta["id"], inputs]),
        inputs=inputs,
        files=files,
        parent=old["id"] if old else None,
        ordinal=old["ordinal"] + 1 if old else 1,
        folder="evidence-" + secrets.token_hex(16),
    )


def _publish(db, site, meta, gen, root, checkpoint):
    dst = site.directory / gen["folder"]
    intact(not os.path.lexists(dst))
    os.rename(root, dst)
    migration._sync(site.directory)
    view.verify(site, meta, gen, full=True)
    checkpoint("published")
    payload = make_row(site, "generation", gen)
    db.execute(
        "INSERT INTO team_generations VALUES(?,?,?,?)",
        (gen["id"], gen["ordinal"], *payload),
    )
    count = db.execute("SELECT count(*) FROM team_shifts").fetchone()[0]
    meta["shifts"].update(active=gen["id"], ordinal=gen["ordinal"], cases=count)
    update_meta(db, site, meta)
    audit.record(
        db,
        site,
        SYSTEM,
        "evidence.installed" if gen["ordinal"] == 1 else "evidence.switched",
        manifest=gen["id"],
        previous=gen["parent"],
        version=gen["ordinal"],
        policy=digest(meta["shifts"]["policy"]),
    )
    checkpoint("pointer")


def _compare(doc, facts, observations):
    old = doc["facts"]
    changes = []
    for key in (
        "sources",
        "count",
        "first",
        "last",
        "score",
        "priority",
        "gaps",
        "evidence",
        "assessment",
    ):
        if old[key] != facts[key]:
            changes.append(dict(field=key, before=old[key], after=facts[key]))
    for link, seen in zip(doc["links"], observations, strict=True):
        if link["observed"] != seen:
            changes.append(
                dict(
                    field=link["kind"],
                    reference=link["reference"],
                    before=link["observed"],
                    after=seen,
                )
            )
            link.update(observed=seen, stale=seen != link["reference"])
    if not changes and old["material"] != facts["material"]:
        changes.append(
            dict(
                field="evidence_detail", before=old["material"], after=facts["material"]
            )
        )
    return changes


def _diff(db, site, meta, gen, root, now):
    state = view.pin(db, site, None, READER, candidate=(meta, gen, root))
    docs = {doc["id"]: doc for doc in shift_state.rows(db, site)}
    versions = digest([(iid, d["version"], d["event_mac"]) for iid, d in docs.items()])
    ids = [
        r[0]
        for r in db.execute(
            "SELECT incident_id FROM incidents WHERE status!='merged' ORDER BY incident_id LIMIT ?",
            (shift_state.MAX_CASES + 1,),
        )
    ]
    require(len(ids) <= shift_state.MAX_CASES, "queue_limit", 503)
    # A disappearing/merged assigned case requires explicit reconciliation.
    require(docs.keys() <= set(ids), "case_reconciliation_required", 409)
    updates = []
    for iid in ids:
        data = shift_refs.inputs(db, state, READER, iid)
        facts = shift_refs.project(data[0])
        intact(set(facts["sources"]) <= state.enrolled)
        doc = docs.get(iid)
        if doc is None:
            updates.append(
                (
                    shift_state.new(facts, now),
                    [],
                    [dict(field="new", after=facts["material"])],
                )
            )
            continue
        before = shift_state.sources(doc)
        observations = [
            shift_refs.observe(state, READER, data, link) for link in doc["links"]
        ]
        changes = _compare(doc, facts, observations)
        if changes:
            doc["facts"] = facts
            updates.append((doc, before, changes))
    return versions, updates


def _preview(site, meta, gen, versions, updates):
    changes = [
        dict(
            case=site.mac("shift-id", doc["id"]),
            version=doc["version"],
            changes=diff,
            reopen=bool(doc["archive"]),
        )
        for doc, _, diff in updates
    ]
    report = dict(
        parent=gen["parent"],
        generation=gen["id"],
        ordinal=gen["ordinal"],
        added=sum(item["version"] == 0 for item in changes),
        changed=sum(item["version"] > 0 for item in changes),
        reopened=sum(item["reopen"] for item in changes),
        differences=changes,
    )
    return dict(
        report,
        ticket=site.mac(
            "preview",
            [
                meta["file"],
                meta["policy_version"],
                meta["shifts"]["policy"],
                versions,
                report,
            ],
        ),
    )


def _apply(db, site, updates, now, checkpoint):
    db.execute("""INSERT INTO main.incidents SELECT * FROM observed.incidents i
         WHERE NOT EXISTS (SELECT 1 FROM main.incidents a WHERE a.incident_id=i.incident_id)""")
    for doc, before, diff in updates:
        existing = doc["version"] > 0
        if existing:
            doc.update(
                archive=None,
                recheck=bool(doc["archive"]) or doc["recheck"],
                changes=diff,
                change_sources=sorted(set(before).union(shift_state.sources(doc))),
                since=now,
                opened=now,
            )
            shift_state.evidence_changed(doc)
            plans.invalidate_case(db, site, SYSTEM, doc["id"])
        shift_state.save(
            db,
            site,
            SYSTEM,
            doc,
            "updated" if existing else "opened",
            now=now,
            changes=diff,
            before=before,
        )
    checkpoint("cases")


@contextmanager
def _lab(site, config, synthetic):
    require(synthetic is True, "synthetic_only", 403)
    with migration._locked(site):
        with transaction(site) as db:
            meta = metadata(db, site)
            migration._archives(site, meta, full=True)
            require(
                meta["sources"] == migration._description(config),
                "enrollment_changed",
                409,
            )
            if meta.get("shifts"):
                _, old = view.active(db, site, full=True)
            else:
                old = None
        known = set(meta["inputs"]) - {"ai"}
        inputs = migration._inputs(config, None)
        intact(
            set(inputs) == known
            and not any(
                path.is_relative_to(site.directory)
                for path in migration._paths(config, None).values()
            )
        )
        with TemporaryDirectory(dir=site.directory, prefix=".incoming-") as temp:
            root = Path(temp) / "candidate"
            root.mkdir(mode=0o700)
            yield meta, old, inputs, root


def install(
    site, config, policy: Policy, *, synthetic=False, checkpoint=lambda _: None
):
    """Explicit opt-in. The untouched legacy migration remains authoritative."""
    with _lab(site, config, synthetic) as (meta, old, inputs, root):
        policy = Policy.model_validate(policy.model_dump())
        _policy(config, policy)
        if old:
            require(
                old["inputs"] == inputs
                and meta["shifts"]["policy"] == policy.model_dump(),
                "already_installed",
                409,
            )
            return dict(generation=old["id"], installed=False)
        require(
            inputs == {k: v for k, v in meta["inputs"].items() if k != "ai"},
            "migration_conflict",
            409,
        )
        gen = _stage(site, meta, config, None, inputs, root, checkpoint)
        with transaction(site, write=True) as db:
            intact(metadata(db, site) == meta)
            audit.export(db, site)
            for statement in DDL:
                db.execute(statement)
            meta["shifts"] = dict(policy=policy.model_dump(), scope_version=1)
            versions, updates = _diff(db, site, meta, gen, root, site.now())
            _apply(db, site, updates, site.now(), checkpoint)
            db.execute(f"PRAGMA user_version={SHIFT_SCHEMA}")
            _publish(db, site, meta, gen, root, checkpoint)
            intact(inputs == migration._inputs(config, None))
            checkpoint("commit")
        return dict(generation=gen["id"], installed=True, added=len(updates))


def _update(site, config, expected, synthetic, checkpoint):
    applying = expected is not None
    with _lab(site, config, synthetic) as (meta, old, inputs, root):
        require(old, "not_installed", 409)
        if inputs == old["inputs"]:
            return dict(
                parent=old["parent"],
                generation=old["id"],
                ordinal=old["ordinal"],
                applied=False,
                added=0,
                changed=0,
                reopened=0,
                differences=[],
                ticket=None,
            )
        gen = _stage(site, meta, config, old, inputs, root, checkpoint)
        with transaction(site, write=applying) as db:
            current, active = view.active(db, site, full=True)
            require(active == old and current == meta, "preview_expired", 409)
            require(
                not db.execute(
                    "SELECT 1 FROM team_generations WHERE id=?", (gen["id"],)
                ).fetchone(),
                "old_generation",
                409,
            )
            now = site.now()
            versions, updates = _diff(db, site, meta, gen, root, now)
            report = _preview(site, meta, gen, versions, updates)
            checkpoint("compared")
            if applying:
                require(
                    isinstance(expected, str)
                    and hmac.compare_digest(
                        expected.encode(), report["ticket"].encode()
                    ),
                    "preview_expired",
                    409,
                )
                intact(inputs == migration._inputs(config, None))
                _apply(db, site, updates, now, checkpoint)
                _publish(db, site, meta, gen, root, checkpoint)
                intact(inputs == migration._inputs(config, None))
                checkpoint("commit")
        return dict(report, applied=applying)


def preview(site, config, *, synthetic=False):
    return _update(site, config, None, synthetic, lambda _: None)


def switch(site, config, ticket, *, synthetic=False, checkpoint=lambda _: None):
    require(isinstance(ticket, str) and len(ticket) == 64, "preview_required", 409)
    return _update(site, config, ticket, synthetic, checkpoint)
