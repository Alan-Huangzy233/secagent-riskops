"""A request pins one signed set of immutable archives, never a mutable global path."""

from __future__ import annotations

import os
import re
from types import SimpleNamespace

from ..investigation.access import digest
from . import evidence, migration, shift_state
from .base import checked, fingerprint, identity, intact, metadata, private_dir, require


def describe(path, *, full):
    info = path.lstat()
    intact(not info.st_mode & 0o222)
    for suffix in ("-wal", "-journal", "-shm"):
        intact(not os.path.lexists(str(path) + suffix))
    values = dict(
        file=identity(path),
        size=info.st_size,
        ctime=info.st_ctime_ns,
        mtime=info.st_mtime_ns,
    )
    if full:
        values["hash"] = fingerprint(path)
    return values


def directory(site, gen):
    intact(
        isinstance(gen["folder"], str)
        and re.fullmatch(r"evidence-[a-f0-9]{32}", gen["folder"])
    )
    root = site.directory / gen["folder"]
    private_dir(root)
    return root


def verify(site, meta, gen, *, full=False):
    root = directory(site, gen)
    expected = set(meta["inputs"]) - {"ai"}
    intact(
        gen["site"] == meta["id"]
        and set(gen["files"]) == set(gen["inputs"]) == expected
        and expected <= {"ssh", *migration.EXTRA}
        and gen["id"] == digest([gen["site"], gen["inputs"]])
    )
    for kind, record in gen["files"].items():
        actual = describe(root / f"{kind}.sqlite3", full=full)
        intact(all(record[k] == v for k, v in actual.items()))
    return root


def active(db, site, *, full=False):
    meta = metadata(db, site)
    marker = meta.get("shifts")
    require(marker, "not_found", 404)
    row = db.execute(
        "SELECT * FROM team_generations ORDER BY ordinal DESC LIMIT 1"
    ).fetchone()
    intact(row)
    gen = checked(site, "generation", row)
    intact(
        gen["ordinal"] == row["ordinal"] == marker["ordinal"]
        and gen["id"] == row["id"] == marker["active"]
        and marker["cases"]
        == db.execute("SELECT count(*) FROM team_shifts").fetchone()[0]
        and gen["ordinal"]
        == db.execute("SELECT count(*) FROM team_generations").fetchone()[0]
    )
    verify(site, meta, gen, full=full)
    return meta, gen


def _uri(path):
    return path.as_uri() + "?mode=ro&immutable=1"


def _mount(db, root, hidden):
    # A read-only connection can still create connection-local views. The
    # archive is opened read-only at the VFS level. No input SQL.
    was_readonly = db.execute("PRAGMA query_only").fetchone()[0]
    if was_readonly:
        db.execute("PRAGMA query_only=OFF")
    try:
        db.execute("ATTACH DATABASE ? AS observed", (_uri(root / "ssh.sqlite3"),))
        if hidden:
            db.execute(
                "CREATE TEMP TABLE hidden_cases(incident TEXT PRIMARY KEY) WITHOUT ROWID"
            )
            db.executemany(
                "INSERT INTO temp.hidden_cases VALUES(?)", ((i,) for i in hidden)
            )
        for table in (*migration.LEGACY, "maintenance"):
            if table in ("incident_triage", "incident_triage_log"):
                continue
            columns = "rowid AS rowid,*" if table in ("incidents", "events") else "*"
            restriction = ""
            if table == "incidents" and hidden:
                restriction = (
                    " WHERE incident_id NOT IN (SELECT incident FROM hidden_cases)"
                )
            db.execute(
                f"CREATE TEMP VIEW {table} AS SELECT {columns} FROM observed.{table}{restriction}"
            )
    finally:
        if was_readonly:
            db.execute("PRAGMA query_only=ON")


def configuration(site, meta, root):
    config = migration.configuration(root, meta["sources"])
    config.database_path = str(site.path)
    return config


def pin(db, site, state, viewer, *, candidate=None):
    """Bind authorization, independent history and a generation to the current transaction."""
    if candidate is None:
        meta, gen = active(db, site)
        root = directory(site, gen)
    else:
        meta, gen, root = candidate
    config = configuration(site, meta, root)
    enrolled = migration.keys(config)
    hidden = set()
    if viewer.sources is not None and viewer.sources != enrolled:
        hidden = {
            doc["id"]
            for doc in shift_state.rows(db, site)
            if not shift_state.visible(doc, viewer)
        }
    _mount(db, root, hidden)

    def prepare(other):
        current, pointed = active(other, site)
        require(
            pointed["id"] == gen["id"] and current["shifts"] == meta["shifts"],
            "expired",
            409,
        )
        _mount(other, root, hidden)

    def support(connection, iid):
        return shift_state.load(connection, site, iid, viewer)["support"]

    def channel(cfg):
        return SimpleNamespace(path=cfg.database_path) if cfg else None

    store = evidence.Snapshot(config)
    store.prepare = prepare
    return SimpleNamespace(
        config=config,
        store=store,
        http_store=channel(config.http_ingest),
        network_store=channel(config.network_ingest),
        ai=None,
        soc_index=None,
        soc_navigation=getattr(state, "soc_navigation", None),
        soc_http=True,
        evidence_epoch=gen["id"],
        support_version=support if candidate is None else None,
        shift_policy=meta["shifts"]["policy"],
        enrolled=enrolled,
        scope_version=meta["shifts"]["scope_version"],
    )


def validate_read(db, site, bound):
    meta, gen = active(db, site)
    require(
        gen["id"] == bound.evidence_epoch
        and meta["shifts"]["scope_version"] == bound.scope_version,
        "expired",
        409,
    )


def advance_scope(db, site):
    from .base import update_meta

    meta = metadata(db, site)
    meta["shifts"]["scope_version"] += 1
    update_meta(db, site, meta)
