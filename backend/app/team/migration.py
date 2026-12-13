"""One-way copy into a new offline database, with an explicit non-destructive cutback.

Inputs must be quiescent snapshots from a trusted test installation. No service
discovery, online paths, environment variables, or credential files are used.
"""

from __future__ import annotations

from contextlib import closing, contextmanager
import fcntl
import hashlib
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from ..investigation.access import Viewer, catalog, digest, encode
from ..telemetry.config import NetworkSourceConfig
from ..telemetry import joint_case_store
from ..telemetry.joint_case_query import open_query
from ..telemetry.joint_config import JointCasesConfig, compile_joint_config
from ..telemetry.network_store import APPLICATION_ID, SCHEMA_VERSION
from ..telemetry.operator_auth import OperatorVerifier
from ..telemetry.store import COLLABORATION_APP_ID
from . import audit
from .base import (
    NAME,
    VERSION,
    fingerprint,
    identity,
    intact,
    make_row,
    metadata,
    private_dir,
    require,
    secure_open,
    transaction,
    update_meta,
)
from .identity import _normalized, provision, strong_hash, validate_user
from .schema import SCHEMA

AI = ("ai_meta", "ai_jobs", "ai_audit", "ai_calls", "ai_attempts")
LEGACY = (
    "sources",
    "batches",
    "event_receipts",
    "events",
    "incidents",
    "incident_evidence",
    "incident_sources",
    "incident_rules",
    "incident_details",
    "incident_triage",
    "incident_triage_log",
    "source_collection",
    "collection_issues",
    "incident_scores",
)
EXTRA = ("http", "network", "joint")


def _description(config):
    """Retain enrollment and explicit mappings, never source or operator credentials."""

    def sources(c):
        return (
            [
                source.model_dump(mode="json", exclude={"token_sha256"})
                for source in c.sources
            ]
            if c
            else []
        )

    return dict(
        ssh=sources(config),
        http=sources(config.http_ingest),
        network=sources(config.network_ingest),
        joint=config.joint_cases.model_dump(
            mode="json", exclude={"database_path", "refresh"}
        )
        if config.joint_cases
        else None,
        retention=config.retention_days,
    )


class _Node(SimpleNamespace):
    profile_for = NetworkSourceConfig.profile_for


def configuration(root, description):
    def channel(kind):
        return (
            SimpleNamespace(
                sources=tuple(_Node(**s) for s in description[kind]),
                database_path=str(root / f"{kind}.sqlite3"),
            )
            if description[kind]
            else None
        )

    config = SimpleNamespace(
        database_path=str(root / NAME),
        sources=channel("ssh").sources,
        retention_days=description["retention"],
        http_ingest=channel("http"),
        network_ingest=channel("network"),
        joint_cases=JointCasesConfig(
            **description["joint"], database_path=str(root / "joint.sqlite3")
        )
        if description["joint"]
        else None,
    )
    if config.joint_cases:
        compile_joint_config(config)
    return config


def keys(config):
    return frozenset(
        row["key"] for row in catalog(config, Viewer("", "", None, False, False))
    )


def _paths(config, jobs):
    paths = {"ssh": Path(config.database_path)}
    if jobs:
        paths["ai"] = Path(jobs)
    for kind, item in (
        ("http", config.http_ingest),
        ("network", config.network_ingest),
        ("joint", config.joint_cases),
    ):
        if item:
            paths[kind] = Path(item.database_path)
    return paths


def _source(path):
    intact(
        path.is_absolute()
        and path.resolve(strict=True) == path
        and path.is_file()
        and path.stat().st_nlink == 1
        and not (path.stat().st_mode & 0o022)
    )
    # Without a verified checkpoint, immutable mode could silently omit a WAL tail.
    for suffix in ("-journal", "-wal"):
        aux = Path(str(path) + suffix)
        intact(
            not os.path.lexists(aux)
            or (not aux.is_symlink() and aux.is_file() and aux.stat().st_size == 0)
        )
    return fingerprint(path)


def _inputs(config, jobs):
    paths = _paths(config, jobs)
    intact(len(set(paths.values())) == len(paths))
    return {kind: _source(path) for kind, path in paths.items()}


def _tables(db):
    return {
        r[0]
        for r in db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        )
    }


def _summarize(db, tables):
    """Logical digests also detect substitutions that preserve every row count."""
    result = {}
    for table in tables:
        intact(table in LEGACY + AI)
        sha = hashlib.sha256()
        n = 0
        pk = sorted(
            (r[5], i + 1)
            for i, r in enumerate(db.execute(f"PRAGMA table_info({table})"))
            if r[5]
        )
        # Copies of ai_* are append-disabled, with data-only schemas.
        order = ",".join(str(col) for _, col in pk) if pk and table not in AI else "1"
        for row in db.execute(f"SELECT * FROM {table} ORDER BY {order}"):
            sha.update(encode(list(row)) + b"\n")
            n += 1
        result[table] = {"rows": n, "sha256": sha.hexdigest()}
    return result


def accounting(db):
    return dict(
        db.execute("""SELECT count(*) AS attempts, coalesce(sum(charged),0) AS charged_micro,
        coalesce(sum(CASE WHEN charged IS NULL THEN reserved ELSE 0 END),0) AS reserved_micro,
        count(*)-count(charged) AS unresolved,
        (SELECT count(*) FROM ai_meta WHERE name LIKE 'approval:%') AS old_approvals FROM ai_calls""").fetchone()
    )


def _valid(db):
    intact(
        db.execute("PRAGMA integrity_check").fetchall()[0][0] == "ok"
        and db.execute("PRAGMA foreign_key_check").fetchone() is None
    )


def _read(path):
    db = sqlite3.connect(path.as_uri() + "?immutable=1&mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA query_only=ON")
    return db


def _duplicate(source, destination, kind):
    with closing(_read(source)) as src:
        _valid(src)
        tables = _tables(src)
        version = src.execute("PRAGMA user_version").fetchone()[0]
        marker = src.execute("PRAGMA application_id").fetchone()[0]
        if kind == "ssh":
            intact(
                set(LEGACY) <= tables
                and not any(t.startswith(("team_", "ai_")) for t in tables)
                and marker == version == 0
            )
            stats = _summarize(src, LEGACY)
        elif kind == "network":
            intact(
                marker == APPLICATION_ID
                and version == SCHEMA_VERSION
                and {"network_receipts", "network_events", "network_sources"} <= tables
            )
        elif kind == "http":
            intact({"http_incidents", "http_receipts", "http_events"} <= tables)
        else:
            intact(
                kind == "joint"
                and marker == joint_case_store.APPLICATION_ID
                and version == joint_case_store.SCHEMA_VERSION
                and {"joint_meta", "joint_cases", "joint_case_revisions"} <= tables
            )
        destination.touch(mode=0o600, exist_ok=False)
        with closing(sqlite3.connect(destination)) as dst:
            src.backup(dst)
            dst.execute("PRAGMA journal_mode=DELETE")
            _valid(dst)
    return stats if kind == "ssh" else None


def _archive_jobs(db, path):
    from ..telemetry import ai_weekly

    if not path:
        return {}
    with closing(_read(path)) as src:
        _valid(src)
        intact(
            _tables(src) == set(AI)
            and src.execute("PRAGMA user_version").fetchone()[0] == 0
            and src.execute("PRAGMA application_id").fetchone()[0] == 0
        )
        meta = dict(src.execute("SELECT name,value FROM ai_meta"))
        intact(
            meta.get("queue_kind") in ("ssh", ai_weekly.OWNER_KIND)
            and "shared_budget_owner" not in meta
            and len(bytes.fromhex(meta["alias_secret"])) == 32
        )
        if meta["queue_kind"] == ai_weekly.OWNER_KIND:
            ai_weekly.validate_archive(src)
        else:
            intact(ai_weekly.stored_policy(src) is None)
        stats = _summarize(src, AI)
    db.execute(
        "ATTACH DATABASE ? AS archive", (path.as_uri() + "?immutable=1&mode=ro",)
    )
    for table in AI:
        db.execute(f"CREATE TABLE {table} AS SELECT * FROM archive.{table}")
        for op in ("INSERT", "DELETE", "UPDATE"):
            db.execute(f"""CREATE TRIGGER freeze_{table}_{op} BEFORE {op} ON {table}
                        BEGIN SELECT RAISE(ABORT,'offline archive'); END""")
    db.execute("CREATE UNIQUE INDEX archived_ai_ids ON ai_jobs(id)")
    db.execute("CREATE INDEX archived_ai_incident ON ai_jobs(incident_id,created)")
    db.execute("CREATE INDEX archived_ai_latest ON ai_jobs(created DESC,id DESC)")
    db.execute("CREATE INDEX archived_ai_reviews ON ai_audit(job_id,seq)")
    db.execute("CREATE UNIQUE INDEX archived_ai_names ON ai_meta(name)")
    db.execute("DETACH DATABASE archive")
    return stats


@contextmanager
def _locked(site):
    parent = site.directory.parent
    private_dir(parent)
    fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield fd
    finally:
        os.close(fd)


def _sync(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _archives(site, meta, *, full=False):
    for kind, data in meta["archives"].items():
        intact(kind in EXTRA)
        path = site.directory / f"{kind}.sqlite3"
        intact(
            identity(path) == data["file"]
            and path.stat().st_size == data["size"]
            and path.stat().st_mtime_ns == data["mtime"]
            and path.stat().st_ctime_ns == data["ctime"]
            and not path.stat().st_mode & 0o222
        )
        if full:
            intact(_source(path) == data["hash"])


def inspect(site):
    with transaction(site, frozen_ok=True) as db:
        meta = metadata(db, site)
        _archives(site, meta, full=True)
        _valid(db)
        if meta.get("shifts"):
            from .generation_view import active

            active(db, site, full=True)
        rows = audit.export(db, site)
        if meta["has_ai"]:
            intact(_summarize(db, AI) == {k: meta["baseline"][k] for k in AI})
        return dict(
            version=db.execute("PRAGMA user_version").fetchone()[0],
            status=meta["status"],
            id=meta["id"],
            counts={k: v["rows"] for k, v in meta["baseline"].items()},
            amounts=meta["amounts"],
            events=len(rows),
            users=db.execute("SELECT count(*) FROM team_people").fetchone()[0],
            changed=_summarize(db, LEGACY) != {k: meta["baseline"][k] for k in LEGACY},
        )


def migrate(
    site,
    config,
    *,
    operator,
    passphrase,
    members,
    jobs=None,
    checkpoint=lambda phase: None,
):
    """Caller supplies a synthetic pilot proof and independent enrollment offline.

    Publish by renaming an entirely checked private directory. A partial build
    cannot be served. A retry rechecks the same sources and never resets users.
    """
    require(
        OperatorVerifier().verify(
            operator,
            passphrase,
            config.operator_username,
            config.operator_password_pbkdf2,
        ),
        "credentials",
        401,
    )
    description = _description(config)
    enrolled = keys(configuration(site.directory, description))
    members = tuple(members)
    require(
        0 < len(members) <= 128
        and any(person.role == "admin" for person in members)
        and len({m.name for m in members}) == len(members),
        "invalid_account",
        422,
    )
    for person in members:
        validate_user(person.name, person.role, person.sources, enrolled)
        require(person.name != operator.lower(), "invalid_account", 422)
    require(
        len({_normalized(m.passphrase) for m in members} | {_normalized(passphrase)})
        == len(members) + 1,
        "password_reused",
        422,
    )
    paths = _paths(config, jobs)
    inputs = _inputs(config, jobs)
    roster = sorted([m.name, m.role, sorted(m.sources)] for m in members)
    identity_hash = digest([VERSION, description, inputs, operator, roster])
    with _locked(site) as parent:
        if os.path.lexists(site.directory):
            with transaction(site) as db:
                require(
                    metadata(db, site)["id"] == identity_hash, "migration_conflict", 409
                )
            return {**inspect(site), "created": False}
        hashes = {m.name: strong_hash(m.name, m.passphrase) for m in members}
        with TemporaryDirectory(dir=site.directory.parent, prefix=".offline-") as temp:
            root = Path(temp)
            out = root / NAME
            stats = _duplicate(paths["ssh"], out, "ssh")
            checkpoint("telemetry")
            archives = {}
            for kind in EXTRA:
                if kind in paths:
                    path = root / f"{kind}.sqlite3"
                    _duplicate(paths[kind], path, kind)
                    path.chmod(0o400)
                    archives[kind] = dict(
                        file=identity(path),
                        size=path.stat().st_size,
                        mtime=path.stat().st_mtime_ns,
                        ctime=path.stat().st_ctime_ns,
                        hash=fingerprint(path),
                    )
                    _sync(path)
            if "joint" in archives:
                spec = compile_joint_config(configuration(root, description))
                open_query(
                    spec.database_path,
                    spec.scope,
                    spec.limits,
                    catalog_min_seq=spec.catalog_min_seq,
                ).status()
            with closing(secure_open(out)) as db:
                stats.update(_archive_jobs(db, paths.get("ai")))
                checkpoint("archive")
                db.executescript("BEGIN IMMEDIATE;\n" + SCHEMA)
                db.execute(f"PRAGMA application_id={COLLABORATION_APP_ID}")
                db.execute(f"PRAGMA user_version={VERSION}")
                intact(_summarize(db, stats) == stats)
                amounts = accounting(db) if jobs else None
                audit.init(db, site)
                audit.add(
                    db,
                    site,
                    "migration",
                    "system",
                    "snapshot.imported",
                    manifest=identity_hash,
                    records=digest(stats),
                    amounts=digest(amounts),
                    account=site.mac("legacy", operator),
                )
                meta = dict(
                    id=identity_hash,
                    format=VERSION,
                    file=identity(out),
                    mode="offline",
                    status="ready",
                    policy_version=site.policy_version,
                    has_ai=bool(jobs),
                    sources=description,
                    archives=archives,
                    inputs=inputs,
                    baseline=stats,
                    amounts=amounts,
                    legacy=operator,
                )
                update_meta(db, site, meta)
                body, mac = make_row(site, "settings", {"history": True, "version": 1})
                db.execute("INSERT INTO team_settings VALUES(1,?,?)", (body, mac))
                for person in members:
                    for table in (
                        ("incident_triage_log", "ai_jobs", "ai_audit")
                        if jobs
                        else ("incident_triage_log",)
                    ):
                        require(
                            not db.execute(
                                f"SELECT 1 FROM {table} WHERE lower(actor)=? LIMIT 1",
                                (person.name,),
                            ).fetchone(),
                            "identity_collision",
                            409,
                        )
                    provision(db, site, person, hashes[person.name], enrolled)
                checkpoint("accounts")
                db.commit()
                _valid(db)
                audit.export(db, site)
            _sync(out)
            _sync(root)
            checkpoint("publish")
            intact(
                _inputs(config, jobs) == inputs and not os.path.lexists(site.directory)
            )
            root.rename(site.directory)
            os.fsync(parent)
    checkpoint("published")
    return {**inspect(site), "created": True}


def cutback(site, config, *, jobs=None):
    """Seal a pristine copy. Nothing is copied back to the pilot or overwritten."""
    with transaction(site, write=True) as db:
        meta = metadata(db, site)
        _archives(site, meta, full=True)
        rows = audit.export(db, site)
        safe = {
            "snapshot.imported",
            "account.created",
            "session.started",
            "session.ended",
            "session.revoked",
            "identity.denied",
            "audit.exported",
            "case.exported",
        }
        require(
            meta["inputs"] == _inputs(config, jobs)
            and meta["sources"] == _description(config)
            and meta["legacy"] == config.operator_username
            and all(e["event_type"] in safe for e in rows)
            and not db.execute("SELECT 1 FROM team_plans LIMIT 1").fetchone()
            and not db.execute("SELECT 1 FROM team_reviews LIMIT 1").fetchone()
            and not db.execute("SELECT 1 FROM team_simulation LIMIT 1").fetchone()
            and _summarize(db, meta["baseline"]) == meta["baseline"],
            "reconcile_required",
            409,
        )
        db.execute("DELETE FROM team_sessions")
        update_meta(db, site, {**meta, "status": "sealed"})
        audit.add(
            db,
            site,
            "migration",
            "system",
            "snapshot.sealed",
            reason="cutback",
            manifest=meta["id"],
        )
        return dict(status="sealed", id=meta["id"], overwritten=False)
