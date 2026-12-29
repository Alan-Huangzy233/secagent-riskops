"""Read-only projections and version-bound review writes over the isolated copy."""

from __future__ import annotations

from datetime import datetime
import json
from types import SimpleNamespace

from pydantic import Field, SecretStr

from ..investigation import cases, model
from ..investigation.access import Rejected, digest
from ..telemetry.ai_jobs import Jobs
from ..telemetry.ai_summary import Aliases
from ..telemetry.ai_triage import Service
from ..telemetry.store import TelemetryStore, TRIAGE_TRANSITIONS, _bounded_text
from . import audit
from .base import SHA, checked, intact, make_row, metadata, require, stamp
from .identity import Confirm


class Review(cases.Review):
    passphrase: SecretStr = Field(min_length=1, max_length=256)


class ExportCase(Confirm):
    incident_id: str = Field(min_length=1, max_length=256)
    version: str = Field(pattern=SHA)


class Setting(Confirm):
    history: bool
    version: int = Field(ge=1, le=2**31)


class Snapshot(TelemetryStore):
    """Only the existing read helpers and the static, in-transaction triage method."""

    def __init__(self, config):
        self.path = config.database_path
        self.retention_days = config.retention_days

    def _connection(self, *args, **kwargs):
        raise ValueError("no collectors in collaboration mode")


class Archive:
    """No settings, provider, worker or enqueue method. Validate archived replies only."""

    _checked = Service._checked
    _budget = Jobs._budget

    def __init__(self, db, site):
        row = db.execute(
            "SELECT value FROM ai_meta WHERE name='alias_secret'"
        ).fetchone()
        intact(row)
        self.aliases = Aliases(bytes.fromhex(row[0]))
        self.jobs = SimpleNamespace(clock=site.clock)


def settings(db, site):
    row = db.execute("SELECT * FROM team_settings WHERE id=1").fetchone()
    intact(row)
    return checked(site, "settings", row)


def visible_settings(db, site):
    return dict(
        **settings(db, site), paid=False, automatic=False, mode="offline", model=None
    )


def configure(db, site, actor, command):
    from .plans import invalidate_all

    actor.need("settings")
    current = settings(db, site)
    require(
        current["version"] == command.version and current["history"] != command.history,
        "stale",
        409,
    )
    data = dict(history=command.history, version=current["version"] + 1)
    body, mac = make_row(site, "settings", data)
    cur = db.execute("UPDATE team_settings SET body=?,mac=? WHERE id=1", (body, mac))
    intact(cur.rowcount == 1)
    audit.record(
        db,
        site,
        actor,
        "settings.changed",
        reason="archive_visibility",
        before=current["history"],
        after=data["history"],
        version=data["version"],
    )
    invalidate_all(db, site, actor)
    return visible_settings(db, site)


def budget(db, site):
    from ..telemetry import ai_weekly
    from .migration import accounting

    meta = metadata(db, site)
    if not meta["has_ai"]:
        return dict(mode="no_archive", paid=False)
    amounts = accounting(db)
    intact(amounts == meta["amounts"])
    origin = audit.entry(db, site, 1)
    intact(
        origin["event_type"] == "snapshot.imported"
        and origin["payload"]["manifest"] == meta["id"]
    )
    # No rollover from the browser clock. Even pre-extension copies carry
    # the signed time of the first successful archive import.
    captured = datetime.fromisoformat(origin["recorded_at"])
    intact(captured.tzinfo is not None)
    at = int(captured.timestamp())
    period, _, _ = ai_weekly.snapshot(db, at, include_unknown=True)
    return dict(
        mode="archive",
        paid=False,
        accounting=amounts,
        as_of=at,
        period=period,
    )


def _visible(db, site):
    return settings(db, site)["history"] and metadata(db, site)["has_ai"]


def _access(row, viewer):
    # Archived proposals can refer to older aliases. Check every local reference,
    # even when the queue row has an accessible primary incident id.
    case = json.loads(row["dossier_json"])
    if case.get("kind") != "ssh":
        return False
    local = json.loads(row["local_json"])
    return all(
        viewer.allows("ssh", item["source_id"])
        if "source_id" in item
        else "trusted_context_id" in item and viewer.sources is None
        for item in local["local_refs"].values()
    )


def recent(db, site, state, viewer):
    if not _visible(db, site):
        return []
    jobs = []
    for row in db.execute("""SELECT id,created,incident_id,state,dossier_json,local_json
            FROM ai_jobs ORDER BY created DESC,id DESC LIMIT 40"""):
        try:
            cases.scope(db, state.config, viewer, row["incident_id"])
            if _access(row, viewer):
                jobs.append(
                    {k: row[k] for k in ("id", "created", "incident_id", "state")}
                )
                if len(jobs) >= 12:
                    break
        except Rejected:
            continue
    return jobs


def history(db, site, state, viewer, detail):
    if detail["channel"] != "ssh" or not _visible(db, site):
        return
    archive = Archive(db, site)
    ai = detail["ai"]
    iid = detail["case"]["incident_id"]
    facts, snapshot = cases._identity(db, state, viewer, iid, large=True)
    require(facts["version"] == detail["case"]["version"], "evidence_changed", 409)
    rows = db.execute(
        """SELECT * FROM ai_jobs WHERE incident_id IN (SELECT value FROM json_each(?))
                    ORDER BY created DESC,id DESC LIMIT 20""",
        (json.dumps(snapshot["related_incident_ids"]),),
    )
    for row in rows:
        try:
            cases.scope(db, state.config, viewer, row["incident_id"])
            if _access(row, viewer):
                ai["jobs"].append(model._job(db, archive, row, None, viewer))
        except Rejected:
            continue
    ai["history"] = "archived"


def _ai(db, site, viewer, iid):
    """Bind the newest accessible exact-case record, with no decision authority."""
    if not _visible(db, site):
        return None
    row = db.execute(
        "SELECT * FROM ai_jobs WHERE incident_id=? ORDER BY created DESC,id DESC LIMIT 1",
        (iid,),
    ).fetchone()
    if not row:
        return None
    require(_access(row, viewer), "restricted_history", 409)
    case = json.loads(row["dossier_json"])
    intact(case["incident_id"] == Archive(db, site).aliases("I", iid))
    return dict(
        job=row["id"],
        revision=case["revision"],
        state=row["state"],
        result=digest(dict(row)),
    )


def refs(site, iid, job):
    return dict(
        case=site.mac("case", iid),
        ai=site.mac("job", job["job"]) if job else None,
        ai_result=job["result"] if job else None,
        ai_revision=site.mac("job-revision", job["revision"]) if job else None,
    )


def _log(db, iid):
    row = db.execute(
        """SELECT * FROM incident_triage_log WHERE incident_id=?
                      ORDER BY seq DESC LIMIT 1""",
        (iid,),
    ).fetchone()
    intact(row)
    return dict(row)


def review(db, site, state, person, viewer, command):
    from .plans import invalidate_case

    person.need("review")
    try:
        note = _bounded_text(command.note.strip(), "note", 300)
    except ValueError:
        raise Rejected("invalid_note", 422) from None
    iid = command.incident_id
    before, _ = cases._identity(db, state, viewer, iid, large=True)
    require(
        before["version"] == command.version
        and iid == before["incident_id"]
        and command.state in TRIAGE_TRANSITIONS[before["triage"]],
        "evidence_changed",
        409,
    )
    job = _ai(db, site, viewer, iid)
    now = site.now()
    intact(
        state.store._set_triage(
            db,
            iid,
            command.state,
            stamp(now),
            actor=person.name,
            cause="manual",
            note=note,
        )
    )
    facts, _ = cases._identity(db, state, viewer, iid, large=True)
    row = _log(db, iid)
    seq = facts["last_review"]
    intact(
        row["seq"] == seq
        and row["actor"] == person.name
        and row["note"] == note
        and row["to_state"] == facts["triage"] == command.state
    )
    record_hash = site.mac("review", row)
    alert = digest(
        [facts["rules"], facts["assessment"], facts["first_seen"], facts["last_seen"]]
    )
    event = audit.record(
        db,
        site,
        person,
        "case.reviewed",
        **refs(site, iid, job),
        reason="manual",
        review=seq,
        review_hash=record_hash,
        note_digest=site.mac("annotation", note),
        before=before["triage"],
        after=command.state,
        previous=before["version"],
        revision=facts["version"],
        alert=alert,
        score=facts["assessment"]["score"],
        evidence=facts["evidence_sha256"],
    )
    body, mac = make_row(
        site,
        "review-ref",
        dict(
            event=event,
            incident=iid,
            seq=seq,
            record=record_hash,
            revision=facts["version"],
            job=job,
        ),
    )
    saved = db.execute(
        "INSERT INTO team_reviews VALUES(?,?,?,?)", (seq, iid, body, mac)
    )
    intact(saved.rowcount == 1)
    invalidate_case(db, site, person, iid)
    if getattr(state, "support_version", None) is not None:
        from .shift_state import review_changed

        review_changed(db, site, person, iid)
    return dict(
        changed=True,
        incident_id=iid,
        state=command.state,
        version=facts["version"],
        review=seq,
    )


def binding(db, site, state, viewer, iid):
    """An old single-operator authorization can never serve as team review proof."""
    facts, snapshot = cases._identity(db, state, viewer, iid)
    require(
        iid == facts["incident_id"]
        and facts["triage"] == "acknowledged"
        and facts["evidence_count"] > 0,
        "review_required",
        409,
    )
    seq = facts["last_review"]
    row = db.execute(
        "SELECT * FROM team_reviews WHERE seq=? AND incident=?", (seq, iid)
    ).fetchone()
    require(row, "review_required", 409)
    data = checked(site, "review-ref", row)
    log = _log(db, iid)
    intact(
        data["incident"] == iid
        and data["seq"] == seq == log["seq"]
        and log["to_state"] == "acknowledged"
        and log["cause"] == "manual"
    )
    site.check("review", log, data["record"])
    entry = audit.entry(db, site, data["event"])
    intact(
        entry["actor"] == log["actor"]
        and entry["event_type"] == "case.reviewed"
        and entry["payload"]["review_hash"] == data["record"]
        and entry["payload"]["revision"] == data["revision"]
    )
    job = _ai(db, site, viewer, iid)
    require(
        data["revision"] == facts["version"] and job == data["job"],
        "evidence_changed",
        409,
    )
    sources = ["ssh/" + key for key in facts["source_ids"]]
    if getattr(state, "support_version", None) is not None:
        from . import shift_state

        document = shift_state.load(db, site, iid, viewer)
        require(not any(link["stale"] for link in document["links"]), "evidence_changed", 409)
        sources = shift_state.sources(document)
    return dict(
        incident=iid,
        version=facts["version"],
        review=seq,
        review_hash=data["record"],
        review_event=data["event"],
        alert=entry["payload"]["alert"],
        score=facts["assessment"]["score"],
        rule_count=len(facts["rules"]),
        review_by=log["actor"],
        evidence=facts["evidence_sha256"],
        job=job,
        observations=facts["evidence_count"],
        revision=snapshot["revision"],
        sources=sources,
        gaps=facts["gaps"],
    )


def export_case(db, site, state, person, viewer, command):
    person.need("cases.export")
    facts, _ = cases._identity(db, state, viewer, command.incident_id)
    require(facts["version"] == command.version, "evidence_changed", 409)
    key = site.mac("case", facts["incident_id"])
    data = {
        k: facts[k]
        for k in (
            "version",
            "evidence_count",
            "evidence_sha256",
            "triage",
            "first_seen",
            "last_seen",
            "last_review",
            "gaps",
        )
    }
    data.update(
        case=key,
        reviews=[
            {k: row[k] for k in ("seq", "at", "from_state", "to_state", "cause")}
            for row in facts["log"]
        ],
        more_reviews=facts["more_reviews"],
    )
    audit.record(
        db,
        site,
        person,
        "case.exported",
        case=key,
        revision=facts["version"],
        result=digest(data),
        reason="redacted",
    )
    return data
