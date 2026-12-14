"""Independent, two-person review of a bounded, offline, versioned sample set.

Installation is an explicit offline operation. Only team-authenticated commands
may reach handle(), in a transaction opened by Directory.sensitive for all
exports, signatures, imports and decisions. There is no model or action path.
"""

from __future__ import annotations

import hmac
import re
import secrets
from typing import Annotated, Literal

from pydantic import Field, model_validator

from ..investigation.access import Rejected
from ..team import audit, identity, migration
from ..team.base import (
    IDENTIFIER,
    SHA,
    USER,
    checked,
    intact,
    make_row,
    metadata,
    require,
    transaction,
    update_meta,
)
from ..team.identity import Command, Confirm

FORMAT = 1
TTL = 24 * 60 * 60
MAX_SAMPLES = 512
MAX_REVISIONS = 64
MAX_POINTS = 32

Id = Annotated[str, Field(pattern=IDENTIFIER)]
Hash = Annotated[str, Field(pattern=SHA)]
Alias = Annotated[str, Field(pattern=r"^[0-9a-f]{16}$")]
Text = Annotated[str, Field(min_length=1, max_length=256)]
Seconds = Annotated[int, Field(ge=0, le=253402257599)]
Kind = Literal["failure", "success", "http", "network", "missing", "other"]
Verdict = Literal["escalate", "review", "dismiss"]
Status = Annotated[int, Field(ge=100, le=599)]
Port = Annotated[int, Field(ge=0, le=65535)]
References = Annotated[list[Id], Field(min_length=1, max_length=MAX_POINTS)]
PERSON = re.compile(r"[a-z0-9_-]{2,64}")


class Evidence(Command):
    """Private enrollment input. Never offered as a web request schema."""

    source: str = Field(pattern=r"^(ssh|http|network)/[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
    ref: Text
    at: Seconds
    kind: Kind
    peer: Text | None = None
    account: Text | None = None
    status: Status | None = None
    port: Port | None = None
    service: str | None = Field(
        default=None, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$"
    )


class Sample(Command):
    key: Text
    evidence: list[Evidence] = Field(min_length=1, max_length=MAX_POINTS)
    rule: Verdict
    advice: Verdict | None
    truth: Literal["positive", "negative", "unknown"]

    @model_validator(mode="after")
    def unique_references(self):
        if len({(e.source, e.ref) for e in self.evidence}) != len(self.evidence):
            raise ValueError("duplicate reference")
        return self


class Point(Command):
    id: Id
    channel: Literal["ssh", "http", "network"]
    source: Alias
    offset_s: Seconds
    kind: Kind
    peer: Alias | None = None
    account: Alias | None = None
    status: Status | None = None
    port: Port | None = None
    service: Alias | None = None


class Select(Command):
    sample_id: Id
    version: Hash


class Ticket(Select):
    stage: Literal["initial", "final"]
    issued: Seconds
    expires: Seconds
    signature: Hash


class Decision(Command):
    verdict: Verdict
    evidence: References
    elapsed_s: Seconds


class Packet(Select):
    phase: Literal["blind", "reveal"]
    simulated: bool
    evidence: list[Point] = Field(min_length=1, max_length=MAX_POINTS)
    ticket: Ticket
    initial: Decision | None = None
    rule: Verdict | None = None
    advice: Verdict | None = None
    signature: Hash


class Submission(Decision):
    ticket: Ticket
    signature: Hash


class Export(Select, Confirm):
    pass


class Answer(Confirm):
    verdict: Verdict
    evidence: References


class Submit(Answer):
    ticket: Ticket


class Seal(Answer):
    packet: Packet


class Import(Confirm):
    submission: Submission


POST = {
    "blind/list": (Command, "review", False),
    "blind/read": (Select, "review", False),
    "blind/export": (Export, "review", True),
    "blind/submit": (Submit, "review", True),
    "blind/seal": (Seal, "review", True),
    "blind/import": (Import, "review", True),
}


def _directory(site, meta):
    config = migration.configuration(site.directory, meta["sources"])
    return identity.Directory(site, migration.keys(config))


def _services(meta):
    return {
        "http/" + source["id"]: source["services"] for source in meta["sources"]["http"]
    }


def _visible(actor, services, doc):
    return actor.sources.issuperset(doc["sources"]) and all(
        service in services.get(source, ()) for source, service in doc["registrations"]
    )


def _roster(db, site, directory, study, reviewers):
    require(
        type(reviewers) is dict
        and len(reviewers) == 2
        and all(
            type(name) is str
            and re.fullmatch(USER, name)
            and type(person) is str
            and PERSON.fullmatch(person)
            for name, person in reviewers.items()
        )
        and len(set(reviewers.values())) == 2,
        "independent_reviewers",
        422,
    )
    roster = {}
    common = directory.enrolled
    for name, person in reviewers.items():
        user = identity.user(db, site, name)
        require(user and user["enabled"])
        reviewer = identity.principal(user, directory.enrolled)
        reviewer.need("review")
        common &= reviewer.sources
        roster[name] = site.mac("blind-person", [study, person])
    return roster, common


def _catalog(db, site, meta):
    """A current-version index anchored in both the manifest and the audit log."""
    state = meta.get("blind")
    require(state, "not_found", 404)
    intact(state["format"] == FORMAT)
    row = db.execute("SELECT * FROM team_blind_index WHERE id=1").fetchone()
    intact(row and row["mac"] == state["head"])
    current = checked(site, "blind-index", row)
    intact(current["team"] == meta["id"])
    seq = db.execute(
        "SELECT max(seq) FROM team_audit WHERE flow_id='blind'"
    ).fetchone()[0]
    intact(seq == state["sequence"])
    event = audit.entry(db, site, seq)
    intact(event["payload"]["manifest"] == state["head"])
    return current


def assigned(db, site, reviewer):
    """Expose a study link only to a currently enrolled team member."""
    if not reviewer.can("review"):
        return False
    catalog = _catalog(db, site, metadata(db, site))
    return reviewer.name in catalog["roster"]


def _commit(db, site, meta, catalog, actor, event, now, **payload):
    catalog["updated"] = now
    body, mac = make_row(site, "blind-index", catalog)
    db.execute("INSERT OR REPLACE INTO team_blind_index VALUES(1,?,?)", (body, mac))
    seq = audit.add(
        db,
        site,
        actor.name if actor else "migration",
        actor.role if actor else "system",
        event,
        flow="blind",
        now=now,
        manifest=mac,
        actor_epoch=actor.epoch if actor else None,
        **payload,
    )
    state = dict(format=FORMAT, head=mac, sequence=seq)
    update_meta(db, site, {**meta, "blind": state})


def _load(db, site, catalog, sample_id, entry=None):
    revision, mac = entry or catalog["current"][sample_id]
    row = db.execute(
        "SELECT * FROM team_blind_versions WHERE sample_id=? AND revision=?",
        (sample_id, revision),
    ).fetchone()
    intact(row and row["mac"] == mac)
    doc = checked(site, ["blind-version", catalog["study"], sample_id, revision], row)
    intact(doc["sample_id"] == sample_id and doc["revision"] == revision)
    return doc


def _save(db, site, catalog, doc, *, new=False):
    sid, revision = doc["sample_id"], doc["revision"]
    body, mac = make_row(site, ["blind-version", catalog["study"], sid, revision], doc)
    if new:
        db.execute(
            "INSERT INTO team_blind_versions VALUES(?,?,?,?)",
            (sid, revision, body, mac),
        )
    else:
        previous = catalog["current"][sid]
        updated = db.execute(
            """UPDATE team_blind_versions SET body=?,mac=?
               WHERE sample_id=? AND revision=? AND mac=?""",
            (body, mac, sid, revision, previous[1]),
        )
        intact(updated.rowcount == 1)
    catalog["current"][sid] = [revision, mac]


def _point(site, version, origin, event):
    def alias(field):
        return site.mac("blind-alias", [version, field, event[field]])[:16]

    return dict(
        id=site.mac("blind-ref", [version, event["source"], event["ref"]])[:32],
        channel=event["source"].split("/")[0],
        source=alias("source"),
        offset_s=event["at"] - origin,
        kind=event["kind"],
        **{
            field: alias(field)
            for field in ("peer", "account", "service")
            if event[field] is not None
        },
        **{
            field: event[field]
            for field in ("port", "status")
            if event[field] is not None
        },
    )


def _prepare(db, site, catalog, data, scope, services):
    sid = site.mac("blind-id", [catalog["study"], data["key"]])[:32]
    points = data["evidence"]
    sources = sorted({e["source"] for e in points})
    require(scope.issuperset(sources))
    for e in points:
        require(
            e["service"] in services.get(e["source"], ())
            if e["source"].startswith("http/")
            else e["service"] is None
        )
    points.sort(key=lambda e: (e["at"], e["source"], e["ref"]))
    # The keyed commitment covers the private key, raw identifiers and truth.
    # None of these fields are persisted in clear, even in the sample table.
    commitment = site.mac("blind-content", [sid, data])
    revision, previous = 1, None
    if sid in catalog["current"]:
        old = _load(db, site, catalog, sid)
        if old["commitment"] == commitment:
            return old, False
        revision = old["revision"] + 1
        previous = catalog["current"][sid][1]
    require(revision <= MAX_REVISIONS, "revision_limit", 409)
    version = site.mac("blind-sample", [sid, revision, commitment])
    evidence = [_point(site, version, points[0]["at"], point) for point in points]
    intact(len({point["id"] for point in evidence}) == len(points))
    return dict(
        sample_id=sid,
        revision=revision,
        previous=previous,
        version=version,
        commitment=commitment,
        sources=sources,
        registrations=sorted(
            {(e["source"], e["service"]) for e in points if e["service"] is not None}
        ),
        evidence=evidence,
        rule=data["rule"],
        advice=data["advice"],
        opens={"initial": {}, "final": {}},
        answers={"initial": {}, "final": {}},
    ), True


def install(site, samples, *, reviewers, simulated=True):
    """Upsert a trusted offline batch atomically. Never exposed over HTTP."""
    require(type(simulated) is bool, "invalid_mode", 422)
    batch = []
    for sample in samples:
        require(len(batch) < MAX_SAMPLES, "sample_limit", 422)
        batch.append(Sample.model_validate(sample).model_dump())
    require(batch, "no_samples", 422)
    require(len({s["key"] for s in batch}) == len(batch), "duplicate_key", 422)
    with transaction(site, write=True) as db:
        now = site.now()
        meta = metadata(db, site)
        directory = _directory(site, meta)
        if "blind" in meta:
            catalog = _catalog(db, site, meta)
            require(now >= catalog["updated"], "clock", 409)
            roster, scope = _roster(db, site, directory, catalog["study"], reviewers)
            require(
                catalog["roster"] == roster and catalog["simulated"] == simulated,
                "study_conflict",
                409,
            )
        else:
            study = secrets.token_hex(16)
            roster, scope = _roster(db, site, directory, study, reviewers)
            catalog = dict(
                study=study,
                team=meta["id"],
                roster=roster,
                simulated=simulated,
                current={},
            )
            # Single statements preserve the enclosing migration transaction.
            db.execute(
                """CREATE TABLE team_blind_index(
                   id INTEGER PRIMARY KEY CHECK(id=1), body TEXT NOT NULL, mac TEXT NOT NULL)"""
            )
            db.execute(
                """CREATE TABLE team_blind_versions(
                   sample_id TEXT NOT NULL, revision INTEGER NOT NULL,
                   body TEXT NOT NULL, mac TEXT NOT NULL, PRIMARY KEY(sample_id,revision))"""
            )
        services = _services(meta)
        changed = 0
        items = []
        for data in batch:
            doc, new = _prepare(db, site, catalog, data, scope, services)
            if new:
                _save(db, site, catalog, doc, new=True)
                changed += 1
            items.append(dict(sample_id=doc["sample_id"], version=doc["version"]))
        require(len(catalog["current"]) <= MAX_SAMPLES, "sample_limit", 409)
        if changed:
            _commit(db, site, meta, catalog, None, "blind.loaded", now, count=changed)
        return dict(simulated=simulated, count=len(items), changed=changed, items=items)


def verify(site):
    """Read-only archive verification for offline recovery, including prior versions."""
    with transaction(site, frozen_ok=True) as db:
        catalog = _catalog(db, site, metadata(db, site))
        audit.export(db, site)
        counts = dict(versions=0, initial=0, final=0, completed=0)
        for sid, (revision, mac) in catalog["current"].items():
            for number in range(revision, 0, -1):
                doc = _load(db, site, catalog, sid, (number, mac))
                counts["versions"] += 1
                for stage in ("initial", "final"):
                    counts[stage] += len(doc["answers"][stage])
                counts["completed"] += int(len(doc["answers"]["final"]) == 2)
                mac = doc["previous"]
            intact(mac is None)
        rows = db.execute("SELECT count(*) FROM team_blind_versions").fetchone()[0]
        intact(rows == counts["versions"])
        return dict(
            simulated=catalog["simulated"], count=len(catalog["current"]), **counts
        )


def _phase(doc, person):
    initial, final = doc["answers"]["initial"], doc["answers"]["final"]
    if person not in initial:
        return "blind"
    if len(initial) != 2:
        return "waiting"
    if person not in final:
        return "reveal"
    return "complete" if len(final) == 2 else "waiting_final"


def _listing(db, site, catalog, actor, person, services):
    items = []
    for sid in catalog["current"]:
        doc = _load(db, site, catalog, sid)
        if _visible(actor, services, doc):
            items.append(
                dict(
                    sample_id=sid,
                    version=doc["version"],
                    phase=_phase(doc, person),
                    evidence_count=len(doc["evidence"]),
                )
            )
    # Never use enrollment order, hidden labels or recommendations for ranking.
    items.sort(key=lambda item: site.mac("blind-order", [person, item["sample_id"]]))
    return dict(items=items, simulated=catalog["simulated"])


def _signed(site, binding, kind, data):
    signature = site.mac("blind-" + kind, [binding, data])
    return {**data, "signature": signature}


def _authenticate(site, binding, kind, signed):
    data = signed.model_dump(exclude_unset=True, exclude={"signature"})
    expected = _signed(site, binding, kind, data)
    require(
        hmac.compare_digest(expected["signature"], signed.signature),
        "invalid_packet",
        403,
    )


def _view(site, catalog, doc, person, binding, now):
    phase = _phase(doc, person)
    result = dict(
        sample_id=doc["sample_id"],
        version=doc["version"],
        phase=phase,
        simulated=catalog["simulated"],
        evidence=doc["evidence"],
    )
    initial, final = doc["answers"]["initial"], doc["answers"]["final"]
    if phase in ("reveal", "waiting_final", "complete"):
        result.update(initial=initial[person], rule=doc["rule"], advice=doc["advice"])
    if phase in ("waiting_final", "complete"):
        result["final"] = final[person]
    if phase == "complete":
        peer = next(other for other in initial if other != person)
        result["comparison"] = dict(
            peer_initial=initial[peer],
            peer_final=final[peer],
            initial_disagreement=initial[person]["verdict"] != initial[peer]["verdict"],
            final_disagreement=final[person]["verdict"] != final[peer]["verdict"],
            changed=initial[person]["verdict"] != final[person]["verdict"],
            peer_changed=initial[peer]["verdict"] != final[peer]["verdict"],
        )
    changed = False
    if phase in ("blind", "reveal"):
        stage = "initial" if phase == "blind" else "final"
        clocks = doc["opens"][stage]
        clock = clocks.get(person)
        if not clock or clock["binding"] != binding or now >= clock["issued"] + TTL:
            clock = clocks[person] = dict(
                opened=clock["opened"] if clock else now,
                issued=now,
                binding=binding,
            )
            changed = True
        ticket = dict(
            sample_id=doc["sample_id"],
            version=doc["version"],
            stage=stage,
            issued=clock["issued"],
            expires=min(clock["issued"] + TTL, 253402257599),
        )
        result["ticket"] = _signed(site, binding, "ticket", ticket)
    return result, changed


def _receive(db, site, actor, doc, person, binding, command, now):
    """Return a sealed file, a durable conflict rejection, or None on acceptance."""
    if isinstance(command, Import):
        _authenticate(site, binding, "submission", command.submission)
        proposed = command.submission
        ticket = proposed.ticket
    elif isinstance(command, Seal):
        _authenticate(site, binding, "packet", command.packet)
        proposed = command
        ticket = command.packet.ticket
    else:
        proposed = command
        ticket = command.ticket
    _authenticate(site, binding, "ticket", ticket)
    slot = doc["opens"][ticket.stage].get(person)
    require(
        slot
        and slot["binding"] == binding
        and slot["issued"] == ticket.issued
        and ticket.issued <= now,
        "expired",
        409,
    )
    if now >= ticket.expires:
        # Only a verified ticket for this still-current slot can advance the
        # durable clock. Returning the rejection lets sensitive() commit first.
        return Rejected("expired", 409)
    refs = sorted(proposed.evidence)
    require(
        len(refs) == len(set(refs))
        and set(refs) <= {point["id"] for point in doc["evidence"]},
        "invalid_evidence",
        422,
    )
    elapsed = now - slot["opened"]
    if isinstance(command, Import):
        require(proposed.elapsed_s <= elapsed, "clock", 409)
        elapsed = proposed.elapsed_s
    decision = dict(verdict=proposed.verdict, evidence=refs, elapsed_s=elapsed)
    previous = doc["answers"][ticket.stage].get(person)
    details = dict(
        reference=ticket.sample_id, version=ticket.version, kind=ticket.stage
    )
    if previous:
        same = previous["verdict"] == proposed.verdict and previous["evidence"] == refs
        reason = "duplicate" if same else "conflict"
        audit.record(
            db,
            site,
            actor,
            "blind.rejected",
            reason=reason,
            decision=site.mac("blind-attempt", [binding, ticket.signature, decision]),
            **details,
        )
        # Directory.sensitive commits the audit event, then raises this rejection.
        return Rejected(reason, 409)
    phase = "blind" if ticket.stage == "initial" else "reveal"
    require(_phase(doc, person) == phase, "stale", 409)
    if isinstance(command, Seal):
        data = dict(ticket=ticket.model_dump(), **decision)
        submission = _signed(site, binding, "submission", data)
        audit.record(
            db, site, actor, "blind.sealed", decision=submission["signature"], **details
        )
        return dict(submission=submission)
    doc["answers"][ticket.stage][person] = decision
    return None


def handle(db, site, actor, resource, command):
    """Team.post transaction handler. Fresh commands require Directory.sensitive."""
    require(resource in POST, "not_found", 404)
    schema, operation, _ = POST[resource]
    require(type(command) is schema, "invalid_request", 422)
    meta = metadata(db, site)
    current = _directory(site, meta).check(db, actor.session)
    require(current == actor, "login", 401)
    current.need(operation)
    if resource in {"blind/export", "blind/seal"}:
        current.need("cases.export")
    catalog = _catalog(db, site, meta)
    person = catalog["roster"].get(current.name)
    require(person)
    now = site.now()
    require(now >= catalog["updated"], "clock", 409)
    if resource == "blind/list":
        return _listing(db, site, catalog, current, person, _services(meta))

    binding = site.mac(
        "blind-authority",
        [catalog["study"], person, current.binding, site.policy_version],
    )
    if isinstance(command, Import):
        selector = command.submission.ticket
    elif isinstance(command, Seal):
        selector = command.packet.ticket
    elif isinstance(command, Submit):
        selector = command.ticket
    else:
        selector = command
    sid = selector.sample_id
    require(sid in catalog["current"], "not_found", 404)
    doc = _load(db, site, catalog, sid)
    require(_visible(current, _services(meta), doc), "not_found", 404)
    require(doc["version"] == selector.version, "stale", 409)
    details = dict(reference=sid, version=doc["version"])
    accepted = isinstance(command, (Import, Submit))
    if isinstance(selector, Ticket):
        reply = _receive(db, site, current, doc, person, binding, command, now)
        if reply is not None:
            if (
                isinstance(reply, Rejected)
                and reply.code == "expired"
                and now > catalog["updated"]
            ):
                _commit(
                    db,
                    site,
                    meta,
                    catalog,
                    current,
                    "blind.expired",
                    now,
                    kind=selector.stage,
                    **details,
                )
            return reply
        details["kind"] = selector.stage

    view, opened = _view(site, catalog, doc, person, binding, now)
    if accepted or opened:
        event = {
            "blind/import": "blind.imported",
            "blind/submit": "blind.submitted",
        }.get(resource, "blind.opened")
        _save(db, site, catalog, doc)
        _commit(db, site, meta, catalog, current, event, now, **details)
    if isinstance(command, Export):
        require("ticket" in view, "closed", 409)
        packet = _signed(site, binding, "packet", view)
        audit.record(db, site, current, "blind.exported", **details)
        return dict(packet=packet)
    return view


def call(directory, session, csrf, resource, data):
    """Offline equivalent of a team's authenticated POST, with no HTTP listener."""
    require(resource in POST, "not_found", 404)
    schema, permission, fresh = POST[resource]
    actor = directory.lookup(session, csrf=csrf)
    actor.need(permission)
    command = schema.model_validate(data)

    def run(db, current, value):
        return handle(db, directory.site, current, resource, value)

    if fresh:
        return directory.sensitive(actor, command, permission, run)
    with transaction(directory.site, write=resource != "blind/list") as db:
        return run(db, actor, command)
