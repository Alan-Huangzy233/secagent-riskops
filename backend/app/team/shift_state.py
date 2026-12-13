"""Signed queue records. One change, its immutable history and its audit share a commit."""

from __future__ import annotations

from ..investigation.access import digest
from . import audit
from .base import checked, intact, make_row, require

MAX_CASES = 20_000
MAX_LINKS = 32


def sources(doc):
    return sorted(
        set(doc["facts"]["sources"]).union(*(v["sources"] for v in doc["links"]))
    )


def visible(doc, viewer):
    return viewer.sources is None or set(sources(doc)) <= viewer.sources


def lookup_sql(where=""):
    return (
        """SELECT s.*,e.seq AS latest,e.mac AS event_mac FROM team_shifts s
    LEFT JOIN team_shift_events e ON e.incident=s.incident AND
    e.revision=(SELECT max(x.revision) FROM team_shift_events x WHERE x.incident=s.incident)
    """
        + where
    )


def _unpack(site, row):
    doc = checked(site, "shift", row)
    intact(
        row["incident"] == doc["id"]
        and row["revision"] == doc["version"]
        and row["latest"] == doc["seq"]
        and row["event_mac"] == doc["event_mac"]
    )
    return doc


def load(db, site, iid, viewer=None):
    row = db.execute(lookup_sql("WHERE s.incident=?"), (iid,)).fetchone()
    require(row, "not_found", 404)
    doc = _unpack(site, row)
    require(viewer is None or visible(doc, viewer), "not_found", 404)
    return doc


def rows(db, site):
    for i, row in enumerate(
        db.execute(lookup_sql("ORDER BY s.incident LIMIT ?"), (MAX_CASES + 1,))
    ):
        require(i < MAX_CASES, "queue_limit", 503)
        yield _unpack(site, row)


def history(db, site, doc, viewer, *, offset=0, limit=30):
    result = []
    expected = doc["version"] - offset
    for row in db.execute(
        """SELECT * FROM team_shift_events WHERE incident=? AND revision<=?
           ORDER BY revision DESC LIMIT ?""",
        (doc["id"], expected, limit),
    ):
        event = checked(site, "shift-event", row)
        intact(
            row["seq"] == event["seq"]
            and event["id"] == row["incident"] == doc["id"]
            and event["version"] == row["revision"] == expected
        )
        record = audit.entry(db, site, event["seq"])
        intact(
            record["payload"].get("binding")
            == site.mac(
                "shift-history",
                {key: value for key, value in event.items() if key != "seq"},
            )
            and record["actor"] == event["actor"]
        )
        if viewer.sources is None or set(event["sources"]) <= viewer.sources:
            result.append(
                {
                    k: v
                    for k, v in event.items()
                    if k not in ("sources", "binding", "id", "seq")
                }
            )
        expected -= 1
    intact(expected == max(0, doc["version"] - offset - limit))
    return result, expected


def new(facts, now):
    return dict(
        id=facts["id"],
        version=0,
        facts=facts,
        links=[],
        support=None,
        owner=None,
        owner_binding=None,
        offer=None,
        submission=None,
        archive=None,
        recheck=False,
        changes=[],
        change_sources=[],
        opened=now,
        since=now,
        changed=now,
    )


def save(
    db,
    site,
    actor,
    doc,
    action,
    *,
    reason="",
    reference=None,
    target=None,
    request=None,
    before=(),
    now=None,
    changes=None,
):
    now = now if now is not None else site.now()
    require(now >= doc["changed"], "clock_changed", 409)
    old = doc["version"]
    iid = doc["id"]
    doc.update(version=old + 1, changed=now, last=action)
    # Restrict withdrawn references and free text to the complete scope at write time.
    event = dict(
        id=iid,
        actor=actor.name,
        at=now,
        action=action,
        sources=sorted(set(before).union(sources(doc))),
        version=old + 1,
        owner=doc["owner"],
        reason=reason,
        reference=reference,
        target=target,
        changes=changes,
        binding=site.mac("shift-content", doc),
    )
    seq = audit.record(
        db,
        site,
        actor,
        "shift." + action,
        case=site.mac("shift-id", iid),
        version=old + 1,
        before=old,
        target=target,
        request=request,
        binding=site.mac("shift-history", event),
        evidence=doc["facts"]["material"],
        note_digest=site.mac("shift-note", reason),
    )
    body, mac = make_row(site, "shift-event", dict(event, seq=seq))
    doc.update(seq=seq, event_mac=mac)
    payload = make_row(site, "shift", doc)
    if old:
        cursor = db.execute(
            "UPDATE team_shifts SET revision=?,body=?,mac=? WHERE incident=? AND revision=?",
            (old + 1, *payload, iid, old),
        )
    else:
        cursor = db.execute(
            "INSERT INTO team_shifts VALUES(?,?,?,?)", (iid, 1, *payload)
        )
    require(cursor.rowcount == 1, "version_changed", 409)
    db.execute(
        "INSERT INTO team_shift_events VALUES(?,?,?,?,?)",
        (seq, iid, old + 1, body, mac),
    )


def remember(db, site, actor, cmd, command_hash, doc):
    ack = dict(
        incident_id=doc["id"],
        version=doc["version"],
        action=cmd.action,
        request_id=cmd.request_id,
    )
    payload = make_row(
        site,
        "shift-receipt",
        dict(
            actor=actor.name,
            binding=actor.binding,
            ack=ack,
            command=command_hash,
            sources=sources(doc),
        ),
    )
    db.execute(
        "INSERT INTO team_shift_receipts VALUES(?,?,?,?,?)",
        (actor.name, cmd.request_id, doc["id"], *payload),
    )
    return dict(ack, replay=False)


def replay(db, site, actor, cmd, command_hash):
    row = db.execute(
        "SELECT * FROM team_shift_receipts WHERE actor=? AND request_id=?",
        (actor.name, cmd.request_id),
    ).fetchone()
    if row is None:
        return None
    value = checked(site, "shift-receipt", row)
    ack = value["ack"]
    intact(
        value["actor"] == row["actor"]
        and ack["incident_id"] == row["incident"]
        and ack["request_id"] == row["request_id"]
    )
    require(
        value["binding"] == actor.binding and set(value["sources"]) <= actor.sources
    )
    require(command_hash == value["command"], "request_conflict", 409)
    return dict(ack, replay=True)


def evidence_changed(doc):
    # An attach/withdraw pair cannot resurrect an old, signed review.
    doc["support"] = digest(
        [
            doc["support"],
            doc["version"],
            doc["facts"]["material"],
            sorted(link["reference"] for link in doc["links"]),
        ]
    )
    doc["submission"] = None
    doc["offer"] = None


def review_changed(db, site, actor, iid):
    doc = load(db, site, iid)
    if doc["archive"]:
        doc.update(recheck=True, archive=None, since=site.now())
    doc.update(submission=None, offer=None)
    save(db, site, actor, doc, "reviewed")
