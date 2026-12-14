"""Bounded UTC handoff files and private bookmarks for an isolated team copy."""

from __future__ import annotations

from collections import Counter
import hmac

from pydantic import Field, model_validator

from ..investigation.access import digest
from . import audit, evidence, migration, shift_state, shifts
from .base import SHA, intact, metadata, require
from .identity import Command, Confirm

MAX_ITEMS = 2000
MAX_HISTORY = 8000
MAX_CALLS = 8000
FORMAT = "riskops-brief-v1"
CHANGE_ACTIONS = {"updated", "attach", "withdraw"}


class Window(Confirm):
    start: int = Field(ge=1, le=253402257600)
    end: int = Field(ge=2, le=253402257600)
    previous: str | None = Field(default=None, pattern=SHA)

    @model_validator(mode="after")
    def bounded(self):
        if not 0 < self.end - self.start <= 86400:
            raise ValueError("invalid_window")
        return self


class Bookmark(Command):
    reference: str = Field(pattern=r"^[cf]\.[a-f0-9]{64}\.[a-f0-9]{64}\.[a-f0-9]{64}$")


POST = {
    "brief/cases": (Window, "cases.export", True),
    "brief/fees": (Window, "budget", True),
    "brief/case": (Bookmark, "cases.export", False),
    "brief/fee": (Bookmark, "budget", False),
}


def mode(actor):
    if actor.can("budget"):
        return "fees"
    if actor.can("cases.export"):
        return "cases"
    return None


class Links:
    """Bind to current person and grants. Never a bearer credential or raw ID."""

    def __init__(self, site, actor, site_id, kind):
        self.site = site
        self.actor = actor
        self.scope = [FORMAT, site_id, actor.binding, kind]
        self.kind = kind

    def mac(self, domain, *values):
        return self.site.mac(["brief", domain], [self.scope, *values])

    def person(self, name):
        if name is None:
            return None
        return (
            "self"
            if name == self.actor.name
            else "staff-" + self.mac("person", name)[:16]
        )

    def select(self, key):
        return self.mac("select", key)

    def link(self, key, content):
        selector = self.select(key)
        version = self.mac("revision", key, content)
        tag = self.mac("link", selector, version)
        return "/brief#" + ".".join((self.kind, selector, version, tag))

    def read(self, bookmark):
        kind, key, version, tag = bookmark.reference.split(".")
        require(
            kind == self.kind
            and hmac.compare_digest(self.mac("link", key, version), tag),
            "not_found",
            404,
        )
        return key, version


def _roles(doc, status, links):
    state = status["status"]
    owner = doc["owner"] if state not in ("archived", "reassign") else None
    target = status["target"] if state == "pending" else None
    principal = links.person(owner)
    recipient = links.person(target)
    if state == "pending":
        duty, who = "respond", recipient
    elif state in ("expired", "receiver_changed"):
        duty, who = "renew", principal
    elif state == "independent":
        duty, who = "review", "independent_reviewer"
    elif state == "archived":
        duty, who = "complete", None
    elif state in ("unclaimed", "reassign"):
        duty, who = "assign", "eligible_analyst"
    elif state in ("refresh", "recheck") or doc["recheck"]:
        duty, who = "verify", principal
    else:
        duty, who = "continue", principal
    return dict(owner=principal, receiver=recipient, next=who, action=duty)


def _changes(db, site, doc, viewer, cmd):
    # History authenticates each event against its audit entry and filters by
    # the union of the sources at the time of the change, including withdrawals.
    items, remaining = shift_state.history(db, site, doc, viewer, limit=doc["version"])
    intact(not remaining)
    return sorted(
        {
            item["action"]
            for item in items
            if cmd.start <= item["at"] < cmd.end and item["action"] in CHANGE_ACTIONS
        }
    )


def _cases(db, site, state, actor, viewer, links, cmd):
    records = []
    cache = {}
    spent = 0
    for doc in shift_state.rows(db, site):
        if not shift_state.visible(doc, viewer):
            continue
        # Always use the current grants. Classify only the last known version
        # present at cutoff. An intervening revision cannot revive an old duty.
        if doc["changed"] < cmd.start:
            changes = []
        else:
            spent += doc["version"]
            require(spent <= MAX_HISTORY, "refine_filters", 422)
            changes = _changes(db, site, doc, viewer, cmd)
        flags = []
        if changes:
            flags.append("evidence")
        status = shifts._status(db, site, state, actor, doc, cmd.end - 1, cache)
        if doc["changed"] >= cmd.end:
            if not changes:
                continue
            assignment = dict(
                owner=None, receiver=None, next="current_team", action="reopen"
            )
            state_name = "newer_version"
            overdue = due = None
        else:
            state_name = status["status"]
            overdue = status["overdue"]
            due = status["due"]
            if doc["offer"] and not doc["archive"]:
                flags.append("handoff")
            if overdue:
                flags.append("overdue")
            if state_name in ("reassign", "unclaimed", "independent"):
                flags.append("unassigned" if state_name != "independent" else "review")
            if doc["recheck"] and set(doc["change_sources"]) <= actor.sources:
                flags.append("recheck")
            if not flags:
                continue
            assignment = _roles(doc, status, links)
        require(len(records) < MAX_ITEMS, "refine_filters", 422)
        records.append(
            dict(
                alias="case-" + links.select(doc["id"])[:16],
                status=state_name,
                flags=flags,
                due=due,
                overdue=overdue,
                changes=changes,
                link=links.link(doc["id"], doc["event_mac"]),
                **assignment,
            )
        )
    records.sort(key=lambda r: (not r["overdue"], r["due"] or 2**62, r["alias"]))
    counts = Counter(flag for r in records for flag in r["flags"])
    return dict(
        items=records,
        counts={
            key: counts[key]
            for key in (
                "handoff",
                "overdue",
                "evidence",
                "recheck",
                "unassigned",
                "review",
            )
        },
    )


def _case(db, site, state, actor, viewer, links, cmd):
    selector, version = links.read(cmd)
    for doc in shift_state.rows(db, site):
        if not shift_state.visible(doc, viewer):
            continue
        if not hmac.compare_digest(links.select(doc["id"]), selector):
            continue
        require(
            hmac.compare_digest(
                links.mac("revision", doc["id"], doc["event_mac"]), version
            ),
            "version_changed",
            409,
        )
        status = shifts._status(db, site, state, actor, doc, site.now(), {})
        return dict(
            incident_id=doc["id"],
            version=doc["version"],
            status=status["status"],
            due=status["due"],
            overdue=status["overdue"],
            **_roles(doc, status, links),
        )
    require(False, "not_found", 404)


def _liabilities(db, site, meta, links, *, end=None):
    if not meta["has_ai"]:
        return dict(archive="absent", items=[], as_of=None)
    expected = meta["baseline"]["ai_calls"]
    require(expected["rows"] <= MAX_CALLS, "refine_filters", 422)
    intact(migration._summarize(db, ("ai_calls",))["ai_calls"] == expected)
    archive = evidence.budget(db, site)
    at = archive["as_of"]
    if end is not None and at >= end:
        return dict(archive="later", items=[], as_of=None)
    rows = []
    for row in db.execute(
        """SELECT id,reserved,charged,status FROM ai_calls
              WHERE charged IS NULL OR status='conflict' OR charged>reserved ORDER BY id LIMIT ?""",
        (MAX_ITEMS + 1,),
    ):
        require(len(rows) < MAX_ITEMS, "refine_filters", 422)
        reserved, charged = row["reserved"], row["charged"]
        intact(
            type(reserved) is int
            and reserved >= 0
            and (charged is None or type(charged) is int and charged >= 0)
        )
        kind = (
            "conflict"
            if row["status"] == "conflict"
            else "overrun"
            if charged is not None
            else "uncertain"
            if row["status"] == "uncertain"
            else "reserved"
        )
        entry = dict(
            alias="fee-" + links.select(row["id"])[:16],
            status=kind,
            # Legacy ledgers allow signed 64-bit values. Browser JSON numbers
            # would round above 2**53. Keep null distinct from a zero charge.
            reserved_micro=str(reserved),
            charged_micro=None if charged is None else str(charged),
            outstanding_micro=str(reserved) if charged is None else "0",
            next="budget_owner",
            action="reconcile",
        )
        entry["link"] = links.link(row["id"], [at, entry])
        rows.append(entry)
    rows.sort(key=lambda x: x["alias"])
    intact(
        sum(int(r["outstanding_micro"]) for r in rows)
        == archive["accounting"]["reserved_micro"]
    )
    return dict(archive="read_only", as_of=at, items=rows)


def _fee(db, site, meta, links, cmd):
    links.read(cmd)
    archive = _liabilities(db, site, meta, links)
    for item in archive["items"]:
        if hmac.compare_digest(item["link"], "/brief#" + cmd.reference):
            return dict(
                item=item, as_of=archive["as_of"], archive="read_only", paid=False
            )
    require(False, "not_found", 404)


def handle(db, site, state, actor, viewer, resource, cmd):
    actor.need(POST[resource][1])
    meta = metadata(db, site)
    require(meta.get("shifts"), "not_found", 404)
    kind = mode(actor)
    links = Links(site, actor, meta["id"], "c" if kind == "cases" else "f")
    if resource == "brief/case":
        return _case(db, site, state, actor, viewer, links, cmd)
    if resource == "brief/fee":
        return _fee(db, site, meta, links, cmd)
    require(cmd.end <= site.now() + 1, "invalid_window", 422)
    if resource == "brief/cases":
        data = _cases(db, site, state, actor, viewer, links, cmd)
    else:
        data = _liabilities(db, site, meta, links, end=cmd.end)
    result = dict(format=FORMAT, kind=kind, start=cmd.start, end=cmd.end, **data)
    seal = links.mac("document", result)
    if cmd.previous is not None:
        require(hmac.compare_digest(seal, cmd.previous), "version_changed", 409)
    audit.record(
        db,
        site,
        actor,
        "brief.checked" if cmd.previous else "brief.exported",
        kind=kind,
        count=len(result["items"]),
        binding=seal,
        records=digest(result),
        through=cmd.end,
    )
    return dict(result, seal=seal)
