"""Scoped, optimistic workflow for the offline team queue."""

from __future__ import annotations

from collections import Counter
import unicodedata

from ..investigation.access import Rejected, digest
from . import audit, generation_view, identity, plans, shift_refs, shift_state as store
from .base import require
from . import shift_planning, shift_reading
from .shift_schema import Action, Export, Inspect, Queue, References

POST = {
    "shifts/list": (Queue, "read", False),
    "shifts/plan": (shift_planning.Estimate, "read", False),
    "shifts/groups": (shift_reading.Guided, "read", False),
    "shifts/read": (Inspect, "read", False),
    "shifts/references": (References, "read", False),
    "shifts/action": (Action, "read", True),
    "shifts/export": (Export, "cases.export", True),
}
TABS = (
    "all",
    "open",
    "unclaimed",
    "mine",
    "incoming",
    "recheck",
    "overdue",
    "archived",
)


def _assignee(db, site, state, name, doc, cache):
    if not name:
        return None
    if name not in cache:
        data = identity.user(db, site, name)
        cache[name] = (
            identity.principal(data, state.enrolled)
            if data and data["enabled"]
            else None
        )
    p = cache[name]
    if p and p.can("review") and set(store.sources(doc)) <= p.sources:
        return p
    return None


def _status(db, site, state, actor, doc, now, cache):
    name = doc["owner"]
    owner = _assignee(db, site, state, name, doc, cache)
    assigned = bool(owner and owner.binding == doc["owner_binding"])
    own = assigned and name == actor.name
    submission = doc["submission"]
    hand = doc["offer"]
    closed = bool(doc["archive"])
    bound = state.shift_policy["case_seconds"]
    case_due = doc["opened"] + bound if bound is not None and not closed else None
    due = case_due
    expired = False
    receiver = None
    if hand:
        target = _assignee(db, site, state, hand["target"], doc, cache)
        receiver = bool(target and target.binding == hand["binding"])
        if hand["expires"] is not None:
            expired = now >= hand["expires"]
            due = min(due, hand["expires"]) if due is not None else hand["expires"]
    overdue = due is not None and now >= due
    stale = any(r["stale"] for r in doc["links"])
    lost = bool(name and not assigned)
    status = next(
        key
        for condition, key in (
            (closed, "archived"),
            (lost, "reassign"),
            (not name, "unclaimed"),
            (expired, "expired"),
            (hand and not receiver, "receiver_changed"),
            (hand, "pending"),
            (submission, "independent"),
            (stale, "refresh"),
            (doc["recheck"], "recheck"),
            (True, "working"),
        )
        if condition
    )
    actions = []
    if not closed:
        if actor.can("review"):
            if not name:
                actions.append("claim")
            # Keep the original due time visible, while giving a newly assigned
            # analyst a full interval before another time-based takeover.
            idle = (
                name
                and not hand
                and not submission
                and bound is not None
                and overdue
                and now >= doc["since"] + bound
            )
            if (lost or expired or idle) and not own:
                actions.append("reassign")
            if own:
                if hand or submission:
                    actions.append("cancel")
                else:
                    actions.append("offer")
                    if len(doc["links"]) < store.MAX_LINKS:
                        actions.append("attach")
                    if doc["links"]:
                        actions.append("withdraw")
                    if not stale:
                        actions.append("submit")
            if hand and actor.name == hand["target"] and status == "pending":
                actions.extend(["accept", "decline"])
        if (
            submission
            and assigned
            and owner.binding == submission["binding"]
            and actor.name != submission["by"]
            and (actor.can("vote") or actor.can("review"))
        ):
            actions.append("return")
            if not stale:
                actions.append("archive")
    tabs = ["all", "archived" if closed else "open"]
    if not closed:
        if not name:
            tabs.append("unclaimed")
        if name == actor.name:
            tabs.append("mine")
        if hand and actor.name == hand["target"] and receiver:
            tabs.append("incoming")
        if doc["recheck"]:
            tabs.append("recheck")
        if overdue:
            tabs.append("overdue")
    return dict(
        status=status,
        tabs=tabs,
        actions=actions,
        due=due,
        case_due=case_due,
        overdue=overdue if due is not None else None,
        wait_seconds=max(0, now - doc["since"]) if not closed else 0,
        target=hand["target"] if hand else None,
        handoff_due=hand["expires"] if hand else None,
        handoff_timed_out=expired if hand and hand["expires"] is not None else None,
    )


def _item(db, site, state, actor, doc, now, cache):
    facts = doc["facts"]
    return dict(
        incident_id=doc["id"],
        version=doc["version"],
        owner=doc["owner"],
        sources=store.sources(doc),
        priority=facts["priority"],
        score=facts["score"],
        gaps=facts["gaps"],
        observations=facts["count"],
        first=facts["first"],
        last=facts["last"],
        recent=doc["last"],
        changed=doc["changed"],
        opened=doc["opened"],
        linked=len(doc["links"]),
        stale=sum(r["stale"] for r in doc["links"]),
        recheck=doc["recheck"],
        **_status(db, site, state, actor, doc, now, cache),
    )


def select(db, site, state, actor, viewer, filters, now):
    counts = Counter()
    items = []
    cache = {}
    for doc in store.rows(db, site):
        if not store.visible(doc, viewer):
            continue
        if (
            (filters.owner and doc["owner"] != filters.owner)
            or (filters.source and filters.source not in store.sources(doc))
            or (filters.priority and filters.priority != doc["facts"]["priority"])
        ):
            continue
        item = _item(db, site, state, actor, doc, now, cache)
        counts.update(item["tabs"])
        if filters.tab in item["tabs"]:
            items.append(item)
    items.sort(
        key=lambda i: (
            not i["recheck"],
            not i["overdue"],
            i["due"] or 2**63,
            -(i["score"] or 0),
            i["opened"],
            i["incident_id"],
        )
    )
    # Changes to membership or urgency invalidate cursors. Ticking counters don't.
    snapshot = digest(
        [
            "team-shifts-v1",
            viewer.binding,
            state.evidence_epoch,
            filters.model_dump(exclude={"cursor", "limit"}),
            [{k: v for k, v in item.items() if k != "wait_seconds"} for item in items],
        ]
    )
    return items, {tab: counts[tab] for tab in TABS}, snapshot


def _listing(db, site, state, actor, viewer, cmd, *, guided=None):
    now = site.now()
    items, counts, snapshot = select(db, site, state, actor, viewer, cmd, now)
    start, expires = 0, None
    key = digest([snapshot, cmd.limit])
    nav = state.soc_navigation
    extra = {}
    if cmd.cursor:
        start, expires = nav.read_private(cmd.cursor, key)
    if guided is not None:
        pending = []
        if not cmd.cursor:
            start, pending = shift_reading.refocus(items, guided)
        extra["remaining"] = pending
        extra["previous"] = (
            nav.save_private(key, max(0, start - cmd.limit), expires) if start else None
        )
        extra["here"] = nav.save_private(key, start, expires) if start else None
    end = start + cmd.limit
    after = nav.save_private(key, end, expires) if len(items) > end else None
    return dict(
        items=items[start:end],
        counts=counts,
        snapshot=snapshot,
        next=after,
        as_of=now,
        **extra,
    )


def _export(db, site, state, actor, viewer, cmd):
    actor.need("cases.export")
    now = site.now()
    rows, _, snapshot = select(db, site, state, actor, viewer, cmd.filters, now)
    require(snapshot == cmd.snapshot, "expired", 409)
    require(len(rows) <= 2000, "refine_filters", 422)
    items = [
        dict(
            case=site.mac("shift-id", i["incident_id"]),
            owner=site.mac("export-owner", i["owner"]) if i["owner"] else None,
            **{
                k: i[k]
                for k in (
                    "version",
                    "status",
                    "observations",
                    "linked",
                    "stale",
                    "changed",
                    "due",
                    "overdue",
                    "priority",
                    "score",
                    "recheck",
                )
            },
        )
        for i in rows
    ]
    audit.record(
        db,
        site,
        actor,
        "shift.exported",
        count=len(items),
        binding=snapshot,
        records=digest(items),
    )
    return dict(items=items, as_of=now, snapshot=snapshot, redacted=True)


def _action(db, site, state, actor, viewer, cmd, doc):
    require(actor.can("review") or actor.can("vote"))
    body = cmd.model_dump(exclude={"passphrase"})
    command_hash = site.mac("shift-command", body)
    prior = store.replay(db, site, actor, cmd, command_hash)
    if prior:
        return prior
    require(doc["version"] == cmd.version, "version_changed", 409)
    text = cmd.reason.strip()
    require(
        text and not any(unicodedata.category(c) in ("Cc", "Cf", "Cs") for c in text),
        "invalid_note",
        422,
    )
    now = site.now()
    before = store.sources(doc)
    cache = {}
    status = _status(db, site, state, actor, doc, now, cache)
    action = cmd.action
    if action in ("accept", "decline") and status["status"] == "expired":
        raise Rejected("offer_expired", 409)
    require(action in status["actions"], "action_unavailable", 403)
    reference = None
    target = cmd.target
    if action in ("claim", "accept", "reassign"):
        doc.update(
            owner=actor.name,
            owner_binding=actor.binding,
            offer=None,
            submission=None,
            since=now,
        )
    elif action == "offer":
        person = _assignee(db, site, state, target, doc, cache)
        require(person and person.name != actor.name, "invalid_recipient", 409)
        ttl = state.shift_policy["handoff_seconds"]
        doc.update(
            offer=dict(
                target=target,
                by=actor.name,
                at=now,
                binding=person.binding,
                expires=None if ttl is None else now + ttl,
            ),
            since=now,
        )
    elif action in ("cancel", "return", "decline"):
        target = doc["owner"] if action != "cancel" else status["target"]
        doc.update(offer=None, submission=None, since=now)
    elif action in ("attach", "withdraw"):
        options = (
            shift_refs.available(db, state, viewer, doc, cmd.joint_cursor)["items"]
            if action == "attach"
            else doc["links"]
        )
        reference = next((r for r in options if r["reference"] == cmd.reference), None)
        require(reference, "reference_changed", 409)
        if action == "attach":
            doc["links"].append(
                dict(
                    reference,
                    by=actor.name,
                    reason=text,
                    at=now,
                    stale=False,
                    observed=reference["reference"],
                )
            )
        else:
            doc["links"].remove(reference)
        store.evidence_changed(doc)
        plans.invalidate_case(db, site, actor, doc["id"])
        generation_view.advance_scope(db, site)
    elif action == "submit":
        doc.update(
            submission=dict(
                by=actor.name, binding=actor.binding, at=now, version=doc["version"] + 1
            ),
            since=now,
        )
    elif action == "archive":
        doc.update(
            archive=dict(
                by=actor.name,
                at=now,
                submitted_by=doc["submission"]["by"],
                submission=doc["submission"]["version"],
            ),
            submission=None,
            recheck=False,
            since=now,
        )
    else:
        raise Rejected()
    store.save(
        db,
        site,
        actor,
        doc,
        action,
        reason=text,
        reference=reference,
        target=target,
        request=cmd.request_id,
        before=before,
        now=now,
    )
    return store.remember(db, site, actor, cmd, command_hash, doc)


def handle(db, site, state, actor, viewer, resource, cmd, *, guided=False):
    if resource == "shifts/plan":
        require(actor.can("review") or actor.can("vote"))
        now = site.now()
        rows, counts, scope = select(db, site, state, actor, viewer, cmd.filters, now)
        result = shift_planning.project(
            rows, counts, scope, cmd, state.soc_navigation, now, guided=guided
        )
        if guided:
            # Keep individual time order even when adjacent cases could be read together.
            separate = shift_reading.Guided(separated=True)
            return shift_reading.page(db, site, viewer, separate, result)
        return result
    if resource == "shifts/list":
        return _listing(db, site, state, actor, viewer, cmd)
    if resource == "shifts/groups":
        require(actor.can("review") or actor.can("vote"))
        require(cmd.limit <= shift_reading.MAX_TASKS, "refine_filters", 422)
        result = _listing(db, site, state, actor, viewer, cmd.queue(), guided=cmd)
        return shift_reading.page(db, site, viewer, cmd, result)
    if resource == "shifts/export":
        return _export(db, site, state, actor, viewer, cmd)
    doc = store.load(db, site, cmd.incident_id, viewer)
    if resource == "shifts/action":
        return _action(db, site, state, actor, viewer, cmd, doc)
    require(
        cmd.version is None or cmd.version == doc["version"], "version_changed", 409
    )
    if resource == "shifts/references":
        return shift_refs.available(db, state, viewer, doc, cmd.joint_cursor)
    require(
        cmd.offset < doc["version"] and (cmd.offset == 0 or cmd.version is not None),
        "version_changed",
        409,
    )
    history, remaining = store.history(db, site, doc, viewer, offset=cmd.offset)
    item = _item(db, site, state, actor, doc, site.now(), {})
    return dict(
        item,
        history=history,
        next_offset=cmd.offset + 30 if remaining else None,
        links=doc["links"],
        archive=doc["archive"],
        changes=(doc["changes"] if set(doc["change_sources"]) <= actor.sources else []),
        material=doc["facts"]["material"],
        dispatch=False,
    )
