"""Non-destructive navigation groups for independent, already-scoped reviews.

A group is only a reading aid. It carries no authority, disposition or count of
objects hidden by the viewer's source grants. A write always addresses one
original versioned subject and rechecks access in the existing transaction.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass

from .access import Rejected, digest


@dataclass(frozen=True)
class Task:
    id: str
    channels: tuple[str, ...]
    count: int
    context: str | None


def ssh_context(records, *, proof, total):
    """Require one explicit account, peer, recorded node and UTC shift.

    Different accounts at one proxy must never form an identity group. Do not
    project account names or unkeyed guesses about real identities to clients.
    """
    if not records or len(records) != total:
        return None
    domains = set()
    for row in records:
        node, peer, user = (row.get(k) for k in ("source_id", "src_ip", "ssh_user"))
        stamp = row.get("event_ts")
        if (
            not all(type(x) is str and x and x == x.strip() for x in (node, peer, user))
            or type(stamp) not in (float, int)
            or not 0 <= stamp < 253402300800
            or row.get("event_type") not in ("auth_failure", "auth_success")
        ):
            return None
        domains.add((node, peer, user, int(stamp // 28800)))
        if len(domains) > 1:
            return None
    return proof(list(next(iter(domains))))


def groups(tasks, viewer, *, separated=False):
    """Authorize before counting. One membership per original task, stable order."""
    ids = set()
    bins = OrderedDict()
    for task in tasks:
        allowed = bool(task.channels)
        for name in task.channels:
            kind, sep, source = name.partition("/")
            if (
                not sep
                or not kind
                or not source
                or "/" in source
                or not viewer.allows(kind, source)
            ):
                allowed = False
                break
        if not allowed:
            continue
        if (
            not task.id
            or task.id in ids
            or type(task.count) is not int
            or task.count < 1
        ):
            raise Rejected("evidence_changed", 409)
        ids.add(task.id)
        sources = tuple(sorted(set(task.channels)))
        single = separated or not task.context
        key = (
            sources,
            "one" if single else "group",
            task.id if single else task.context,
        )
        bucket = bins.setdefault(
            key, dict(ids=[], sources=list(sources), observations=0)
        )
        bucket["ids"].append(task.id)
        bucket["observations"] += task.count
    return [
        dict(**item, total=len(item["ids"]), key=digest(["reading", item["ids"]]))
        for item in bins.values()
    ]
