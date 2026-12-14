"""One versioned, synthetic Linux group-management observation.

The source and record identity come from the authenticated envelope. An
authorization record must come from a separate reviewed register. Never use
the message's own change reference as proof of approval.
"""
from __future__ import annotations

from dataclasses import dataclass
import re

ID = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
_FIELDS = {"version", "event_ts", "actor", "actor_uid", "target", "action", "group", "result", "change_id"}
_MATCH = ("source_id", "actor", "actor_uid", "target", "group", "action", "change_id")


@dataclass(frozen=True)
class GroupEvent:
    source_id: str
    event_id: str
    event_ts: int
    actor: str
    actor_uid: int
    target: str
    action: str
    group: str
    result: str
    change_id: str
    version: int

    @property
    def key(self):
        return self.source_id, self.event_id


def parse_group_change(raw, *, source_id, event_id):
    if (type(raw) is not dict or set(raw) != _FIELDS
            or type(raw["version"]) is not int or raw["version"] != 1
            or type(raw["event_ts"]) is not int or not 0 <= raw["event_ts"] < 253402300800
            or type(raw["actor_uid"]) is not int or not 0 <= raw["actor_uid"] < 2**32 - 1
            or raw["action"] != "group_member_added" or raw["result"] not in ("success", "failure")
            or not all(type(v) is str and ID.fullmatch(v) for v in (
                source_id, event_id, raw["actor"], raw["target"], raw["group"], raw["change_id"]))):
        raise ValueError("invalid_group_observation")
    return GroupEvent(source_id=source_id, event_id=event_id, **raw)


def unconfirmed_privilege_change(event, approvals, *, privileged=("wheel", "sudo")):
    if type(event) is not GroupEvent or parse_group_change(
            {k: getattr(event, k) for k in _FIELDS}, source_id=event.source_id, event_id=event.event_id) != event:
        raise ValueError("invalid_group_observation")
    if event.result != "success" or event.group not in privileged:
        return False
    for entry in approvals:
        if (isinstance(entry, dict) and all(type(entry.get(k)) is type(getattr(event, k))
                                            and entry[k] == getattr(event, k) for k in _MATCH)
                and type(entry.get("valid_from")) is int and type(entry.get("valid_until")) is int
                and 0 <= entry["valid_from"] <= event.event_ts < entry["valid_until"] <= 253402300800):
            return False
    return True
