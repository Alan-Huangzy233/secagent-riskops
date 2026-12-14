"""Explicitly installed collaboration extension for isolated synthetic snapshots."""

from __future__ import annotations

from typing import Literal

from pydantic import Field, model_validator

from .base import IDENTIFIER, SHA, USER
from .identity import Command, Confirm

# Executed individually under the caller's transaction. executescript would
# implicitly commit the pending audit and generation selection.
DDL = (
    """CREATE TABLE team_generations(
        id TEXT PRIMARY KEY, ordinal INTEGER UNIQUE NOT NULL, body TEXT NOT NULL, mac TEXT NOT NULL)""",
    """CREATE TABLE team_shifts(
        incident TEXT PRIMARY KEY REFERENCES incidents(incident_id),
        revision INTEGER NOT NULL CHECK(revision>0), body TEXT NOT NULL, mac TEXT NOT NULL)""",
    """CREATE TRIGGER team_shifts_keep_history BEFORE DELETE ON team_shifts
       BEGIN SELECT RAISE(ABORT,'retain workflow'); END""",
    """CREATE TABLE team_shift_events(
        seq INTEGER PRIMARY KEY REFERENCES team_audit(seq),
        incident TEXT NOT NULL REFERENCES team_shifts(incident),
        revision INTEGER NOT NULL, body TEXT NOT NULL, mac TEXT NOT NULL,
        UNIQUE(incident,revision))""",
    """CREATE TABLE team_shift_receipts(
        actor TEXT NOT NULL REFERENCES team_people(name), request_id TEXT NOT NULL,
        incident TEXT NOT NULL REFERENCES team_shifts(incident),
        body TEXT NOT NULL, mac TEXT NOT NULL, PRIMARY KEY(actor,request_id))""",
    *(
        f"CREATE TRIGGER {table}_no_{verb} BEFORE {verb} ON {table} "
        "BEGIN SELECT RAISE(ABORT,'append only'); END"
        for table in ("team_shift_events", "team_shift_receipts", "team_generations")
        for verb in ("UPDATE", "DELETE")
    ),
)


class ServiceMap(Command):
    asset_id: str = Field(min_length=1, max_length=128)
    source_id: str = Field(min_length=1, max_length=64)
    service_id: str = Field(min_length=1, max_length=64)


class Policy(Command):
    """An absent deadline is unknown. No value is inferred from a running service."""

    case_seconds: int | None = Field(None, ge=1, le=31 * 86400)
    handoff_seconds: int | None = Field(None, ge=1, le=7 * 86400)
    services: list[ServiceMap] = Field(default_factory=list, max_length=128)

    @model_validator(mode="after")
    def unambiguous(self):
        if len({(m.source_id, m.service_id) for m in self.services}) != len(
            self.services
        ):
            raise ValueError("ambiguous_service")
        return self


class Filter(Command):
    tab: Literal[
        "all", "open", "unclaimed", "mine", "incoming", "recheck", "overdue", "archived"
    ] = "open"
    owner: str | None = Field(None, pattern=USER)
    source: str | None = Field(
        None, pattern=r"^(ssh|http|network)/[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$"
    )
    priority: str | None = Field(None, min_length=1, max_length=32)


class Queue(Filter):
    cursor: str | None = Field(None, pattern=r"^[A-Za-z0-9_-]{43}$")
    limit: int = Field(20, ge=1, le=50)


class Select(Command):
    incident_id: str = Field(min_length=1, max_length=256)
    version: int | None = Field(None, ge=1, le=2**63 - 1)


class Inspect(Select):
    offset: int = Field(0, ge=0, le=2**31 - 1)


class References(Select):
    # Continuations are validated by the original SOC contract.
    joint_cursor: str | None = Field(None, pattern=r"^[A-Za-z0-9_-]{43}$")


class Action(Confirm):
    incident_id: str = Field(min_length=1, max_length=256)
    version: int = Field(ge=1, le=2**63 - 1)
    request_id: str = Field(pattern=IDENTIFIER)
    action: Literal[
        "claim",
        "reassign",
        "attach",
        "withdraw",
        "offer",
        "cancel",
        "decline",
        "accept",
        "submit",
        "return",
        "archive",
    ]
    reason: str = Field(min_length=1, max_length=300)
    target: str | None = Field(None, pattern=USER)
    reference: str | None = Field(None, pattern=SHA)
    joint_cursor: str | None = Field(None, pattern=r"^[A-Za-z0-9_-]{43}$")

    @model_validator(mode="after")
    def fields_match_action(self):
        if (
            (self.target is not None) != (self.action == "offer")
            or (self.reference is not None) != (self.action in ("attach", "withdraw"))
            or (self.joint_cursor is not None and self.action != "attach")
        ):
            raise ValueError("invalid_action")
        return self


class Export(Confirm):
    filters: Filter
    # A report must refer to the set the operator actually reviewed.
    snapshot: str = Field(pattern=SHA)
