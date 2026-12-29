"""An SSH case with more lines than one look may read.

The case of an address that does not stop grows with every line. Its lines are not read as a whole here. The numbers are
those that the store keeps with every delivery, the first and the last lines are shown, and from there one goes on in both
directions. A place in the lines is another line, not a page number, because new lines come at any time.
"""

from __future__ import annotations

from contextlib import contextmanager
import json
import sqlite3
import time

from ..telemetry.joint_case_contract import CaseStoreError
from . import links
from .access import Rejected
from .search import reader

MANY, MANY_BYTES = 10_000, 8 * 1024 * 1024      # Up to here all lines are read, and the version of the case binds each of them.
FIRST, LAST, PAGE = 10, 30, 40
_LINES = "SELECT source_id,event_id,event_ts,snapshot_json FROM incident_evidence WHERE incident_id=:case"
_UP = " ORDER BY event_ts,source_id,event_id LIMIT :limit"
_DOWN = " ORDER BY event_ts DESC,source_id DESC,event_id DESC LIMIT :limit"
_AFTER = " AND event_ts>=:at AND (event_ts,source_id,event_id)>(:at,:source,:event)"
_BEFORE = " AND event_ts<=:at AND (event_ts,source_id,event_id)<(:at,:source,:event)"


def many(db, case):
    row = db.execute("SELECT evidence_count FROM incident_details WHERE incident_id=?", (case,)).fetchone()
    return row is not None and row[0] > MANY


def validate(request):
    """A place is named by the server and the number of a line. Only before and after need one."""
    named = request.line is not None and request.line_source is not None
    if (request.line is None) != (request.line_source is None) or named != (request.lines in ("before", "after")):
        raise Rejected("invalid_query", 422)
    if request.lines and (request.channel != "ssh" or request.page != 1 or request.joint_cursor):
        raise Rejected("invalid_query", 422)


def decisive(facts):
    """What a decision about the case depends on. More refused attempts alone do not make another version: they come while
    somebody writes their note, and a case of this size could never be reviewed."""
    kept = {key: value for key, value in facts.items() if key not in ("evidence_count", "last_seen", "failure_count", "evidence_sha256")}
    kept["assessment"] = {key: value for key, value in facts["assessment"].items() if key != "reasons"}
    kept["rules"] = [[rule["rule_id"], rule["rule_version"]] for rule in facts["rules"]]      # The reasons count the lines.
    kept["gaps"] = [gap for gap in facts["gaps"] if gap != "collection_not_caught_up"]        # That comes and goes with a delivery.
    return kept


def lines(db, facts, request):
    """The rows to show in the order of time, and what the page says about them."""
    if request.page != 1:
        raise Rejected("expired", 409)
    where, total = {"case": facts["incident_id"]}, facts["evidence_count"]

    def some(more, order, limit, place=()):
        rows = db.execute(_LINES + more + order, {**where, "limit": limit + 1, **dict(place)}).fetchall()
        return (rows[:limit] if order is _UP else rows[:limit][::-1]), len(rows) > limit
    if request.lines is None:
        few = total <= FIRST + LAST     # They are long then.
        rows = some("", _UP, PAGE)[0] if few else some("", _UP, FIRST)[0] + some("", _DOWN, LAST)[0]
        return rows, dict(total=total, gap=None if few else FIRST, before=False, after=False)
    place = {}
    if request.lines in ("before", "after"):
        row = db.execute("SELECT event_ts FROM incident_evidence WHERE source_id=? AND event_id=? AND incident_id=?",
                         (request.line_source, request.line, facts["incident_id"])).fetchone()
        if row is None:
            raise Rejected("evidence_changed", 409)
        place = {"at": row[0], "source": request.line_source, "event": request.line}
    up = request.lines in ("first", "after")
    rows, more = some({"before": _BEFORE, "after": _AFTER}.get(request.lines, ""), _UP if up else _DOWN, PAGE, place)
    return rows, dict(total=total, gap=None, before=more if not up else bool(place), after=more if up else bool(place))


class Stored:
    """Stands for the set of all lines of the case when a linked case is checked: each line is looked up when it is asked for."""

    def __init__(self, db, case):
        self.db, self.case = db, case

    def __contains__(self, reference):
        try:
            row = self.db.execute(_LINES + " AND source_id=:source AND event_id=:event",
                                  {"case": self.case, "source": reference[0], "event": reference[1]}).fetchone()
        except sqlite3.OperationalError:    # Out of time. The linked cases are not complete then, but the case itself can be shown.
            raise CaseStoreError("joint_store_busy") from None
        found = set()
        if row is not None:
            links.retain(found, row, json.loads(row["snapshot_json"]))
        return reference in found


@contextmanager
def stored(store, case):
    """One connection for all of them. It lives a little longer than the linked cases may take."""
    with reader(store.path, deadline=time.monotonic() + links.MAX_SECONDS + 1, bytes_limit=524288, prepare=getattr(store, "prepare", None)) as db:
        yield Stored(db, case)
