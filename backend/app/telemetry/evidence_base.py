"""The numbers of a case, without reading all of its evidence again for every new line.

The case of an address that does not stop grows with every line. So the numbers of
a large case are kept together with the last row that they include, and only later rows are
read, and around them the half hours that decide about a login. New rows always come last,
also those of late lines and of an older release. A change of rows that are included (a
merge, a new parse) drops the numbers. If the last row is another line now, its number was
given out again or the rows have new numbers. Then everything is read once more: whatever is
kept, the result is the same as of reading all lines.
"""
from __future__ import annotations

from collections import namedtuple
import hashlib
import json

from .detection import AUTHENTICATION_FAILURE_TYPES, SUCCESS_MIN_FAILURES, SUCCESS_WINDOW_SECONDS
from .sshd_parse import FAILURE_KINDS

LARGE = 500   # A smaller case is read as a whole. The numbers of a larger one are kept anew after so many new lines.
NEAR = 5000   # Rows of all cases. Further back the index of the one case finds its new lines faster.
SCHEMA = """
CREATE TABLE IF NOT EXISTS incident_evidence_base (
    incident_id TEXT PRIMARY KEY REFERENCES incidents(incident_id), version TEXT NOT NULL,
    last_row INTEGER NOT NULL, last_source TEXT NOT NULL, last_event TEXT NOT NULL, numbers_json TEXT NOT NULL
);
-- Attempts in bursts are a new case first, which the same delivery joins to the large one. Those rows are read next.
CREATE TRIGGER IF NOT EXISTS evidence_base_update AFTER UPDATE ON incident_evidence BEGIN
    DELETE FROM incident_evidence_base
        WHERE incident_id IN (OLD.incident_id,NEW.incident_id) AND last_row>=min(OLD.rowid,NEW.rowid);
END;
CREATE TRIGGER IF NOT EXISTS evidence_base_delete AFTER DELETE ON incident_evidence BEGIN
    DELETE FROM incident_evidence_base WHERE incident_id=OLD.incident_id;
END;
"""


def _any(kinds):
    return "(" + ",".join(f"'{kind}'" for kind in sorted(kinds)) + ")"


_ALL = "WHERE incident_id=:case"
_NEW = ("NOT INDEXED WHERE rowid>:last AND incident_id=:case",
        "INDEXED BY incident_evidence_incident WHERE incident_id=:case AND rowid>:last")
_LINES = """WITH evidence AS (SELECT source_id,event_ts,
        json_extract(snapshot_json,'$.src_ip') AS peer,
        json_extract(snapshot_json,'$.event_type') AS kind,
        json_extract(snapshot_json,'$.ssh_user') AS username,
        json_extract(snapshot_json,'$.hostname') AS hostname,
        coalesce(json_extract(snapshot_json,'$.message'),'') AS message
    FROM incident_evidence {})
"""
_SOURCES = _LINES + f"""SELECT source_id,count(*),
        coalesce(sum(kind IN {_any(FAILURE_KINDS | {'ssh_failure'})}),0),
        coalesce(sum(kind IN ('auth_success','ssh_success')),0),
        min(event_ts),max(event_ts),max(hostname) FROM evidence GROUP BY source_id"""
_USERS = _LINES + """SELECT username,coalesce(max(kind='auth_failure'),0),
        coalesce(max(kind='invalid_user' OR instr(lower(message),'invalid user ')>0
            OR instr(lower(message),'illegal user ')>0),0)
    FROM evidence WHERE username IS NOT NULL AND username!='' GROUP BY username"""
# Group equal timestamps before the rolling sum so same-time failures cannot
# precede a success. Partition by host and peer; aborted connections alone
# cannot grant the success-after-failures weight. This matches rule v2.
_COMPROMISED = _LINES.format(f"""WHERE incident_id=:case AND rowid<=:last
        AND event_ts BETWEEN :start-{SUCCESS_WINDOW_SECONDS + 1} AND :end""") + f""", moments AS (
        SELECT source_id,peer,event_ts,sum(kind IN {_any(AUTHENTICATION_FAILURE_TYPES)}) AS failures,
            sum(kind IN ('auth_success','ssh_success')) AS successes
        FROM evidence WHERE peer IS NOT NULL AND peer!='' GROUP BY source_id,peer,event_ts
    ), windows AS (
        SELECT event_ts,successes,sum(failures) OVER (
            PARTITION BY source_id,peer ORDER BY event_ts
            RANGE BETWEEN {SUCCESS_WINDOW_SECONDS} PRECEDING AND CURRENT ROW
        )-failures AS preceding_failures FROM moments
    ) SELECT coalesce(sum(successes),0) FROM windows
        WHERE preceding_failures>={SUCCESS_MIN_FAILURES} AND event_ts>=:start"""
_VERSION = hashlib.sha256((_SOURCES + _USERS + _COMPROMISED).encode()).hexdigest()[:16]

# compromised: the successful logins after several failures of the same address on the same server.
# hosts: {server: its name in the lines}. users: {name: [refused, unknown to a server]}.
# What is kept: {server: [lines, failures, successes, first, last, name in the lines]}, users, compromised.
Case = namedtuple("Case", "lines failures successes compromised first last hosts users")


def _joined(old, new):
    """The numbers of two parts of the lines of one server."""
    names = [name for name in (old[5], new[5]) if name is not None]
    return [old[0] + new[0], old[1] + new[1], old[2] + new[2], min(old[3], new[3]), max(old[4], new[4]), max(names, default=None)]


def _compromised(db, case, last, spans):
    return sum(db.execute(_COMPROMISED, {"case": case, "last": last, "start": start, "end": end}).fetchone()[0]
               for start, end in spans)


def _affected(times):
    """A line can only change what logins at its time and in the half hour after it mean."""
    spans = []
    for at in times:
        end = at + SUCCESS_WINDOW_SECONDS + 1
        if spans and at <= spans[-1][1]:
            spans[-1][1] = end
        else:
            spans.append([at, end])
    return spans


def read(db, case, *, keep=False):
    """The numbers of all lines of this case. Keep them only in the write transaction that has changed the case."""
    newest = db.execute("SELECT max(rowid) FROM incident_evidence").fetchone()[0]
    kept = db.execute("""SELECT last_row,numbers_json FROM incident_evidence_base JOIN incident_evidence e
        ON e.rowid=last_row AND e.source_id=last_source AND e.event_id=last_event
        WHERE incident_evidence_base.incident_id=? AND version=?""", (case, _VERSION)).fetchone()
    last, (sources, users, compromised) = (kept[0], json.loads(kept[1])) if kept else (0, ({}, {}, 0))
    where, rows, new = _NEW[newest - last > NEAR] if kept else _ALL, {"case": case, "last": last}, 0
    for source, *numbers in db.execute(_SOURCES.format(where), rows):
        new += numbers[0]
        sources[source] = _joined(sources[source], numbers) if source in sources else numbers
    for name, *flags in db.execute(_USERS.format(where), rows):
        users[name] = [a | b for a, b in zip(flags, users.get(name, (0, 0)))]
    if not sources:
        return None
    lines, failures, successes = (sum(numbers[i] for numbers in sources.values()) for i in range(3))
    if successes:
        spans = _affected(at for at, in db.execute(f"SELECT event_ts FROM incident_evidence {where} ORDER BY event_ts", rows)
                          ) if kept else [(float("-inf"), float("inf"))]
        compromised += _compromised(db, case, newest, spans) - (_compromised(db, case, last, spans) if kept else 0)
    if keep and lines >= LARGE and (new >= LARGE or newest - last > NEAR):
        db.execute("""INSERT OR REPLACE INTO incident_evidence_base
            SELECT ?,?,rowid,source_id,event_id,? FROM incident_evidence WHERE rowid=?""",
            (case, _VERSION, json.dumps([sources, users, compromised], ensure_ascii=False, separators=(",", ":")), newest))
    return Case(lines, failures, successes, compromised, min(numbers[3] for numbers in sources.values()),
                max(numbers[4] for numbers in sources.values()),
                {source: source if sources[source][5] is None else sources[source][5] for source in sorted(sources)}, users)
