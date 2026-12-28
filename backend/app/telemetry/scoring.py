"""Durable prioritisation over the pilot's existing deduplicated evidence.

No trust discount, suppression, model call or operator-state transition. Scores
are a derived projection; old releases can ignore the additive table safely.
"""
from __future__ import annotations

import json
import sqlite3

from . import evidence_base
from ..reduction.score import SURFACE_THRESHOLD, assess_summary

VERSION = "ssh-evidence-v2"
SCHEMA = """
CREATE TABLE IF NOT EXISTS incident_scores (
    incident_id TEXT PRIMARY KEY REFERENCES incidents(incident_id),
    version TEXT NOT NULL, score INTEGER NOT NULL,
    priority TEXT, surfaced INTEGER NOT NULL,
    reasons_json TEXT NOT NULL, evidence_count INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS incident_scores_order ON incident_scores(score DESC, incident_id);
-- Invalidate even when an older release edits evidence after a code rollback.
-- No evidence-count heuristic can detect an in-place parser correction.
CREATE TRIGGER IF NOT EXISTS score_evidence_insert AFTER INSERT ON incident_evidence BEGIN
    DELETE FROM incident_scores WHERE incident_id=NEW.incident_id;
END;
CREATE TRIGGER IF NOT EXISTS score_evidence_update AFTER UPDATE ON incident_evidence BEGIN
    DELETE FROM incident_scores WHERE incident_id IN (OLD.incident_id,NEW.incident_id);
END;
CREATE TRIGGER IF NOT EXISTS score_evidence_delete AFTER DELETE ON incident_evidence BEGIN
    DELETE FROM incident_scores WHERE incident_id=OLD.incident_id;
END;

"""


def evaluate(db: sqlite3.Connection, incident_id: str, case=None):
    """Score all evidence without writes. An account exists if it was refused and no line calls it unknown; ``root`` exists everywhere."""
    case = case or evidence_base.read(db, incident_id)
    if case is None:
        return None
    result = assess_summary(failure_count=case.failures, success_count=case.compromised, host_count=len(case.hosts),
                            span=case.last - case.first, existing_accounts=sum(
                                name != "root" and refused and not unknown for name, (refused, unknown) in case.users.items()))
    return result, case.lines, case.compromised


def refresh(db: sqlite3.Connection, incident_id: str, case=None) -> int | None:
    evaluated = evaluate(db, incident_id, case)
    if evaluated is None:
        db.execute("DELETE FROM incident_scores WHERE incident_id=?", (incident_id,))
        return None
    result, evidence_count, qualifying_successes = evaluated
    db.execute("""INSERT INTO incident_scores VALUES(?,?,?,?,?,?,?)
        ON CONFLICT(incident_id) DO UPDATE SET version=excluded.version,score=excluded.score,
        priority=excluded.priority,surfaced=excluded.surfaced,reasons_json=excluded.reasons_json,evidence_count=excluded.evidence_count""",
        (incident_id, VERSION, result.score, result.priority, int(result.surfaced),
         json.dumps(result.reasons, ensure_ascii=False), evidence_count))
    return qualifying_successes


def read(db: sqlite3.Connection, incident_id: str) -> dict:
    row = db.execute("""SELECT incident_scores.* FROM incident_scores JOIN incident_details USING(incident_id)
        WHERE incident_id=? AND version=? AND incident_scores.evidence_count=incident_details.evidence_count""",
                     (incident_id, VERSION)).fetchone()
    return {"version": VERSION, "status": "scored" if row else "unscored",
            "score": row["score"] if row else None,
            "priority": row["priority"] if row else None,
            "surfaced": bool(row["surfaced"]) if row else None,
            "threshold": SURFACE_THRESHOLD,
            "reasons": json.loads(row["reasons_json"]) if row else [],
            "known_source_discount": False}
