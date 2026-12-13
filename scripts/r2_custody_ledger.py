"""Detached, synthetic reconciliation. No application keys, logins or execution tables."""

from __future__ import annotations

from contextlib import closing
import hashlib
import json
import re
import sqlite3

from scripts.r2_recovery_proof import catalog, tables

# This is NOT a backup of the collaboration DB. Keeping a small allowlist also
# prevents storing deleted pages containing credentials in an exported file.
APP_ID = 0x52435232
FORMAT = 1
LAYOUT = {
    "chain": "entries INTEGER, head TEXT",
    "files": "name TEXT PRIMARY KEY, sha256 TEXT, layout TEXT, table_count INTEGER",
    "inventory": "name TEXT, relation TEXT, records INTEGER, sha256 TEXT, PRIMARY KEY(name,relation)",
    "generations": "ordinal INTEGER PRIMARY KEY, digest TEXT, predecessor TEXT, name TEXT",
    "reviews": "seq INTEGER PRIMARY KEY, event INTEGER, case_no INTEGER, state TEXT",
    "decisions": "event INTEGER PRIMARY KEY, case_no INTEGER, review INTEGER, state TEXT, independent INTEGER",
    "handoffs": "case_no INTEGER PRIMARY KEY, revision INTEGER, assigned INTEGER, offered INTEGER, recheck INTEGER",
    "liabilities": "item INTEGER PRIMARY KEY, reserved_micro INTEGER, charged_micro INTEGER, outstanding_micro INTEGER",
}


class Refused(ValueError):
    """Only a fixed reason code may cross the process boundary."""


def require(condition, reason):
    if not condition:
        raise Refused(reason)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")


def inspect_db(db):
    require(
        [tuple(r) for r in db.execute("PRAGMA main.integrity_check")] == [("ok",)]
        and not db.execute("PRAGMA main.foreign_key_check").fetchone(),
        "integrity",
    )
    return {"layout": catalog(db), "inventory": tables(db)}


def snapshot(raw):
    # Never open a received file as a writable SQLite database. Deserialize the
    # exact authenticated bytes; no recovery of hot journals or WAL is possible.
    require(
        raw[:16] == b"SQLite format 3\x00" and raw[18:20] == b"\x01\x01", "not_closed"
    )
    db = sqlite3.connect(":memory:", isolation_level=None)
    try:
        db.deserialize(raw)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA query_only=ON")
        return db
    except BaseException:
        db.close()
        raise


def extract(db, anchor):
    """Derive allowlisted, non-operative facts from one authenticated snapshot."""
    from app.team import audit

    history = [
        json.loads(r[0]) for r in db.execute("SELECT body FROM team_audit ORDER BY seq")
    ]
    audit.verify(history, anchor)
    head = db.execute("SELECT seq,hash FROM team_head").fetchall()
    require(
        len(head) == 1 and list(head[0]) == [anchor["count"], anchor["head"]],
        "local_head",
    )
    by_id = {}
    handoffs = []
    for row in db.execute("SELECT * FROM team_shifts ORDER BY incident"):
        number = len(by_id) + 1
        by_id[row["incident"]] = number
        doc = json.loads(row["body"])
        require(
            row["incident"] == doc["id"] and row["revision"] == doc["version"], "shift"
        )
        handoffs.append(
            [
                number,
                row["revision"],
                int(bool(doc["owner"])),
                int(bool(doc["offer"])),
                int(doc["recheck"]),
            ]
        )
    reviews = []
    for row in db.execute("""SELECT r.*, t.to_state FROM team_reviews r
        JOIN incident_triage_log t ON r.seq=t.seq AND t.incident_id=r.incident ORDER BY r.seq"""):
        doc = json.loads(row["body"])
        event = history[doc["event"] - 1]
        require(
            event["event_type"] == "case.reviewed"
            and event["payload"]["review"] == row["seq"]
            and event["payload"]["after"] == row["to_state"]
            and event["payload"]["review_hash"] == doc["record"],
            "review",
        )
        reviews.append(
            [row["seq"], doc["event"], by_id[row["incident"]], row["to_state"]]
        )
    plans = []
    for row in db.execute("SELECT * FROM team_plans"):
        doc = json.loads(row["body"])
        event = history[doc["last_event"] - 1]
        approved = history[doc["approval_event"] - 1]
        require(
            event["event_type"] == "plan." + row["state"]
            and event["subject_ref"] == row["id"]
            and approved["event_type"] == "plan.approved"
            and approved["subject_ref"] == row["id"]
            and approved["actor"] == doc["approver"] != row["applicant"]
            and approved["payload"]["plan"] == event["payload"]["plan"] == doc["hash"],
            "approval",
        )
        plans.append(
            [
                doc["last_event"],
                by_id[row["incident"]],
                event["payload"]["review"],
                row["state"],
                1,
            ]
        )
    liabilities = [
        [i, reserved, charged, reserved if charged is None else 0]
        for i, (reserved, charged) in enumerate(
            db.execute("SELECT reserved,charged FROM ai_calls ORDER BY rowid"), 1
        )
    ]
    return dict(
        chain=[[anchor["count"], anchor["head"]]],
        reviews=reviews,
        decisions=sorted(plans),
        handoffs=handoffs,
        liabilities=liabilities,
    )


def project(proofs, business, lineage):
    result = {**business, "generations": lineage, "files": [], "inventory": []}
    for name, record in sorted(proofs.items()):
        inventory = record["inventory"]
        result["files"].append(
            [name, record["sha256"], record["layout"], len(inventory)]
        )
        for table, item in sorted(inventory.items()):
            result["inventory"].append([name, table, item["rows"], item["sha256"]])
    return result


def initialize(db):
    db.execute(f"PRAGMA application_id={APP_ID}")
    db.execute(f"PRAGMA user_version={FORMAT}")
    for table, columns in LAYOUT.items():
        db.execute(f"CREATE TABLE {table}({columns}) STRICT")


def assemble(result):
    require(result.keys() == LAYOUT.keys(), "projection")
    with closing(sqlite3.connect(":memory:")) as db:
        initialize(db)
        for table in LAYOUT:
            rows = result[table]
            marks = ",".join("?" * len(rows[0]))
            db.executemany(f"INSERT INTO {table} VALUES ({marks})", rows)
        db.commit()
        inspect_db(db)
        return db.serialize()


def _hash(value):
    return type(value) is str and re.fullmatch("[a-f0-9]{64}", value)


def verify(raw, expected):
    """Use a digest obtained directly from the trusted producer, never the input."""
    require(_hash(expected) and digest(raw) == expected, "copy_digest")
    with closing(snapshot(raw)) as db, closing(sqlite3.connect(":memory:")) as fresh:
        initialize(fresh)
        require(catalog(db) == catalog(fresh), "copy_schema")
        checks = inspect_db(db)
        actual = {
            name: [
                list(row) for row in db.execute(f"SELECT * FROM {name} ORDER BY 1,2")
            ]
            for name in LAYOUT
        }
    require(assemble(actual) == raw, "extra_content")
    files = {name: n for name, _, _, n in actual["files"]}
    require(
        set(files) == {"collaboration", "ssh-1", "ssh-2"}
        and all(
            _hash(h) and _hash(schema) and n > 0 for _, h, schema, n in actual["files"]
        ),
        "file_list",
    )
    counts = {}
    for name, table, rows, code in actual["inventory"]:
        require(
            name in files
            and re.fullmatch("[A-Za-z_][A-Za-z0-9_]*", table)
            and rows >= 0
            and _hash(code),
            "inventory",
        )
        counts.setdefault(name, {})[table] = rows
    require(files == {k: len(v) for k, v in counts.items()}, "file_count")
    central = counts["collaboration"]
    generations = actual["generations"]
    require(
        len(generations) == central["team_generations"] == 2
        and all(
            row[0] == i
            and _hash(row[1])
            and row[2] == (None if i == 1 else generations[i - 2][1])
            and row[3] == f"ssh-{i}"
            for i, row in enumerate(generations, 1)
        )
        and generations[0][1] != generations[1][1],
        "lineage",
    )
    ((n, head),) = actual["chain"]
    require(
        n == central["team_audit"]
        and n > 0
        and isinstance(head, str)
        and re.fullmatch(r"sha256:[a-f0-9]{64}", head)
        and central["team_simulation"] == 0,
        "audit",
    )
    shifts, reviews, decisions, calls = (
        actual[k] for k in ("handoffs", "reviews", "decisions", "liabilities")
    )
    require(
        len(shifts) == central["team_shifts"] == 2
        and all(row[1] >= 1 for row in shifts)
        and sorted(tuple(row[2:4]) for row in shifts) == [(0, 0), (1, 1)]
        and all(row[4] in (0, 1) for row in shifts),
        "handoff",
    )
    cases = {r[0] for r in shifts}
    require(
        len(reviews) == central["team_reviews"] == 3
        and all(0 < r[1] <= n and r[2] in cases for r in reviews)
        and [r[3] for r in reviews] == ["acknowledged", "pending", "acknowledged"],
        "reviews",
    )
    require(
        len(decisions) == central["team_plans"] == 2
        and all(0 < r[0] <= n and r[4] == 1 for r in decisions)
        and [r[3] for r in decisions] == ["invalidated", "approved"]
        and [[r[2], r[1]] for r in decisions] == [[r[0], r[2]] for r in reviews[::2]],
        "decisions",
    )
    require(
        len(calls) == central["ai_calls"] == 2
        and sorted(calls) == [[1, 15, 12, 0], [2, 20, None, 20]],
        "liabilities",
    )
    return dict(
        format=FORMAT,
        sha256=expected,
        verified=True,
        artifact="synthetic_read_only",
        files=len(files),
        tables=sum(files.values()),
        collaboration_tables=files["collaboration"],
        rows=sum(sum(d.values()) for d in counts.values()),
        generations=len(generations),
        audit=n,
        head=head,
        review_count=len(reviews),
        decision_states=[r[3] for r in decisions],
        handoffs=sum(r[3] for r in shifts),
        charged_micro=sum(r[2] or 0 for r in calls),
        outstanding_micro=sum(r[3] for r in calls),
        unresolved=sum(r[2] is None for r in calls),
        executable_tables=0,
        output_tables=len(checks["inventory"]),
    )
