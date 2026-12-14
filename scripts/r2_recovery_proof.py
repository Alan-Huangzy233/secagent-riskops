"""Logical integrity checks for small, private recovery exercises (SQLite only)."""

from __future__ import annotations

import hashlib
import json
import re


def _digest(data):
    raw = json.dumps(
        data, sort_keys=True, allow_nan=False, ensure_ascii=True, separators=(",", ":")
    )
    return hashlib.sha256(raw.encode("ascii")).hexdigest()


def catalog(db):
    """Cover definitions and version markers, independent of SQLite page placement."""
    definitions = [
        list(row)
        for row in db.execute(
            """SELECT type, name, tbl_name, sql FROM main.sqlite_master
               ORDER BY type, name, tbl_name"""
        )
    ]
    return _digest(
        dict(
            definitions=definitions,
            application=db.execute("PRAGMA main.application_id").fetchone()[0],
            version=db.execute("PRAGMA main.user_version").fetchone()[0],
            encoding=db.execute("PRAGMA main.encoding").fetchone()[0],
        )
    )


def _field(value):
    if isinstance(value, bytes):
        return ["bytes", value.hex()]
    return value


def tables(db):
    """Count all user rows including duplicates and hash their typed values."""
    result = {}
    for (table,) in db.execute(
        """SELECT name FROM main.sqlite_master
           WHERE type='table' AND lower(substr(name,1,7))!='sqlite_'
           ORDER BY name"""
    ):
        if not re.fullmatch("[A-Za-z_][A-Za-z0-9_]*", table):
            raise RuntimeError("table_name")
        rows = sorted(
            _digest([_field(x) for x in row])
            for row in db.execute(f'SELECT * FROM main."{table}"')
        )
        result[table] = dict(rows=len(rows), sha256=_digest(rows))
    return result
