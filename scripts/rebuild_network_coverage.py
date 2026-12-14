"""Rebuild one page of the gap index in an existing offline v2 network store."""
from __future__ import annotations

import argparse
from contextlib import closing
from pathlib import Path
import sqlite3

from app.telemetry.network_coverage import backfill
from app.telemetry.network_store import APPLICATION_ID, SCHEMA_VERSION, NetworkStore, NetworkStoreError


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, required=True)
    parser.add_argument("--source", required=True)
    parser.add_argument("--max-storage-bytes", type=int, required=True)
    parser.add_argument("--limit", type=int, default=100)
    args = parser.parse_args(argv)
    path = args.database
    try:
        if path.is_symlink() or not path.is_file() or not 1 <= args.limit <= 500:
            raise ValueError
        with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
            if (db.execute("PRAGMA application_id").fetchone()[0] != APPLICATION_ID
                    or db.execute("PRAGMA user_version").fetchone()[0] != SCHEMA_VERSION):
                raise ValueError
        store = NetworkStore(path, max_storage_bytes=args.max_storage_bytes)
        done = backfill(store, args.source, limit=args.limit)
    except (NetworkStoreError, sqlite3.Error, OSError, KeyError, TypeError, ValueError, RecursionError):
        print("coverage_rebuild_failed")
        return 1
    print("complete" if done else "pending")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
