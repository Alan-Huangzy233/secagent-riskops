"""Check or advance one page of derived totals on an isolated existing copy."""
from __future__ import annotations

import argparse
from contextlib import closing, contextmanager
import json
from pathlib import Path
import sqlite3
from types import SimpleNamespace

from app.telemetry import network_totals, source_totals
from app.telemetry.network_store import APPLICATION_ID, SCHEMA_VERSION, NetworkStore
from app.telemetry.store import TelemetryStore


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=("ssh", "network"))
    parser.add_argument("action", choices=("backfill", "check", "reset", "disable", "legacy-cases"))
    parser.add_argument("--database", type=Path, required=True)
    parser.add_argument("--max-storage-bytes", type=int)
    parser.add_argument("--limit", type=int, default=100)
    args = parser.parse_args(argv)
    path = args.database
    network = args.kind == "network"

    @contextmanager
    def reader(**_):
        with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("BEGIN")
            yield db

    try:
        if path.is_symlink() or not path.is_file() or not 1 <= args.limit <= 200:
            raise ValueError
        with reader() as db:
            tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if network:
                if (db.execute("PRAGMA application_id").fetchone()[0] != APPLICATION_ID
                        or db.execute("PRAGMA user_version").fetchone()[0] != SCHEMA_VERSION
                        or args.action in ("disable", "legacy-cases")):
                    raise ValueError
            elif not {"event_receipts", "events", "batches", "sources", "incidents", "maintenance"} <= tables:
                raise ValueError
        module = network_totals if network else source_totals
        if args.action == "check":
            result = module.verify(SimpleNamespace(connection=reader, _connection=reader))
            print(json.dumps(result, sort_keys=True))
            return 0 if result["ready"] and all(x == 0 for k, x in result.items() if k != "ready") else 2
        if network and args.max_storage_bytes is None:
            raise ValueError
        store = NetworkStore(path, max_storage_bytes=args.max_storage_bytes) if network else TelemetryStore(path)
        if args.action == "backfill":
            result = module.backfill(store, limit=args.limit)
        elif args.action == "legacy-cases":
            result = {"ready": store.backfill_legacy_metadata(limit=args.limit)}
        else:
            if network:
                module.reset(store)
            else:
                module.reset(store, disable=args.action == "disable")
            result = {"ready": False, "action": args.action}
    except (sqlite3.Error, ValueError, OSError, KeyError, TypeError, RecursionError):
        print(json.dumps({"error": "collection_maintenance_failed"}))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
