"""Build or explicitly refresh a projection on a local, synthetic network v2 copy."""

import argparse
import json
from pathlib import Path
import sqlite3
from types import SimpleNamespace

from app.investigation.network import Expired, build, refresh
from app.telemetry.network_search import NetworkSearchUnavailable


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-copy", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument(
        "--refresh",
        action="store_true",
        help="Resume a private checkpoint, extend a sealed index or rebuild after expiration.",
    )
    parser.add_argument(
        "--max-batches",
        type=int,
        help="With --refresh, pause after this many 256-row commits. Repeat until ready.",
    )
    parser.add_argument("--max-rows", type=int, default=1_000_000)
    parser.add_argument("--max-bytes", type=int, default=256 * 1024 * 1024)
    args = parser.parse_args()
    try:
        run = refresh if args.refresh else build
        result = run(
            SimpleNamespace(path=args.source_copy),
            args.output,
            max_batches=args.max_batches,
            max_bytes=args.max_bytes,
            max_rows=args.max_rows,
        )
    except Expired as exc:
        print(
            json.dumps(
                dict(code="index_build_unavailable", reason=exc.projection["reason"])
            )
        )
        return 2
    except (
        KeyError,
        TypeError,
        ValueError,
        OverflowError,
        RecursionError,
        OSError,
        sqlite3.Error,
        NetworkSearchUnavailable,
    ):
        print('{"code":"index_build_unavailable"}')
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
