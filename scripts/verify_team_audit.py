"""Verify an offline collaboration audit against a separately retained trusted head."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from app.team.audit import verify


def _unique(pairs):
    values = dict(pairs)
    if len(values) != len(pairs):
        raise ValueError("duplicate_key")
    return values


def read(path, limit):
    with path.open("rb") as f:
        raw = f.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("size")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("export", type=Path)
    parser.add_argument(
        "--anchor",
        type=Path,
        required=True,
        help="independently retained count and head, not derived from the export",
    )
    args = parser.parse_args()
    try:
        body = read(args.export, 64 * 1024 * 1024)
        anchor = read(args.anchor, 4096)
        if type(body) is not dict or set(body) != {"events"}:
            raise ValueError("export")
        verify(body["events"], anchor)
    except (
        OSError,
        TypeError,
        ValueError,
        KeyError,
        AttributeError,
        RecursionError,
        OverflowError,
    ):
        print("Audit verification failed.")
        return 1
    print(f"Verified {anchor['count']} events against the supplied anchor.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
