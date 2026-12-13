"""Create and advance a sealed, synthetic A/B evidence exercise. No service startup."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import secrets
import sqlite3
import sys

from app.investigation.access import encode, Rejected
from app.team import generations, migration
from app.team.base import Site, identity, intact, private_dir, transaction
from app.telemetry.config import LiveConfig, hash_operator_password

if __package__:
    from .r2_fixture import late_config, shift_team, START
else:
    from r2_fixture import late_config, shift_team, START

ORIGIN = "https://console.example.invalid"
MARKER = "synthetic-ab-v1"


def _write(path, raw):
    path.touch(mode=0o600, exist_ok=False)
    with path.open("wb") as stream:
        stream.write(raw)
        stream.flush()
    migration._sync(path)


def create(root: Path):
    """Never reuse an existing folder or accept operator/source paths."""
    private_dir(root.parent)
    root.mkdir(mode=0o700)
    private_dir(root)
    t = shift_team(root)
    candidate = late_config(t.config, root / "second")
    payload = dict(
        kind=MARKER,
        team=identity(t.site.path),
        seed=t.generation,
        inputs=migration._inputs(candidate, None),
        sources=migration._description(t.config),
    )
    _write(root / "lab.key", t.site.key)
    _write(
        root / "lab.json", encode(dict(body=payload, mac=t.site.mac(MARKER, payload)))
    )
    migration._sync(root)
    return dict(synthetic=True, generation=t.generation, operator_sessions=0)


def _open(root):
    private_dir(root)
    for name, max_size in (("lab.key", 32), ("lab.json", 1024 * 1024)):
        path = root / name
        identity(path)
        intact(path.stat().st_size <= max_size)
    site = Site(
        root / "workspace",
        ORIGIN,
        (root / "lab.key").read_bytes(),
        clock=lambda: START.timestamp() + 330,
    )
    record = json.loads((root / "lab.json").read_bytes())
    data = record["body"]
    site.check(MARKER, data, record["mac"])
    intact(data["kind"] == MARKER and data["team"] == identity(site.path))
    with transaction(site) as db:
        intact(
            db.execute("SELECT id FROM team_generations WHERE ordinal=1").fetchone()[0]
            == data["seed"]
        )
    # Only the fixed paths of the fixture can be selected. The original
    # throw-away operator, ingestion tokens and member secrets are discarded.
    desc = data["sources"]

    def sources(channel):
        return [dict(s, token_sha256=secrets.token_hex(32)) for s in desc[channel]]

    cfg = LiveConfig.model_validate(
        dict(
            database_path=str(root / "second" / "telemetry.sqlite3"),
            sources=sources("ssh"),
            retention_days=desc["retention"],
            notifications_enabled=False,
            operator_username="exercise",
            operator_password_pbkdf2=hash_operator_password(secrets.token_urlsafe(24)),
            http_ingest=dict(
                database_path=str(root / "http.sqlite3"), sources=sources("http")
            ),
            network_ingest=dict(
                database_path=str(root / "network.sqlite3"), sources=sources("network")
            ),
            joint_cases=dict(
                desc["joint"], database_path=str(root / "saved" / "joint.sqlite3")
            ),
        )
    )
    intact(data["inputs"] == migration._inputs(cfg, None))
    return site, cfg


def inspect(root):
    site, cfg = _open(root)
    return generations.preview(site, cfg, synthetic=True)


def switch(root, ticket):
    site, cfg = _open(root)
    return generations.switch(site, cfg, ticket, synthetic=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("create", "preview", "switch"))
    parser.add_argument("lab", type=Path)
    parser.add_argument("--ticket")
    args = parser.parse_args()
    if (args.operation == "switch") != bool(args.ticket):
        parser.error("supply a preview ticket only for switch")
    root = args.lab.absolute()
    try:
        if args.operation == "create":
            result = create(root)
        elif args.operation == "preview":
            result = inspect(root)
        else:
            result = switch(root, args.ticket)
    except (
        OSError,
        Rejected,
        sqlite3.Error,
        ValueError,
        TypeError,
        AttributeError,
        IndexError,
        OverflowError,
        KeyError,
    ) as error:
        print(
            json.dumps(
                dict(
                    error=error.code
                    if isinstance(error, Rejected)
                    else "exercise_invalid"
                )
            ),
            file=sys.stderr,
        )
        return 2
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
