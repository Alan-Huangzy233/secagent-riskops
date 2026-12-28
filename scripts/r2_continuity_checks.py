"""Authored pages, durable boundary pins and per-record recovery checks.

Uses the collectors and stores of the selected interpreter via Exercise.
All expected identities are derived from the authored pages, never the counts
returned by the application under test.
"""

from __future__ import annotations

from contextlib import closing
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
import sqlite3
import stat
import uuid

START = datetime(2026, 10, 15, 1, tzinfo=timezone.utc)
SSH = "auth-a"
HOST = "fixture.invalid"
SSH_WIDTH, NET_WIDTH = 4, 10
LOST = (1, 3, 5)
LAST = 6
FILES = ("ssh.sqlite", "net.sqlite", "http.sqlite")


class Failure(RuntimeError):
    """Only fixed, non-sensitive diagnostics cross the process boundary."""


def require(value, code):
    if not value:
        raise Failure(code)


def encode(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def digest(value):
    return hashlib.sha256(encode(value)).hexdigest()


def moment(page, *, retry=False):
    return START + timedelta(hours=page, seconds=30 * int(retry))


def utc(at, *, precise=False):
    return at.isoformat(timespec="microseconds" if precise else "seconds").replace(
        "+00:00", "Z"
    )


def peer(page):
    return f"198.51.100.{9 + page}"


def cursor(channel, page):
    return (
        None
        if page < 0
        else f"{channel}-{page}-{(NET_WIDTH if channel == 'net' else SSH_WIDTH) - 1}"
    )


def ssh_export(page):
    lines = []
    for i in range(SSH_WIDTH):
        lines.append(
            dict(
                __CURSOR=f"ssh-{page}-{i}",
                __REALTIME_TIMESTAMP=str(
                    (int(moment(page).timestamp()) - 90 + i) * 1_000_000
                ),
                MESSAGE=f"Failed password for example{i} from {peer(page)} port 42000 ssh2",
                SYSLOG_IDENTIFIER="sshd",
            )
        )
    return b"\n".join(
        encode(item)
        for item in [*lines, {"__riskops_checkpoint__": cursor("ssh", page)}]
    )


def web_event(page):
    return dict(
        event_id=f"web-{page}",
        timestamp=utc(moment(page) - timedelta(seconds=15), precise=True),
        client_ip=peer(page),
        method="GET",
        path=f"/catalog/{page}",
        status=404,
    )


def file_identity(path):
    info = path.lstat()
    require(
        stat.S_ISREG(info.st_mode)
        and info.st_nlink == 1
        and info.st_uid == os.geteuid()
        and not info.st_mode & 0o077,
        "unsafe_artifact",
    )
    return info.st_dev, info.st_ino


def db_pin(root):
    """Verify both the live file identities and their logical contents, not WAL sizes."""
    tables = (
        (
            "batches",
            "events",
            "event_receipts",
            "sources",
            "event_totals",
            "notification_inbox",
            "notification_outbox",
            "notification_meta",
        ),
        (
            "network_batches",
            "network_events",
            "network_receipts",
            "network_sources",
            "network_notice_outbox",
        ),
        ("http_events", "http_batches", "http_receipts", "http_streams"),
    )
    proof = {}
    for name, checks in zip(FILES, tables, strict=True):
        path = root / name
        proof[name] = file_identity(path)
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
            db.execute("BEGIN")
            require(
                db.execute("PRAGMA quick_check").fetchall() == [("ok",)],
                "database_check",
            )
            for table in checks:
                proof[table] = sorted(
                    db.execute(f"SELECT * FROM {table}").fetchall(), key=encode
                )
            if name == "http.sqlite":
                proof["origins"] = db.execute(
                    "SELECT name,value FROM http_analysis_meta WHERE name LIKE 'event-origin-v1:%' ORDER BY name"
                ).fetchall()
    return digest(proof)


def collector_pin(root):
    proof = {}
    for directory in ("ssh-state", "net-state"):
        for path in sorted((root / directory).glob("*.json")):
            proof[path.relative_to(root).as_posix()] = [
                file_identity(path),
                hashlib.sha256(path.read_bytes()).hexdigest(),
            ]
    return digest(proof)


class Reconciliation:
    """Fixture and reference checks shared by all six isolated interpreters."""

    def pin(self):
        return dict(db=db_pin(self.root), clients=collector_pin(self.root))

    def ssh_body(self, page):
        records, _, reports = self.ssh_client.parse_export(
            ssh_export(page), cursor("ssh", page - 1)
        )
        return dict(
            batch_id=str(uuid.UUID(int=page + 1)),
            source_id=SSH,
            hostname=HOST,
            collected_at=utc(moment(page)),
            records=records,
            reports=reports,
        )

    def net_body(self, page):
        us = int(moment(page).timestamp()) * 1_000_000
        entries = []
        for i in range(NET_WIDTH):
            raw = self.record(0, i, NET_WIDTH, us)
            raw["__CURSOR"] = f"net-{page}-{i}"
            raw["__MONOTONIC_TIMESTAMP"] = str(
                int(raw["__MONOTONIC_TIMESTAMP"]) + page * 3_600_000_000
            )
            raw["MESSAGE"] = raw["MESSAGE"].replace("198.51.100.9", peer(page))
            entries.append(self.protocol.journal_entry(raw, self.profile))
        require(all("event" in e for e in entries), "fixture_rejection")
        return dict(
            version=1,
            batch_id=f"net-{page}",
            source_id=self.profile.source_id,
            profile_revision=self.profile.revision,
            cursor_before=cursor("net", page - 1),
            collected_at_us=us,
            cursor_after=cursor("net", page),
            entries=entries,
            reports=[],
            caught_up=True,
        )

    @staticmethod
    def web_payload(page):
        # Cross-batch overlap must not grant an old event a new origin.
        return dict(
            source_id="web",
            service_id="shop",
            batch_id=f"http-{page}",
            collected_at=utc(moment(page) - timedelta(seconds=5)),
            caught_up=True,
            reports=[],
            rejected=[],
            records=[web_event(p) for p in range(max(0, page - 1), page + 1)],
        )

    def web_body(self, page):
        return self.http_module.HttpBatch(**self.web_payload(page))

    def cursors(self, confirmed, pending):
        for channel, name in (("ssh", SSH), ("net", "network")):
            tree = self.root / (channel + "-state")
            state = json.loads((tree / (name + ".state.json")).read_bytes())
            page = confirmed - 1
            require(state["cursor"] == cursor(channel, page), "cursor_advanced")
            if channel == "net":
                prior = self.net_body(page)
                require(
                    state["last_batch_id"] == prior["batch_id"]
                    and state["last_payload_hash"] == self.protocol.fingerprint(prior)
                    and state["identity"] == self.net_client.identity(self.net_cfg),
                    "cursor_binding",
                )
            path = tree / (name + ".pending.json")
            require(path.exists() == pending, "missing_or_extra_pending")
            if pending:
                data = json.loads(path.read_bytes())
                if channel == "net":
                    body = self.net_client._validate_pending(
                        data, state["identity"], self.profile, state
                    )
                    require(body == self.net_body(confirmed), "network_pending")
                else:
                    require(
                        data
                        == dict(
                            version=1,
                            body=self.ssh_body(confirmed),
                            next_cursor=cursor(channel, confirmed),
                            source_error=None,
                        ),
                        "ssh_pending",
                    )

    def verify_ssh(self, n, confirmed):
        with self.console._connection() as db:
            rows = db.execute("""SELECT e.*,r.record_hash,r.received_at AS accepted_at
              FROM events e JOIN event_receipts r USING(source_id,event_id)""").fetchall()
            by_id = {r["event_id"]: r for r in rows}
            require(
                len(rows) == len(by_id) == n * SSH_WIDTH
                and db.execute("SELECT count(*) FROM event_receipts").fetchone()[0]
                == len(rows)
                and db.execute("SELECT count(*) FROM events").fetchone()[0]
                == len(rows),
                "ssh_count",
            )
            batches = {
                row["batch_id"]: row for row in db.execute("SELECT * FROM batches")
            }
            require(len(batches) == n, "ssh_batch_count")
            for page in range(n):
                body = self.ssh_body(page)
                accepted = utc(moment(page, retry=page == LAST), precise=True)
                hashes = []
                for record in body["records"]:
                    raw = {
                        **record,
                        "unit": "",
                        "timestamp": utc(
                            datetime.fromisoformat(record["timestamp"]), precise=True
                        ),
                    }
                    fingerprint = "sha256:" + digest(raw)
                    hashes.append(fingerprint)
                    row = by_id[raw["event_id"]]
                    saved = json.loads(row["record_json"])
                    require(
                        row["source_id"] == SSH
                        and row["src_ip"] == peer(page)
                        and row["event_type"] == "auth_failure"
                        and row["record_hash"] == fingerprint
                        and saved["record_hash"] == fingerprint
                        and all(saved[k] == v for k, v in raw.items())
                        and row["received_at"] == row["accepted_at"] == accepted,
                        "ssh_receipt",
                    )
                stored = batches[body["batch_id"]]
                response = json.loads(stored["response_json"])
                require(
                    stored["source_id"] == SSH
                    and stored["received_at"] == accepted
                    and stored["payload_hash"]
                    == "sha256:"
                    + digest(dict(hostname=HOST, record_hashes=hashes, error=None))
                    and response["durable"] is True
                    and response["batch_id"] == body["batch_id"]
                    and response["accepted"] == stored["record_count"] == SSH_WIDTH
                    and response["duplicates"] == 0
                    and not response["replayed_batch"],
                    "ssh_batch",
                )
            totals = [
                tuple(r)
                for r in db.execute(
                    "SELECT source_id,kind,n FROM event_totals WHERE n>0"
                )
            ]
            require(totals == [(SSH, "auth_failure", n * SSH_WIDTH)], "ssh_summary")
            summary = db.execute(
                "SELECT source_id,accepted_total,duplicate_total FROM sources"
            ).fetchall()
            duplicate_count = sum(p < confirmed for p in LOST) * SSH_WIDTH
            require(
                [tuple(r) for r in summary] == [(SSH, n * SSH_WIDTH, duplicate_count)],
                "ssh_source",
            )
        status = self.source_totals.verify(self.console)
        require(
            status["ready"] and status["differing_groups"] == 0, "ssh_summary_drift"
        )
        return len(rows)

    def verify_net(self, n):
        with self.net.connection() as db:
            rows = db.execute("""SELECT e.event_id,e.event_json,r.record_hash,r.journal_cursor,r.kind
                FROM network_events e JOIN network_receipts r USING(source_id,event_id)""").fetchall()
            by_id = {r["event_id"]: r for r in rows}
            require(
                len(rows) == len(by_id) == n * NET_WIDTH
                and db.execute("SELECT count(*) FROM network_receipts").fetchone()[0]
                == len(rows)
                and db.execute("SELECT count(*) FROM network_events").fetchone()[0]
                == len(rows),
                "network_count",
            )
            batches = db.execute(
                "SELECT * FROM network_batches ORDER BY seq"
            ).fetchall()
            require(len(batches) == n, "network_batch_count")
            for page, stored in enumerate(batches):
                body = self.net_body(page)
                response = json.loads(stored["response_json"])
                self.protocol.validate_ack(response, body)
                require(
                    response["accepted"] == NET_WIDTH
                    and response["rejected"] == response["duplicates"] == 0
                    and stored["batch_id"] == body["batch_id"]
                    and stored["payload_hash"] == self.protocol.fingerprint(body)
                    and response["received_at_us"]
                    == stored["received_at_us"]
                    == int(moment(page, retry=page == LAST).timestamp()) * 1_000_000,
                    "network_batch",
                )
                for entry in body["entries"]:
                    event = entry["event"]
                    row = by_id[event["event_id"]]
                    require(
                        row["journal_cursor"] == event["journal_cursor"]
                        and row["kind"] == "event"
                        and row["record_hash"]
                        == self.protocol.fingerprint({"kind": "event", "record": event})
                        and json.loads(row["event_json"]) == event,
                        "network_receipt",
                    )
            summary = db.execute("""SELECT source_id,accepted_total,rejected_total,duplicate_total,
                                    checkpoint FROM network_sources""").fetchall()
            require(
                [tuple(r) for r in summary]
                == [
                    (self.profile.source_id, n * NET_WIDTH, 0, 0, cursor("net", n - 1))
                ],
                "network_source",
            )
        totals = self.network_totals.verify(self.net)
        require(
            totals["ready"]
            and totals["differing_groups"]
            == totals["heartbeat_difference"]
            == totals["source_receipt_difference"]
            == 0,
            "network_summary_drift",
        )
        return len(rows)

    def verify_http(self, n):
        # R2 can verify the link. The legacy writer must preserve its bytes
        # while leaving newly accepted legacy events unannotated.
        if self.current:
            from app.telemetry import http_provenance
        with self.http.connection() as db:
            rows = db.execute("""SELECT e.*,r.record_hash,m.value FROM http_events e
                JOIN http_receipts r USING(source_id,service_id,event_id)
                LEFT JOIN http_analysis_meta m ON m.name='event-origin-v1:'||r.record_hash
                ORDER BY e.seq""").fetchall()
            receipts = db.execute("SELECT count(*) FROM http_receipts").fetchone()[0]
            batches = db.execute("SELECT * FROM http_batches ORDER BY seq").fetchall()
            require(len(rows) == receipts == len(batches) == n, "http_count")
            if self.current:
                origins = http_provenance.Origins(db, lambda _: None)
            known = 0
            normalized = []
            for p, (row, batch) in enumerate(zip(rows, batches, strict=True)):
                event = json.loads(row["record_json"])
                expected = web_event(p)
                ack = json.loads(batch["response_json"])
                normalized.append(event)
                # Derive the historical fingerprint without re-submitting the
                # old collection time through the live admission policy.
                payload = {**self.web_payload(p), "records": normalized[-2:]}
                require(
                    row["event_id"] == expected["event_id"]
                    and row["source_id"] == batch["source_id"] == "web"
                    and row["service_id"] == batch["service_id"] == "shop"
                    and all(event[k] == v for k, v in expected.items())
                    and row["record_hash"]
                    == self.http_module.fingerprint({"valid": True, "record": event})
                    and batch["payload_hash"] == self.http_module.fingerprint(payload)
                    and ack["source_id"] == "web"
                    and ack["service_id"] == "shop"
                    and ack["durable"] is True
                    and ack["accepted"] == 1
                    and ack["rejected"] == 0
                    and ack["duplicates"] == int(p > 0)
                    and ack["batch_id"] == batch["batch_id"] == f"http-{p}"
                    and ack["received_at"]
                    == batch["received_at"]
                    == utc(moment(p, retry=p == LAST))
                    and ack["collected_at"] == utc(moment(p) - timedelta(seconds=5)),
                    "http_receipt",
                )
                linked = not self.cross or p in (2, 3, LAST)
                require((row["value"] is not None) == linked, "http_inferred_origin")
                known += int(linked)
                if self.current:
                    parsed = http_provenance.normalized(
                        row["record_json"],
                        "web",
                        "shop",
                        row["event_id"],
                        row["event_ts"],
                    )
                    observed = origins.resolve(parsed, row["record_hash"], row["value"])
                    require(
                        observed
                        == dict(
                            batch_id=ack["batch_id"] if linked else None,
                            collected=ack["collected_at"] if linked else None,
                            received=ack["received_at"] if linked else None,
                        ),
                        "http_origin_changed",
                    )
            require(
                [
                    tuple(r)
                    for r in db.execute(
                        "SELECT source_id,service_id,accepted_total,rejected_total FROM http_streams"
                    )
                ]
                == [("web", "shop", n, 0)],
                "http_summary",
            )
        return dict(events=n, linked=known, legacy_unknown=n - known)

    def verify(self, n, confirmed, pending=False):
        self.cursors(confirmed, pending)
        result = dict(
            committed_batches_per_channel=n,
            confirmed_batches_per_collector=confirmed,
            cursor_positions=dict(
                ssh=confirmed * SSH_WIDTH, network=confirmed * NET_WIDTH
            ),
            ssh=self.verify_ssh(n, confirmed),
            network=self.verify_net(n),
            http=self.verify_http(n),
            pending_per_collector=int(pending),
            pending_status=(
                "persisted_before_ack" if n > confirmed else "not_committed"
            )
            if pending
            else "none",
            source_summary_differences=0,
        )
        self.report["state"] = result
        return result

    def verify_notifications(self, n):
        peers = {peer(p) for p in range(n)}
        with self.net.connection() as net, self.console._connection() as db:
            require(
                net.execute("SELECT count(*) FROM network_analysis_losses").fetchone()[
                    0
                ]
                == 0,
                "analysis_loss",
            )
            net_rows = net.execute(
                "SELECT incident_id,src_ip FROM network_incidents WHERE active=1"
            ).fetchall()
            ssh_rows = db.execute(
                "SELECT incident_id,src_ip FROM incidents WHERE status!='merged'"
            ).fetchall()
            for rows in (net_rows, ssh_rows):
                require(
                    len(rows) == n and {r["src_ip"] for r in rows} == peers,
                    "missing_incident",
                )
            expected = {r["incident_id"]: "incident" for r in ssh_rows}
            # The earlier release told each network case. This one only marks a case as seen.
            untold = {r["incident_id"] for r in net_rows}
            # Every address is a stranger once, except the one from before the first look.
            strangers, met = peers - {peer(0)}, 0
            source = {
                r["topic"]: r
                for r in net.execute("SELECT * FROM network_notice_outbox")
            }
            require(len(source) == n, "network_notice_count")
            for topic, original in source.items():
                imported = db.execute(
                    "SELECT value FROM notification_meta WHERE name=?",
                    ("network-import:" + topic,),
                ).fetchone()
                require(
                    original["pending"] == original["cancelled"] == 0
                    and imported is not None
                    and json.loads(imported["value"]) == original["revision"] == 1,
                    "notice_import",
                )
            inbox = db.execute("SELECT * FROM notification_inbox").fetchall()
            keys = set()
            for row in inbox:
                topic = row["topic"]
                payload = json.loads(row["payload_json"])
                identity = payload.get("incident_id")
                if row["kind"] == "access":
                    require(
                        topic == "ssh-new:" + payload["ip"]
                        and payload["ip"] in strangers,
                        "unexpected_visitor",
                    )
                    strangers.remove(payload["ip"])
                    kind, met = "access", met + 1
                elif identity is None:
                    require(
                        topic == "briefing:2026-10-14" and payload["log_count"] == 0,
                        "unexpected_briefing",
                    )
                    kind = "briefing"
                else:
                    kind = expected.pop(identity, None)
                    if self.cross and identity in untold:
                        untold.remove(identity)
                        kind = "network_incident"
                out = db.execute(
                    "SELECT * FROM notification_outbox WHERE topic=?", (topic,)
                ).fetchone()
                require(
                    kind == row["kind"] == out["kind"]
                    and out["object_id"] == identity
                    and out["state"] == "delivered"
                    and out["revision"] == row["revision"] == 1
                    and out["payload_json"] == row["payload_json"],
                    "notification_reconciliation",
                )
                if kind == "network_incident":
                    require(
                        json.loads(source[topic]["payload_json"]) == payload,
                        "notice_import",
                    )
                keys.add((topic, row["revision"]))
            require(
                not expected
                and (self.cross or not strangers)
                and len(inbox) == len(keys) == 2 * n + 1 - len(untold) + met
                and db.execute("SELECT count(*) FROM notification_outbox").fetchone()[0]
                == len(keys),
                "notice_loss_or_repeat",
            )
        self.report["notifications"] = len(keys)
        return len(inbox) - len(keys)

    def partial_import(self):
        with self.net.connection() as net, self.console._connection() as db:
            pending = net.execute(
                "SELECT topic,revision FROM network_notice_outbox WHERE pending=1"
            ).fetchall()
            require(len(pending) == 1, "notice_fault_boundary")
            topic, revision = pending[0]
            imported = db.execute(
                "SELECT value FROM notification_meta WHERE name=?",
                ("network-import:" + topic,),
            ).fetchone()
            out = db.execute(
                "SELECT state FROM notification_outbox WHERE topic=?", (topic,)
            ).fetchone()
            awaiting = db.execute(
                "SELECT kind FROM notification_outbox WHERE state='pending' ORDER BY kind"
            ).fetchall()
            require(
                json.loads(imported[0]) == revision
                and out is None
                and [row[0] for row in awaiting] == ["incident"]
                and not db.execute(
                    "SELECT 1 FROM notification_inbox WHERE topic=?", (topic,)
                ).fetchone(),
                "notice_partial_import",
            )
            return len(awaiting)

    def losses(self, duplicate_notifications):
        with (
            self.console._connection() as db,
            self.net.connection() as net,
            self.http.connection() as http,
        ):
            actual = {("ssh", r[0]) for r in db.execute("SELECT event_id FROM events")}
            actual.update(
                ("net", r[0])
                for r in net.execute("SELECT journal_cursor FROM network_receipts")
            )
            actual.update(
                ("http", r[0]) for r in http.execute("SELECT event_id FROM http_events")
            )
        confirmed, pending = set(), set()
        for page in range(LAST + 1):
            target = confirmed if page < LAST else pending
            target.update(("ssh", f"ssh-{page}-{i}") for i in range(SSH_WIDTH))
            target.update(("net", f"net-{page}-{i}") for i in range(NET_WIDTH))
            if page < LAST:
                confirmed.add(("http", f"web-{page}"))
        self.report["before_final_fault"] = dict(
            acknowledged=len(confirmed), pending=len(pending)
        )
        return dict(
            acknowledged=len(confirmed - actual),
            pending=len(pending - actual),
            duplicate_notifications=duplicate_notifications,
        )
