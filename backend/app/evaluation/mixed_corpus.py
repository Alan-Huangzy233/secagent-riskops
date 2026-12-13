"""Author deterministic, interleaved observation streams; keep labels separate.

One unit is one scripted activity. No case identifiers are generated here.
The registry and observations are the sole inputs to the replay pipeline.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import random

from ..telemetry.network_protocol import event_identity

DIRECTORY = Path(__file__).resolve().parents[3] / "examples/defensive-quality"
DAY = 86400


def encoded(value):
    return json.dumps(
        value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False
    ).encode()


def digest(value):
    return hashlib.sha256(encoded(value)).hexdigest()


def protocol():
    return json.loads((DIRECTORY / "protocol-v2.json").read_bytes())


def iso(ts):
    return datetime.fromtimestamp(ts, timezone.utc).isoformat()


def reference(source, event, service=None):
    return digest([source, service, event])


def streams(split):
    plan = protocol()
    for index, seed in enumerate(plan["splits"][split]["seeds"]):
        for rate in plan["positive_percent"]:
            yield dict(split=split, seed=seed, index=index, percent=rate)


def _registry(spec, plan):
    profile = plan["splits"][spec["split"]]
    index = spec["index"] * 2 + plan["positive_percent"].index(spec["percent"])
    name = profile["site"] + str(index)
    first = (
        int(datetime.fromisoformat(profile["start"]).timestamp())
        + (plan["days"] + 2) * DAY * index
    )
    nodes = [name + "-" + c for c in "abc"]
    # Effective-time enrollment is known before observations arrive. A missing
    # mapping is a reason for uncertainty, never evidence of a joint identity.
    return dict(
        first=first,
        end=first + plan["days"] * DAY,
        ssh=nodes,
        service=profile["service"],
        http=name + "-web",
        network=name + "-gw",
        linux=name + "-os",
        service_accounts=[profile["users"] + str(index) + "svc"],
        realms=[
            dict(start=first, end=first + DAY * 9, nodes=nodes),
            dict(start=first + DAY * 9, end=first + DAY * 14, nodes=nodes[:1]),
            dict(start=first + DAY * 14, end=first + DAY * 23, nodes=nodes[1:]),
            dict(start=first + DAY * 23, end=first + DAY * 32, nodes=nodes),
        ],
        approvals=[],
    )


class _Activity:
    def __init__(self, context, profile, rng, dev, base, day, sequence):
        self.ctx, self.rng, self.dev = context, rng, dev
        self.base, self.day = base, day
        self.epoch = base + rng.randrange(900, DAY - 1800)
        self.subnet = profile["subnet"]
        self.peer = self.subnet + str(20 + (sequence * 37 + day * 11) % 125)
        self.node = context["ssh"][rng.randrange(3)]
        self.user = profile["users"] + f"{rng.getrandbits(36):09x}"
        self.entity = digest([self.node, self.user])[:24]
        self.records = []
        self.unit = f"{rng.getrandbits(128):032x}"

    def add(self, channel, node, at, raw, *, delayed=0):
        source = channel + "/" + node
        event = f"{self.rng.getrandbits(128):032x}"
        if channel == "network":
            event = event_identity(node, raw["_BOOT_ID"], raw["__CURSOR"])
        service = self.ctx["service"] if channel == "http" else None
        # Simulate an actual delivery order. Only collection time goes to the
        # pipeline, never the ground-truth activity, outcome or template name.
        arrival = at + delayed + self.rng.randrange(1, 19)
        self.records.append(
            dict(
                source=source,
                event=event,
                service=service,
                at=at,
                arrival=arrival,
                raw=raw,
            )
        )

    def ssh(self, offset, *, success=False, node=None, user=None, peer=None, delay=0):
        at = self.epoch + offset
        if self.dev:
            verb = "Accepted password" if success else "Failed password"
        else:
            verb = "Accepted publickey" if success else "Authentication failure"
        login = self.user if user is None else user
        message = f"{verb} for {login} from {peer or self.peer} port {self.rng.randrange(20000, 50000)}"
        if self.dev or success:
            message += " ssh2"
        self.add(
            "ssh",
            node or self.node,
            at,
            {"timestamp": iso(at), "message": message, "identifier": "sshd"},
            delayed=delay,
        )

    def http(self, offset, code, path, *, delayed=0):
        at = self.epoch + offset
        self.add(
            "http",
            self.ctx["http"],
            at,
            dict(
                timestamp=iso(at),
                client_ip=self.peer,
                method="GET" if self.dev else "HEAD",
                status=code,
                path=path,
            ),
            delayed=delayed,
        )

    def network(self, offset, peer, port, *, incomplete=False):
        at = self.epoch + offset
        boot = (at - self.ctx["first"]) // (DAY * (7 if self.dev else 4))
        block = self.ctx["network"]
        mono = at - self.ctx["first"] - boot * DAY * (7 if self.dev else 4) + 720
        flags = "" if incomplete else " RES=0x00 SYN URGP=0"
        target = self.subnet + ("221" if self.dev else "229")
        self.add(
            "network",
            block,
            at,
            {
                "_TRANSPORT": "kernel",
                "_BOOT_ID": digest([block, boot])[:32],
                "__CURSOR": f"{self.rng.getrandbits(128):032x}",
                "__REALTIME_TIMESTAMP": str(at * 1_000_000),
                "__MONOTONIC_TIMESTAMP": str(mono * 1_000_000),
                "MESSAGE": f"[UFW BLOCK] IN=eth0 OUT= SRC={peer} DST={target} LEN=60 PROTO=TCP "
                f"SPT=46444 DPT={port} WINDOW=1024{flags}",
            },
        )

    def linux(self, *, matched=True, missing=False):
        node = self.ctx["linux"]
        person = f"{node}-{self.rng.randrange(20)}"
        uid = (5000 if self.dev else 8000) + self.rng.randrange(25)
        group = "sudo" if self.dev else "wheel"
        change = f"{self.rng.getrandbits(80):020x}"
        details = dict(
            actor=person,
            actor_uid=uid,
            target=self.user,
            action="group_member_added",
            group=group,
            change_id=change,
        )
        self.add(
            "linux",
            node,
            self.epoch,
            dict(
                version=1,
                event_ts=self.epoch,
                result="success",
                **{k: v for k, v in details.items() if k != "actor_uid" or not missing},
            ),
        )
        if not matched:
            if self.dev:
                details["actor_uid"] += 1
            else:
                details["target"] += "old"
        self.ctx["approvals"].append(
            dict(
                source_id=node,
                valid_from=self.epoch - 45,
                valid_until=self.epoch + 180,
                **details,
            )
        )

    def positive(self, template):
        # Each split has a different realization, identity grammar, time profile
        # and event composition. The same channel can exercise different rules.
        if template in (0, 9):
            steps = [0, 14, 31, 60, 96] if self.dev else [0, 35, 209, 501, 640, 705]
            if template == 9:
                self.epoch = self.base + (7 if self.dev else 15) * 3600 + 3350
                self.peer = self.subnet + "8"
            for j, offset in enumerate(steps):
                self.ssh(
                    offset,
                    success=j == len(steps) - 1,
                    delay=(5200 if self.dev else 11300) if j == 0 else 0,
                )
        elif template == 1:
            self.epoch = self.base + (5 if self.dev else 20) * 3600
            stop = 11 if self.dev else (8 if self.day % 4 == 2 else 14)
            for j in range(stop):
                offset = j * (1940 if self.dev else 2050) + self.rng.randrange(35, 65)
                self.ssh(offset, delay=8100 if j == 2 else 0)
        elif template == 2:
            self.epoch = self.base + (3 if self.dev else 13) * 3600
            for j in range(16 if self.dev else 21):
                node = self.ctx["ssh"][j % (2 if self.dev else 3)]
                login = self.user + str(j % (5 if self.dev else 7))
                self.ssh(
                    j * (221 if self.dev else 413),
                    user=login,
                    node=node,
                    peer=self.subnet + str(160 + j),
                )
        elif template == 3:
            for j in range(6 if self.dev else 10):
                self.ssh(
                    j * (46 if self.dev else 129),
                    user=self.user + str(j % (3 if self.dev else 4)),
                )
        elif template == 4:
            for j in range(22 if self.dev else 25):
                self.http(
                    j * (8 if self.dev else 11),
                    404 if self.dev else (403 if j % 7 else 200),
                    ("/guide/" if self.dev else "/books/section/")
                    + str(j % (20 if self.dev else 13)),
                    delayed=2700 if j == 2 else 0,
                )
        elif template == 5:
            for j in range(14 if self.dev else 17):
                self.http(
                    j * (17 if self.dev else 26),
                    429 if self.dev else (403, 401, 429)[j % 3],
                    "/sync" if self.dev else "/membership/renew",
                )
        elif template == 6:
            for j in range(12 if self.dev else 16):
                self.network(
                    j * (3 if self.dev else 9),
                    self.peer,
                    (4000 if self.dev else 8700) + j,
                    incomplete=not self.dev and self.day % 3 != 0,
                )
        elif template == 7:
            for j in range(14 if self.dev else 18):
                self.network(
                    j * (2 if self.dev else 7),
                    self.subnet + str(180 + j),
                    8080 if self.dev else 443,
                    incomplete=not self.dev and j % 4 == 2,
                )
        elif template == 8:
            self.linux(matched=False, missing=(self.day + self.epoch // 3600) % 6 == 0)
        else:
            raise ValueError("positive_template")

    def control(self, template):
        if template == 0:
            if self.rng.randrange(5 if self.dev else 3) == 0:
                self.ssh(0)
            self.ssh(28 if self.dev else 73, success=True)
        elif template == 1:
            self.peer = self.subnet + str(10 + self.rng.randrange(4))
            for j in range(3 if self.dev else 5):
                self.ssh(
                    j * (23 if self.dev else 98), user=self.ctx["service_accounts"][0]
                )
        elif template == 2:
            self.epoch = self.base + (6 if self.dev else 15) * 3600
            for j in range(11 if self.dev else 12):
                self.ssh(
                    1830 * j + self.rng.randrange(29),
                    user=self.ctx["service_accounts"][0],
                )
        elif template == 3:
            self.epoch = (
                self.base
                + (7 if self.dev else 15) * 3600
                + 3350
                + self.rng.randrange(21)
            )
            self.peer = self.subnet + "8"
            self.ssh(0)
            if not self.dev:
                self.ssh(24)
            self.ssh(83 if self.dev else 150, success=True)
        elif template == 4:
            # A short surge uses the same gateway and service, with ordinary
            # pages interleaved. Some busy periods also contain accepted rows.
            self.peer = self.subnet + str(3 + self.rng.randrange(3))
            burst = self.rng.randrange(12) == 0
            if burst:
                self.epoch = self.base + (9 if self.dev else 13) * 3600
            for j in range(
                (17 if self.dev else 21) if burst else self.rng.randrange(1, 4)
            ):
                self.http(
                    j, 429 if burst else 200, "/view" if self.dev else "/collections"
                )
        elif template == 5:
            for j in range(2 if self.dev else 3):
                self.network(12 * j, self.peer, (22 if self.dev else 443))
        elif template == 6:
            self.linux(matched=True, missing=self.rng.randrange(19) == 0)
        elif template == 7:
            if self.dev:
                self.ssh(0, user="")
            else:
                self.linux(matched=True, missing=True)
        elif template == 8:
            for j in range(4 if self.dev else 5):
                self.ssh(
                    j * (9 if self.dev else 19), success=j == (3 if self.dev else 4)
                )
        else:
            raise ValueError("control_template")


def generate(spec, *, days=None):
    plan = protocol()
    if spec not in list(streams(spec["split"])):
        raise ValueError("invalid_stream")
    split, rate = spec["split"], spec["percent"]
    profile = plan["splits"][split]
    n = plan["days"] if days is None else days
    if type(n) is not int or not 1 <= n <= plan["days"]:
        raise ValueError("day_limit")
    ctx = _registry(spec, plan)
    rng = random.Random((spec["seed"] << 8) + rate)
    arrivals, truth = [], []
    kinds = list(range(len(profile["positive_templates"])))
    # Distribute positives evenly across templates over the entire stream.
    rotation = []
    while len(rotation) < n * rate:
        rng.shuffle(kinds)
        rotation.extend(kinds)
    for day in range(n):
        choices = [(True, i) for i in rotation[day * rate : (day + 1) * rate]]
        controls = (
            [0] * 40
            + [1] * 5
            + [2]
            + [3] * 7
            + [4] * 15
            + [5] * 10
            + [6] * 7
            + [7] * 2
            + [8, 8]
        )
        controls += rng.choices(
            [0, 1, 4, 5, 6],
            weights=[60, 5, 13, 10, 8],
            k=plan["units_per_day"] - len(choices) - len(controls),
        )
        choices += [(False, i) for i in controls]
        rng.shuffle(choices)
        paired = None
        for sequence, (positive, kind) in enumerate(choices):
            activity = _Activity(
                ctx,
                profile,
                rng,
                split == "development",
                ctx["first"] + day * DAY,
                day,
                sequence,
            )
            if positive:
                activity.positive(kind)
            else:
                if kind == 8:
                    # The same principal has two independent episodes separated
                    # by three hours. Give each its own truth and evidence.
                    if paired is None:
                        activity.epoch = (
                            activity.base
                            + (8 if activity.dev else 16) * 3600
                            + rng.randrange(120)
                        )
                        paired = activity
                    else:
                        activity.epoch = paired.epoch + 3 * 3600
                        activity.user, activity.peer = paired.user, paired.peer
                        activity.node, activity.entity = paired.node, paired.entity
                activity.control(kind)
            refs = []
            for obs in activity.records:
                refs.append(reference(obs["source"], obs["event"], obs["service"]))
                arrivals.append(obs)
                if rng.randrange(23) == 0:
                    arrivals.append(
                        dict(obs, arrival=obs["arrival"] + rng.randrange(600, 5200))
                    )
            template = profile["positive_templates" if positive else "controls"][kind]
            truth.append(
                dict(
                    id=activity.unit,
                    positive=positive,
                    family=template,
                    entity=activity.entity,
                    day=day + 1,
                    date=iso(activity.epoch)[:10],
                    sources=sorted({e["source"] for e in activity.records}),
                    refs=sorted(refs),
                )
            )
    arrivals.sort(key=lambda r: (r["arrival"], r["source"], r["event"]))
    truth.sort(key=lambda u: u["id"])
    ctx["approvals"].sort(key=lambda a: (a["valid_from"], a["change_id"]))
    return {"registry": ctx, "deliveries": arrivals}, truth


def describe(spec, observations, truth):
    counts = Counter((u["day"], u["positive"]) for u in truth)
    plan = protocol()
    if len(truth) != plan["days"] * plan["units_per_day"] or any(
        counts[day, True] != spec["percent"]
        or counts[day, False] != plan["units_per_day"] - spec["percent"]
        for day in range(1, plan["days"] + 1)
    ):
        raise ValueError("wrong_prevalence")
    refs = [r for group in truth for r in group["refs"]]
    arrivals = observations["deliveries"]
    if len(set(refs)) != len(refs) or set(refs) != {
        reference(r["source"], r["event"], r["service"]) for r in arrivals
    }:
        raise ValueError("bad_unit_partition")
    if len(set(u["id"] for u in truth)) != len(truth) or any(
        not u["refs"] for u in truth
    ):
        raise ValueError("empty_or_duplicate_unit")
    return dict(
        **spec,
        units=len(truth),
        positives=sum(u["positive"] for u in truth),
        deliveries=len(arrivals),
        unique_records=len(refs),
        redeliveries=len(arrivals) - len(refs),
        sources=sorted(set(e["source"] for e in arrivals)),
        first=min(e["at"] for e in arrivals),
        last=max(e["arrival"] for e in arrivals),
        observation_sha256=digest(observations),
        truth_sha256=digest(truth),
    )


def manifest():
    """Freeze the generator, reference sets and inputs without running a detector."""
    result = dict(
        format=2,
        protocol_sha256=digest(protocol()),
        generator_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        streams=[],
    )
    for split in ("development", "holdout"):
        for spec in streams(split):
            result["streams"].append(describe(spec, *generate(spec)))
    return result
