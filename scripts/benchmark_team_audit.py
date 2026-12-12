"""Paired offline timing for one signed audit extract. No live inputs."""

import json
from pathlib import Path
import random
from statistics import median
import tempfile
import time

from app.team import audit
from app.team.api import create_team_app
from app.team.base import transaction
from rehearse_team import Operator, check
from team_fixture import fixture


def measure(root):
    sample = fixture(root)
    sample.install()
    app = create_team_app(sample.site, enabled=True)
    analyst, approver, auditor = (
        Operator(app, sample, name) for name in ("analyst", "checker", "auditor")
    )
    analyst.review(sample.east, "acknowledged")
    plan, _ = analyst.apply(sample.east)
    analyst.act(approver.act(plan, "approve"), "simulate")
    with transaction(sample.site, write=True) as db:
        for n in range(4000):
            audit.add(db, sample.site, "system", "runtime", "test.synthetic", count=n)
    trace = auditor.send("audit/trace", {"id": plan["id"]})
    proof = plan["proposal"]["proof"]
    case = sample.site.mac("case", sample.east)
    seed = 591650
    rng = random.Random(seed)
    costs = {name: [] for name in ("global_filter", "scoped_query")}
    with transaction(sample.site) as db:
        count = audit.head(db, sample.site)[0]
        explain = [
            row[3]
            for row in db.execute(
                "EXPLAIN QUERY PLAN SELECT * FROM team_audit WHERE flow_id=? ORDER BY seq LIMIT 65",
                (plan["flow"],),
            )
        ]
        for i in range(22):
            order = list(costs)
            rng.shuffle(order)
            for method in order:
                start = time.perf_counter()
                if method == "global_filter":
                    values = [
                        event
                        for event in audit.export(db, sample.site)
                        if event["flow_id"] == plan["flow"]
                        or (
                            event["event_type"] == "case.reviewed"
                            and event["payload"]["case"] == case
                            and event["payload"]["review"] == proof["review"]
                        )
                    ]
                else:
                    values = audit.flow_records(
                        db, sample.site, plan["flow"], case, proof
                    )
                elapsed = time.perf_counter() - start
                check(values == trace["events"])
                if i:
                    costs[method].append(round(elapsed * 1000, 4))
    return dict(
        offline=True,
        total_events=count,
        returned=len(trace["events"]),
        seed=seed,
        rounds=21,
        warmups=1,
        identical_records=True,
        query_plan=explain,
        measurements_ms={
            name: dict(samples=v, p50=median(v), p95=sorted(v)[19])
            for name, v in costs.items()
        },
    )


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        print(json.dumps(measure(Path(folder)), sort_keys=True))
