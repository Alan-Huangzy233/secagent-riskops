"""Scoring follows prediction; this module never supplies labels to a detector."""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
import math

from .mixed_corpus import DAY, digest, iso, protocol
from .quality import wilson

MODES = ("primary", "expanded")
METRICS = ("tau_zero", "tau_half", "strict")


def ratio(a, b):
    return round(a / b, 6) if b else None


def nearest(values, p=0.95):
    return sorted(values)[math.ceil(p * len(values)) - 1] if values else None


def _check(condition):
    if not condition:
        raise ValueError("invalid_mixed_results")


def schedule(items, policy=None):
    """FIFO discrete-event simulation. Unused slots are lost. No time compression."""
    policy = protocol()["capacity"] if policy is None else policy
    times = policy["slot_hours_utc"]
    duration = policy["work_seconds"]
    size = policy["parallel"]
    due = policy["due_seconds"]
    _check(
        bool(times)
        and sorted(set(times)) == times
        and min(times) >= 0
        and max(times) < 24
    )
    _check(size >= 1 and duration > 0 and due > 0)
    _check(
        min(b - a for a, b in zip(times, times[1:] + [24 + times[0]])) * 3600
        >= duration
    )
    slots = [t * 3600 for t in times]
    waiting, complete, arrival = (
        deque(),
        [],
        deque(sorted((r["at"], r["id"]) for r in items)),
    )
    peak = 0
    day = arrival[0][0] // DAY if arrival else None
    while arrival or waiting:
        if not waiting:
            day = max(day, arrival[0][0] // DAY)
        for t in slots:
            current = day * DAY + t
            while arrival and arrival[0][0] <= current:
                waiting.append(arrival.popleft())
            peak = max(peak, len(waiting))
            for _ in range(min(size, len(waiting))):
                offered, key = waiting.popleft()
                complete.append(
                    dict(
                        id=key,
                        arrived=offered,
                        start=current,
                        wait=current - offered,
                        finish=current + duration,
                        late=current + duration > offered + due,
                    )
                )
        day += 1
    _check(len(complete) == len(items))
    return peak, complete


def partition(truth):
    units = {}
    owner = {}
    for unit in truth:
        ident = unit["id"]
        _check(ident not in units and unit["refs"] and type(unit["positive"]) is bool)
        units[ident] = unit
        for key in unit["refs"]:
            _check(key not in owner)
            owner[key] = ident
    return units, owner


def match(items, units, owner):
    """Compute memberships before per-dimension selection, not after filtering.

    Never combine windows to get the half-episode criterion. Whole-candidate
    denominators stay fixed even in a per-family or per-source report.
    """
    seen, seen_sets, seen_assignments = set(), set(), set()
    matched = {key: set() for key in METRICS}
    overlap = set()
    outcomes = []
    for record in sorted(items, key=lambda r: (r["at"], r["id"])):
        refs = tuple(sorted(record["refs"]))
        _check(len(refs) == len(set(refs)) > 0 and all(ref in owner for ref in refs))
        _check(record["id"] not in seen and record["origin"] in ("primary", "signal"))
        seen.add(record["id"])
        counts = Counter(owner[k] for k in refs)
        full = set(counts)
        overlap.update(full)
        two = {i for i, n in counts.items() if 2 * n >= len(units[i]["refs"])}
        strict = {
            i
            for i, n in counts.items()
            if 2 * n > len(refs)
            and (
                n >= 2 or (record["channel"] == "linux" and len(units[i]["refs"]) == 1)
            )
        }
        _check(len(strict) <= 1)
        attributed = dict(tau_zero=full, tau_half=two, strict=strict)
        positive = {
            k: {i for i in v if units[i]["positive"]} for k, v in attributed.items()
        }
        hit = set(strict) & seen_assignments
        seen_assignments.update(strict)
        outcomes.append(
            dict(
                item=record,
                touched=full,
                positive=positive,
                strict=next(iter(strict), None),
                repeat=bool(hit),
                duplicate=refs in seen_sets,
                mixed=len(full) > 1,
                mixed_entities=len({units[i]["entity"] for i in full}) > 1,
            )
        )
        seen_sets.add(refs)
        for key in METRICS:
            matched[key].update(positive[key])
    return outcomes, matched, overlap


def dimensions(unit):
    yield "family", unit["family"]
    yield "date", unit["date"]
    yield "day", str(unit["day"])
    for name in sorted({v.split("/")[0] for v in unit["sources"]}):
        yield "channel", name
    for source in unit["sources"]:
        yield "source", source


@dataclass
class Bucket:
    units: int = 0
    positives: int = 0
    items: int = 0
    gap_units: int = 0
    gap_items: int = 0
    mixed: int = 0
    mixed_entities: int = 0
    duplicate_evidence: int = 0
    repeat: int = 0
    unassigned: int = 0
    negative_units_attributed: int = 0
    gaps: Counter = field(default_factory=Counter)
    hits: Counter = field(default_factory=Counter)
    supported: Counter = field(default_factory=Counter)
    misses: Counter = field(default_factory=Counter)

    def unit(self, record, gaps, matches, miss, false_unit):
        self.units += 1
        self.positives += int(record["positive"])
        self.gap_units += int(bool(gaps))
        self.gaps.update(gaps)
        self.negative_units_attributed += int(false_unit)
        for k in METRICS:
            self.hits[k] += int(record["id"] in matches[k])
        if miss:
            self.misses[miss] += 1

    def candidate(self, outcome, local):
        self.items += 1
        self.gap_items += int(bool(outcome["item"]["gaps"]))
        self.mixed += int(outcome["mixed"])
        self.mixed_entities += int(outcome["mixed_entities"])
        self.duplicate_evidence += int(outcome["duplicate"])
        self.repeat += int(outcome["repeat"])
        self.unassigned += int(outcome["strict"] is None)
        for k in METRICS:
            self.supported[k] += int(bool(outcome["positive"][k] & local))

    def summary(self):
        totals = {}
        for k in METRICS:
            a, b = self.hits[k], self.supported[k]
            _check(0 <= a <= self.positives <= self.units and 0 <= b <= self.items)
            totals[k] = dict(
                hits=a,
                misses=self.positives - a,
                matched_items=b,
                false_reviews=self.items - b,
                recall=ratio(a, self.positives),
                precision=ratio(b, self.items),
                recall_wilson95=wilson(a, self.positives),
                precision_wilson95=wilson(b, self.items),
            )
        _check(sum(self.misses.values()) == totals["strict"]["misses"])
        return dict(
            units=self.units,
            positives=self.positives,
            negatives=self.units - self.positives,
            items=self.items,
            mixed=self.mixed,
            mixed_rate=ratio(self.mixed, self.items),
            mixed_entities=self.mixed_entities,
            mixed_entity_rate=ratio(self.mixed_entities, self.items),
            duplicate_evidence=self.duplicate_evidence,
            duplicate_evidence_rate=ratio(self.duplicate_evidence, self.items),
            repeat=self.repeat,
            repeat_rate=ratio(self.repeat, self.items),
            unattributed=self.unassigned,
            negative_units_attributed=self.negative_units_attributed,
            negative_unit_flag_rate=ratio(
                self.negative_units_attributed, self.units - self.positives
            ),
            insufficient_units=self.gap_units,
            insufficient_rate=ratio(self.gap_units, self.units),
            insufficient_items=self.gap_items,
            issues=dict(self.gaps),
            miss_stage=dict(self.misses),
            metrics=totals,
        )


def _stage(gaps, refs, touched, assessed):
    if touched:
        return "ambiguous_or_fragmented"
    if assessed.intersection(refs):
        return "below_surface_threshold"
    if gaps.intersection(
        ("missing_actor_uid", "invalid_audit_record", "unparsed", "missing_identity")
    ):
        return "missing_field_or_parse"
    if "no_multi_node_mapping" in gaps:
        return "no_signal_with_mapping_gap"
    return "not_aggregated"


class Report:
    def __init__(self):
        self.overall = Bucket()
        self.axes = defaultdict(Bucket)
        self.load = []
        self.peak = 0
        self.day_count = 0
        self.observed = Counter()
        self.negative_samples = []
        self.missed = []
        self.blocks = 0
        self.groups = 0
        self.grouped_items = 0
        self.groups_with_multiple_entities = 0
        self.cases = 0

    def extend(self, stream, result, truth, mode):
        units, owner = partition(truth)
        records = [
            r for r in result["items"] if mode == "expanded" or r["origin"] == "primary"
        ]
        rows, matched, touched = match(records, units, owner)
        assessed = set(result["primary_aggregated"])
        gaps = result["reference_gaps"]
        _check(assessed <= owner.keys() and gaps.keys() <= owner.keys())
        examples = defaultdict(set)
        negative = {
            row["strict"]
            for row in rows
            if row["strict"] and not units[row["strict"]]["positive"]
        }
        for unit in truth:
            ident = unit["id"]
            flags = {reason for ref in unit["refs"] for reason in gaps.get(ref, ())}
            miss = None
            if unit["positive"] and ident not in matched["strict"]:
                miss = _stage(flags, unit["refs"], ident in touched, assessed)
                self.missed.append(
                    dict(
                        unit=ident,
                        stream=stream,
                        family=unit["family"],
                        date=unit["date"],
                        sources=unit["sources"],
                        reason=miss,
                        issues=sorted(flags),
                    )
                )
            self.overall.unit(unit, flags, matched, miss, ident in negative)
            for key in dimensions(unit):
                self.axes[key].unit(unit, flags, matched, miss, ident in negative)
                examples[ident].add(key)
        for row in rows:
            self.overall.candidate(row, row["touched"])
            local = defaultdict(set)
            for identity in row["touched"]:
                for key in examples[identity]:
                    local[key].add(identity)
            for key, scope in local.items():
                self.axes[key].candidate(row, scope)
            if not row["positive"]["strict"]:
                self.negative_samples.append(
                    dict(
                        item=row["item"]["id"],
                        stream=stream,
                        attribution="control" if row["strict"] else "unassigned",
                        mixed=row["mixed"],
                    )
                )
        peak, schedule_rows = schedule(records)
        self.peak = max(peak, self.peak)
        self.load.extend(dict(stream=stream, **r) for r in schedule_rows)
        self.observed.update((stream, iso(t["at"])[:10]) for t in records)
        self.day_count += len({u["day"] for u in truth})
        groups = result["groups"][mode]
        _check(
            Counter(k for g in groups for k in g) == Counter(r["id"] for r in records)
        )
        self.blocks += len(groups)
        # Inspect the *already fixed* presentation against the reference partition.
        # A context is not proof of personal identity, including for shared accounts.
        memberships = {
            r["id"]: {units[owner[k]]["entity"] for k in r["refs"]} for r in records
        }
        for group in groups:
            _check(bool(group))
            if len(group) > 1:
                self.groups += 1
                self.grouped_items += len(group)
                entities = set().union(*(memberships[i] for i in group))
                self.groups_with_multiple_entities += int(len(entities) > 1)
        self.cases += len(records)

    def summary(self, *, breakdown=False):
        info = self.overall.summary()
        waiting = [r["wait"] for r in self.load]
        late = sum(r["late"] for r in self.load)
        info["capacity"] = dict(
            peak=self.peak,
            late=late,
            completed=len(self.load),
            late_rate=ratio(late, len(self.load)),
            p95=nearest(waiting),
        )
        info["workload"] = dict(
            stream_days=self.day_count,
            per_activity_day=ratio(self.cases, self.day_count),
            peak_by_delivery_day=max(self.observed.values(), default=0),
            false_per_day=ratio(
                info["metrics"]["strict"]["false_reviews"], self.day_count
            ),
            displayed_individually=self.cases,
            reading_groups=self.groups,
            grouped_items=self.grouped_items,
            reading_groups_with_multiple_entities=self.groups_with_multiple_entities,
            blocks=self.blocks,
            individual_decisions=self.cases,
        )
        if breakdown:
            axes = defaultdict(dict)
            for (kind, label), bin_ in sorted(self.axes.items()):
                axes[kind][label] = bin_.summary()
            info["breakdown"] = dict(axes)
        return info

    def details(self):
        return dict(
            missed=self.missed, false_reviews=self.negative_samples, schedule=self.load
        )


def score(results, truth):
    output = {}
    for mode in MODES:
        report = Report()
        report.extend("single", results, truth, mode)
        output[mode] = report.summary()
    return output


def summarize(scenarios):
    combined = defaultdict(Report)
    by_stream = {}
    details = {}
    bands = defaultdict(list)
    for label, rate, results, truth in scenarios:
        _check(label not in by_stream)
        by_stream[label] = score(results, truth)
        for mode in MODES:
            combined[str(rate), mode].extend(label, results, truth, mode)
            bands[str(rate), mode].append(by_stream[label][mode])
    by_rate = defaultdict(dict)
    for (rate, mode), summary in sorted(combined.items()):
        values = by_rate[rate][mode] = summary.summary(breakdown=True)
        metrics = [r["metrics"]["strict"] for r in bands[rate, mode]]
        limits = {}
        for key in ("recall", "precision"):
            points = [v[key] for v in metrics if v[key] is not None]
            limits[key] = [min(points), max(points)] if points else None
        values["strict_seed_range"] = limits
        details.setdefault(rate, {})[mode] = summary.details()
    return dict(
        format=2,
        protocol=digest(protocol()),
        by_rate=dict(by_rate),
        by_stream=by_stream,
    ), details
