"""Bounded traffic previews and one shared, rate-limited local scheduler."""
from __future__ import annotations

import hashlib
import json

from . import ai_policy, traffic_map, traffic_review
from .ai_summary import canonical


def traffic_bundle(service, *, minutes=60, source_id="all", protocol="all", end_us=None, queued=False):
    cfg = service.settings
    if (not cfg or service.map_state is None
            or (cfg.mode == "api" and cfg.approved_traffic_version != traffic_review.VERSION)):
        raise ValueError("traffic_summary_not_approved")
    now = int(service.jobs.clock() * 1e6)
    if end_us is None:
        end_us = now // 60_000_000 * 60_000_000
    if (type(end_us) is not int or end_us % 60_000_000
            or not 0 <= now - end_us <= (900 if queued else 300) * 1_000_000):
        raise ValueError("expired_traffic_preview")
    state = service.map_state
    if not state.traffic_gate.acquire(blocking=False):
        raise OSError("map_busy")
    try:
        data = traffic_map.build_map(state, minutes=minutes, source_id=source_id, protocol=protocol,
                                     now_us=end_us, geography=False)
    finally:
        state.traffic_gate.release()
    if set(data["warnings"]) & {"query_timeout", "database_unavailable"}:
        raise OSError("incomplete_traffic_query")
    case = traffic_review.build_summary(data, service.aliases)
    scope = dict(minutes=minutes, source_id=source_id, protocol=protocol, end_us=end_us)
    return dict(case=case, incident_id=case["incident_id"], local_refs={}, meta=dict(
        execution_mode=cfg.mode, summary_version=traffic_review.VERSION, scope=scope),
        preview_key=hashlib.sha256(canonical([case, service.config_sha]).encode()).hexdigest())


def recent(service):
    with service.jobs.connection() as db:
        rows = db.execute("""SELECT id,created,state,actor,
                json_extract(dossier_json,'$.kind') AS kind,
                json_extract(result_json,'$.verdict') AS verdict,
                json_extract(result_json,'$.confidence') AS confidence,
                incident_id FROM ai_jobs ORDER BY created DESC,id DESC LIMIT 20""").fetchall()
    return [{**{k: r[k] for k in ("id", "kind", "created", "state", "verdict", "confidence")},
             "automatic": r["actor"].startswith("scheduler:"),
             "incident_id": None if r["kind"] == "traffic_review" else r["incident_id"]} for r in rows]


def scheduled(service):
    """One traffic summary per half-hour, one untouched SSH incident per 15 min.

    Claim the slot before querying. A crash can lose a slot but cannot cause
    catch-up billing. Manual work and all model calls share the same ledger.
    """
    if not service.settings.background_analysis:
        return
    _, blocked = ai_policy.admission(service)
    now = service.jobs.clock()
    for kind, seconds in (("traffic", 1800), ("ssh", 900)):
        name = "last_slot:" + kind
        slot = int(now // seconds)
        with service.jobs.connection(write=True) as db:
            if blocked:
                # Record a bounded reason once per slot. This is not a claim:
                # an explicit resume in the same slot may still run.
                marker = "blocked_slot:" + kind
                denial = canonical([slot, blocked[0]])
                if not db.execute("SELECT 1 FROM ai_meta WHERE name=? AND value=?", (marker, denial)).fetchone():
                    db.execute("INSERT OR REPLACE INTO ai_meta VALUES(?,?)", (marker, denial))
                    service.jobs._audit(db, "scheduler", "slot_skipped", channel=kind, slot=slot, reason=blocked[0])
                continue
            previous = db.execute("SELECT value FROM ai_meta WHERE name=?", (name,)).fetchone()
            if previous and int(previous[0]) >= slot:
                continue
            db.execute("INSERT OR REPLACE INTO ai_meta VALUES(?,?)", (name, str(slot)))
        reason = "summary_unavailable"
        try:
            if kind == "traffic":
                bundle = traffic_bundle(service)
                if "sample_limit" in bundle["case"]["warnings"]:
                    bundle = traffic_bundle(service, minutes=15, end_us=bundle["meta"]["scope"]["end_us"])
                if bundle["case"]["evidence_status"] != "complete" or not bundle["case"]["evidence"]:
                    reason = "incomplete_evidence"
                    raise ValueError("incomplete_scheduled_summary")
                reason = "submission_unavailable"
                service.submit(bundle, "scheduler:traffic")
            else:
                ids = service.telemetry.ai_candidates(now - 3600, now - 120, limit=20)
                with service.jobs.connection() as db:
                    seen = {r[0] for r in db.execute(
                        "SELECT DISTINCT incident_id FROM ai_jobs WHERE incident_id IN (SELECT value FROM json_each(?))",
                        (json.dumps(ids),))}
                reason = "no_eligible_incident"
                for iid in ids:
                    if iid in seen:
                        continue
                    reason = "incomplete_evidence"
                    try:
                        bundle = service._bundle(iid)
                    except (ValueError, KeyError):
                        continue
                    if bundle["case"]["evidence_status"] == "complete":
                        reason = "submission_unavailable"
                        service.submit(bundle, "scheduler:ssh")
                        break
                else:
                    with service.jobs.connection(write=True) as db:
                        service.jobs._audit(db, "scheduler", "slot_skipped", channel=kind, slot=slot, reason=reason)
        except (ValueError, KeyError, OSError) as exc:
            if reason == "submission_unavailable":
                code = ai_policy.skip_reason(exc)
                if code != "budget_exhausted":
                    reason = code
            with service.jobs.connection(write=True) as db:
                service.jobs._audit(db, "scheduler", "slot_skipped", channel=kind, slot=slot, reason=reason)
