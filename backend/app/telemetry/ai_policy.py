"""Local gates for paid analysis and reversible incident dispositions."""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime
from functools import wraps
import json
import os
import stat
import tempfile
import threading

from ..agents.model_triage import TriageCall
from ..agents.triage_api import read_key
from .ai_summary import canonical, inventory
from . import ai_connections as connections

OPENAI_ENDPOINT = "https://api.openai.com/v1/responses"


def managed_path(service):
    settings = service.settings
    if (not settings or not settings.manage_openai_key or settings.mode != "api"
            or service.profile != connections.resolve(service, service.profile.provider, service.profile.model, saved=True)):
        raise ValueError("managed_key_disabled")
    folder = service.jobs.path.parent
    path = folder / "openai-key.json"
    if (path != settings.keys_file or path.is_symlink() or path == service.jobs.path
            or folder.stat().st_mode & 0o077 or folder.stat().st_uid != os.geteuid()):
        raise ValueError("invalid_private_key_location")
    if path.exists():
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077
                or info.st_uid != os.geteuid() or info.st_nlink != 1):
            raise ValueError("invalid_private_key_location")
    return path


def key_ready(service):
    if not service.settings or not service.settings.manage_openai_key:
        return True
    try:
        path = managed_path(service)
        return (service.has_managed_key and path.exists() and 0 < path.stat().st_size <= connections.MAX_BYTES
                and not service.key_rejected and not connections.catalog.retired(service.profile.model))
    except (ValueError, OSError):
        return False


class ProfileBusy(Exception):
    """The previous model is still pinned by a live operation."""


class ProfileGate:
    """Coordinate both API workers without holding a lock during provider I/O."""
    def __init__(self):
        self.lock = threading.RLock()
        self.users = 0

    @contextmanager
    def using(self):
        with self.lock:
            self.users += 1
        try:
            yield
        finally:
            with self.lock:
                self.users -= 1


def bound_profile(method):
    """A preview, enqueue or active call must see one model and one price card."""
    @wraps(method)
    def bound(service, *args, **kwargs):
        with service.profile_gate.using():
            return method(service, *args, **kwargs)
    return bound


def load_selection(service):
    values = connections.read(managed_path(service), service.default_model)
    pid = values["provider"]
    selected = connections.resolve(service, pid, values["selections"][pid], saved=True)
    with service.jobs.connection(write=True) as db:
        service.rejected_providers = connections.read_rejections(db, pid)
    connections.remember(service, values)
    return selected


def _write_private(path, data):
    payload = canonical(data).encode()
    if len(payload) > connections.MAX_BYTES:
        raise ValueError("oversized_private_settings")
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".rotation-")
    try:
        with os.fdopen(fd, "wb") as f:
            os.fchmod(fd, 0o600)
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        directory = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def save_connection(service, model, key, actor, joint=None, *, provider=None, base_url=None, confirm_provider=False):
    """Save a provider, model and optional replacement key in one private file."""
    with service.profile_gate.lock:
        path = managed_path(service)
        active = service.profile.provider
        # Old clients never selected a destination. An old OpenAI tab must
        # not overwrite another provider's credentials or redirect its key.
        if provider is None:
            if active != "openai" or type(model) is not str or model not in service.profiles:
                raise ValueError("provider_required")
            provider = active
            base_url = connections.provider_info(provider)["base_url"]
        else:
            if type(confirm_provider) is not bool or (provider != active and not confirm_provider):
                raise ValueError("provider_consent_required")
        selected = connections.resolve(service, provider, model)
        official = connections.provider_info(provider)["base_url"]
        if not isinstance(base_url, str) or base_url.rstrip("/") not in (official, selected.endpoint):
            raise ValueError("unapproved_destination")
        changed = selected != service.profile
        if changed and service.profile_gate.users:
            raise ProfileBusy
        values = connections.read(path, service.default_model)
        if values["provider"] != active or values["selections"][active] != service.profile.model:
            raise ValueError("settings_changed")
        connections.update(values, provider, model, key)
        shared = joint is not None and joint.enabled and joint.settings.mode == "api"
        if shared and (joint.ssh_service is not service or joint.profile_gate is not service.profile_gate):
            raise ValueError("joint_owner_mismatch")
        rejected = set(service.rejected_providers)
        with service.jobs.connection(write=True) as db:
            if key is not None:
                rejected.discard(provider)
                service.model_updates.forget(db, provider)
                service.jobs._audit(db, "settings", "credential_replaced", actor=actor, provider=provider)
            if changed:
                service.jobs._audit(db, "settings", "model_changed", actor=actor, model=model, provider=provider,
                                    previous_provider=active, provider_confirmed=provider != active)
            connections.write_rejections(db, provider, rejected)
            _write_private(path, values)
        service.rejected_providers = rejected
        if key is not None:
            service.model_updates.rotated(provider)
        if changed:
            service.bind_profile(selected)
            if shared:
                joint.bind_profile()
        connections.remember(service, values)


def replace_key(service, value, actor):
    with service.profile_gate.lock:
        managed_path(service)
        connections.validate_key("openai", value)
        if service.profile.provider != "openai":
            raise ValueError("provider_required")
        save_connection(service, service.profile.model, value, actor, provider="openai",
                        base_url=connections.provider_info("openai")["base_url"])


def reject_key(service, attempted):
    if service.settings.manage_openai_key and attempted is not None:
        with service.profile_gate.lock, service.jobs.connection(write=True) as db:
            # A slow 401 for a retired key must not disable its replacement.
            try:
                if read_key(managed_path(service), service.profile.key_name) != attempted:
                    return
            except (OSError, ValueError):
                pass
            current = service.profile.provider
            rejected = service.rejected_providers | {current}
            connections.write_rejections(db, current, rejected)
            service.rejected_providers = rejected
            service.key_rejected = True


def budget_ready(service):
    money = service.jobs.budget()
    return fits_budget(money, service.profile.reservation())


def fits_budget(money, reserve):
    def micro(name):
        return round(money[name] * 1e6)
    return (not money["halted"] and micro("today_committed_usd") + reserve <= micro("daily_usd")
            and micro("charged_usd") + micro("reserved_usd") + reserve <= micro("total_usd"))


def approval_key(service, snapshot):
    # Single-evidence-version acknowledgement. The approved peer/account is
    # derived from the server snapshot, never from analyst-entered wildcards.
    return "approval:" + service.aliases("A", [snapshot["incident_id"], snapshot["revision"]])


def approval_record(service, snapshot, db):
    row = db.execute("SELECT value FROM ai_meta WHERE name=?", (approval_key(service, snapshot),)).fetchone()
    if not row:
        return None
    until = int(row[0])
    if until <= service.jobs.clock():
        return None
    records = snapshot["records"]
    first = records[0]
    return dict(event_id=approval_key(service, snapshot), kind="authorization", host=first["source_id"],
                source=first["src_ip"], accounts=[first["ssh_user"]], paths=[], methods=[],
                valid_from=int(datetime.fromisoformat(first["timestamp"]).timestamp()), valid_until=until)


def approve_snapshot(service, iid, preview_key, actor, approve):
    if not service.settings.auto_resolve:
        raise ValueError("resolution_disabled")
    snapshot = service.telemetry.ai_snapshot(iid, service.settings.max_events)
    if not snapshot or snapshot["incident_id"] != iid:
        raise KeyError
    current = service._bundle(iid, snapshot=snapshot)
    if current["preview_key"] != preview_key:
        raise ValueError("stale_review")
    key = approval_key(service, snapshot)
    now = service.jobs.clock()
    with service.jobs.connection(write=True) as db:
        if approve:
            records = snapshot["records"]
            if (current["case"]["evidence_status"] != "complete" or not 1 <= len(records) <= 5
                    or any(e["event_type"] != "auth_failure" for e in records)
                    or len({(e["source_id"], e["src_ip"], e["ssh_user"]) for e in records}) != 1
                    or not 0 <= now - datetime.fromisoformat(snapshot["first_seen"]).timestamp() <= 3600):
                raise ValueError("unsupported_approval")
            db.execute("INSERT OR REPLACE INTO ai_meta VALUES(?,?)", (key, str(int(now) + 3600)))
        else:
            db.execute("DELETE FROM ai_meta WHERE name=?", (key,))
        db.execute("DELETE FROM ai_meta WHERE name LIKE 'approval:%' AND CAST(value AS INTEGER)<=?", (int(now),))
        service.jobs._audit(db, iid, "authorized_activity" if approve else "authorization_revoked",
                            actor=actor, evidence_version=key)
    return service.preview(iid)


def decision(service, job, case, call):
    """Only a settled, supported and still-current answer may change bookkeeping."""
    cfg = service.settings
    if not cfg.auto_resolve or cfg.mode != "api" or case["kind"] != "ssh":
        return "manual_only"
    proof = call.metadata["evidence_validation"]
    proposal = proof["proposal"] or {}
    stop = {"openai-responses": "completed", "openai-chat": "stop",
            "anthropic-messages": "end_turn"}.get(service.profile.api_format)
    if (not stop or call.verdict != "dismiss" or call.confidence != "high" or call.stop_reason != stop
            or proof["status"] != "valid" or proof["reasons"] or call.attack_techniques
            or case["evidence_status"] != "complete" or proposal.get("dismissal_basis") != "authorized_activity"
            or any(c["kind"] not in ("activity_authorized", "account_owned", "source_familiar")
                   for c in proposal["claims"])):
        return "manual_only"
    records = [row for row in case["evidence"] if row["kind"] == "auth_failure"]
    cited = set(call.evidence_ids)
    if (not 1 <= len(records) <= 5 or not all(r["event_id"] in cited for r in records)
            or any(e["kind"] in ("auth_success", "invalid_user", "exploit_confirmation")
                   or e.get("familiarity") == "unfamiliar" or e.get("classification") == "generic"
                   for e in case["evidence"])):
        return "unsafe_evidence"

    iid = job["incident_id"]
    snapshot = service.telemetry.ai_snapshot(iid, cfg.max_events)
    if not snapshot or snapshot["incident_id"] != iid:
        return "stale"
    fresh = service._bundle(iid, snapshot=snapshot)
    if fresh["case"] != case or fresh["preview_key"] != job["cache_key"] or job["config_sha"] != service.config_sha:
        return "stale"
    start = datetime.fromisoformat(snapshot["first_seen"]).timestamp()
    now = service.jobs.clock()
    if not 0 <= now - start <= 3600 or not 0 <= now - job["created"] <= 900:
        return "expired"
    approvals = [row for row in case["evidence"] if row["kind"] == "authorization" and row["event_id"] in cited
                 and row["valid_until"] - row["valid_from"] <= 86400 and not row["paths"] and not row["methods"]
                 and all(r["host"] == row["host"] and r["source"] == row["source"]
                         and r["account"] in row["accounts"] and row["valid_from"] <= r["time"] <= row["valid_until"]
                         for r in records)]
    if not approvals:
        return "authorization_required"
    # Serialize feedback and expiration checks against the final conditional write.
    with service.jobs.connection(write=True) as db:
        active = db.execute("""SELECT c.record FROM ai_jobs j JOIN ai_calls c ON c.id=j.call_id
            WHERE j.id=? AND j.state='complete' AND j.call_id=? AND j.request_sha=? AND c.charged IS NOT NULL
            AND c.status='complete' AND c.charged<=c.reserved AND j.result_json=?
            AND NOT EXISTS (SELECT 1 FROM ai_audit a JOIN ai_jobs h ON h.id=a.job_id
                WHERE h.incident_id=j.incident_id AND a.event='reviewed')
            AND NOT EXISTS (SELECT 1 FROM ai_jobs h WHERE h.incident_id=j.incident_id AND h.id<>j.id
                AND (h.state IN ('running','queued','recoverable','uncertain')
                     OR json_extract(h.result_json,'$.verdict')='escalate'))""",
            (job["id"], job["call_id"], job["request_sha"], canonical(call.to_record()))).fetchone()
        if not active or not key_ready(service) or service.payments_paused:
            return "prior_review"
        receipt = TriageCall.from_record(json.loads(active[0]))
        if (receipt.verdict != call.verdict or receipt.confidence != call.confidence
                or service._checked(receipt, case, job["request_sha"], "api").to_record() != call.to_record()):
            return "receipt_mismatch"
        authorized = approval_record(service, snapshot, db)
        private, digest = inventory(cfg.context_file)
        if digest != fresh["meta"]["context_sha256"]:
            return "authorization_changed"
        if authorized:
            private.append(authorized)
        def unchanged():
            current = service.jobs.clock()
            return (0 <= current - job["created"] <= 900 and inventory(cfg.context_file)[1] == digest
                    and any(service.aliases("C", r) == a["event_id"] and r["valid_from"] <= current < r["valid_until"]
                            for r in private if r["kind"] == "authorization" for a in approvals))
        result = service.telemetry.resolve_ai(
            iid, revision=snapshot["revision"], job_id=job["id"], limit=cfg.max_events,
            daily_limit=cfg.auto_daily_limit, verify_policy=unchanged)
        service.jobs._audit(db, job["id"], "resolution_checked", outcome=result)
        return result
